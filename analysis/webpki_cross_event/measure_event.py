"""Measure concentration across the archived Amazon transition"""
import argparse
import hashlib
import json
import secrets
import sys
import time
import warnings
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
EVENT_DATES = ('2022-09-01', '2023-12-01')
PRIOR_DATES = ('2024-05-01', '2025-03-01')
AMAZON_LABELS = {'amazon', 'amazon trust services'}
AMAZON_REPORTED_ORG_LABELS = AMAZON_LABELS | {'amazon trust services llc', 'amazon trust services, llc'}
SNAPSHOT_COLUMNS = ('hostname', 'server', 'ca', 'certs')
COHORT_LABELS = ('all_matched', 'strict_pooled', 'strict_other')


def normalize_owner(owner):
    if not owner:
        return None
    return 'amazon' if owner in AMAZON_LABELS else owner


def reported_group(value):
    return 'amazon' if value in AMAZON_REPORTED_ORG_LABELS else value


def site_identity(host, empty_values, secret):
    host = host.strip().casefold().rstrip('.')
    if host in empty_values:
        return None
    return hashlib.blake2b(host.encode(), key=secret, digest_size=16).digest()


def index_snapshot(rows, core, verify_record, secret, stats, *, baseline=None):
    records = {}
    is_baseline = baseline is None
    stage = 'Baseline' if is_baseline else 'Endpoint'
    duplicate_stat = 'duplicate_host_rows' if is_baseline else 'duplicate_matched_host_rows'
    for host, server, raw_issuer, pem in rows:
        stats['rows'] += 1
        if stats['rows'] % 100000 == 0:
            print(stage, 'parsed', stats['rows'], flush=True)
        site = site_identity(host, core.EMPTY, secret)
        if site is None or (not is_baseline and baseline.get(site) is None):
            continue
        if site in records:
            records[site] = None
            stats[duplicate_stat] += 1
            continue
        issuer = core.issuer_label(raw_issuer)
        if issuer:
            chain, quality = verify_record(pem, issuer, core, secret)
            records[site] = core.provider_label(server), issuer, chain, quality
        else:
            records[site] = None
    return records


def cohort_labels(before, after):
    yield 'all_matched'
    if before == after and before in ('cloudflare', 'other'):
        yield 'strict_pooled'
        if before == 'other':
            yield 'strict_other'


def exact_attribution(record, date, mapper, mode):
    issuer, chain = record[1:3]
    return mapper(chain[2], issuer, date, mode) if chain and chain[2] else None


def wait_for_endpoint(path):
    deadline = time.monotonic() + 20 * 60
    if not zipfile.is_zipfile(path):
        print('Baseline complete; waiting for endpoint ZIP', flush=True)
    while not zipfile.is_zipfile(path) and time.monotonic() < deadline:
        time.sleep(10)


class StableOwnerGroups:
    def __init__(self):
        self.sizes = Counter()
        self.keys = defaultdict(lambda: [Counter(), Counter()])
        self.exact_known = [0, 0]
        self.exact_agree = [0, 0]

    def add(self, owners, chains, exact):
        before, after = owners
        if not before or before != after:
            return
        self.sizes[before] += 1
        for i, chain in enumerate(chains):
            if chain:
                self.keys[before][i][chain[0]] += 1
            if before == 'amazon' and exact[i]:
                self.exact_known[i] += 1
                self.exact_agree[i] += int(exact[i] == 'amazon')

    @staticmethod
    def summarize_groups(sizes, keys, intervals):
        n = sum(sizes.values())
        denominator = sum(v * v for v in sizes.values())
        if not denominator:
            return {'n': 0, 'owners': 0}
        bound = [[0., 0.], [0., 0.]]
        known = [0, 0]
        for owner, size in sizes.items():
            weight = size * size / denominator
            for i in range(2):
                vector = keys[owner][i]
                known[i] += sum(vector.values())
                lo, hi = intervals(vector, size)['HHI']
                bound[i][0] += weight * lo
                bound[i][1] += weight * hi
        return {
            'n': n, 'owners': len(sizes), 'known': known,
            'coverage': [v / n for v in known],
            'conditional_HHI': bound,
            'change': [bound[1][0] - bound[0][1], bound[1][1] - bound[0][0]],
        }

    def result(self, intervals):
        event_sizes = {owner: n for owner, n in self.sizes.items() if owner == 'amazon'}
        other_sizes = {owner: n for owner, n in self.sizes.items() if owner != 'amazon'}
        event = self.summarize_groups(event_sizes, self.keys, intervals)
        comparator = self.summarize_groups(other_sizes, self.keys, intervals)
        if not event['n'] or not comparator['n']:
            return {'event': event, 'comparator': comparator, 'status': 'insufficient_population'}
        event['exact_owner_coverage'] = [v / event['n'] for v in self.exact_known]
        event['exact_owner_agreement'] = [a / k if k else None for a, k in zip(self.exact_agree, self.exact_known)]
        contrast = [event['change'][0] - comparator['change'][1], event['change'][1] - comparator['change'][0]]
        checks = {
            'population': event['n'] >= 1000 and comparator['n'] >= 10000,
            'key_coverage': min(event['coverage'] + comparator['coverage']) >= .95,
            'material_event_decline': event['change'][1] <= -.05,
            'material_contrast': contrast[1] <= -.05,
            'exact_owner_coverage': min(event['exact_owner_coverage']) >= .95,
            'exact_owner_agreement': all(v is not None and v >= .99 for v in event['exact_owner_agreement']),
        }
        return {'event': event, 'comparator': comparator, 'event_minus_comparator_change': contrast,
                'checks': checks, 'status': 'confirmed' if all(checks.values()) else 'not_confirmed'}


class JointAccounting:
    def __init__(self):
        self.n = 0
        self.joint = [Counter(), Counter()]
        self.owners = [Counter(), Counter()]
        self.keys = [Counter(), Counter()]

    def add(self, owners, chains):
        if not all(owners) or not all(chains):
            return
        self.n += 1
        for i, (owner, chain) in enumerate(zip(owners, chains)):
            key = chain[0]
            self.owners[i][owner] += 1
            self.keys[i][key] += 1
            self.joint[i][owner, key] += 1

    def _hhi(self, counts):
        assert sum(counts.values()) == self.n
        return sum(count * count for count in counts.values()) / self.n**2

    def summarize(self):
        if not self.n:
            return {'n': 0}
        endpoints = []
        for owner_counts, key_counts, joint_counts in zip(self.owners, self.keys, self.joint):
            owner = self._hhi(owner_counts)
            key = self._hhi(key_counts)
            joint = self._hhi(joint_counts)
            assert joint <= min(owner, key) + 1e-12
            within = owner - joint
            cross = key - joint
            assert abs(key - (owner - within + cross)) < 1e-12
            endpoints.append({
                'owner_HHI': owner, 'key_HHI': key, 'joint_HHI': joint,
                'same_owner_distinct_key': within, 'same_key_distinct_owner': cross,
                'owner_minus_key': owner - key,
                'distinct_key_given_same_owner': within / owner,
            })
        changes = {key: endpoints[1][key] - endpoints[0][key] for key in endpoints[0]}
        accounted_change = (
            changes['owner_HHI'] - changes['same_owner_distinct_key']
            + changes['same_key_distinct_owner']
        )
        assert abs(changes['key_HHI'] - accounted_change) < 1e-12
        return {'n': self.n, 'endpoints': endpoints, 'changes': changes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive-dir', type=Path, required=True)
    parser.add_argument('--phase', choices=('event', 'prior'), default='event')
    parser.add_argument('--source', type=Path, default=HERE.parent / 'webpki_matched_independent')
    parser.add_argument('--chain-source', type=Path, default=HERE.parent / 'webpki_chain_granularity')
    parser.add_argument('--confirmation-source', type=Path, default=HERE.parent / 'webpki_granularity_confirmation')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--wait-for-endpoint', action='store_true')
    parser.add_argument('--stream-downloads', action='store_true')
    args = parser.parse_args()
    sys.path[:0] = list(map(str, (args.source.resolve(), args.chain_source.resolve(), args.confirmation_source.resolve())))
    import matched_replication as core
    import inspect_schema as schema_parser
    from verify_chain import verify_record
    from measure import intervals, summarize
    from confirm import archive_name, read_rows, exact_mapper, Cohort, gate
    from cryptography.utils import CryptographyDeprecationWarning

    dates = EVENT_DATES if args.phase == 'event' else PRIOR_DATES
    paths = [args.archive_dir / archive_name(date) for date in dates]
    needed = paths[:1] if args.wait_for_endpoint else paths
    if args.stream_downloads:
        from stream_archive import read_rows_streaming, partial_path
        for path in needed:
            if not zipfile.is_zipfile(path):
                partial_path(path)
        row_reader = read_rows_streaming
    else:
        if not all(zipfile.is_zipfile(path) for path in needed):
            raise SystemExit('Required frozen-date ZIPs are missing or incomplete')
        row_reader = read_rows
    warnings.filterwarnings('ignore', category=CryptographyDeprecationWarning)
    warnings.filterwarnings('ignore', message="Attribute's length must be.*", category=UserWarning)
    name_owner = core.make_mapper()
    exact_owner = exact_mapper(args.source.resolve(), core)
    secret = secrets.token_bytes(16)
    stats = [Counter(), Counter()]
    baseline_rows = row_reader(paths[0], core, schema_parser, selected=SNAPSHOT_COLUMNS)
    baseline = index_snapshot(baseline_rows, core, verify_record, secret, stats[0])

    if args.wait_for_endpoint and not args.stream_downloads:
        wait_for_endpoint(paths[1])
    if not args.stream_downloads and not zipfile.is_zipfile(paths[1]):
        raise SystemExit('Endpoint ZIP remains incomplete')
    print('Baseline complete; scanning endpoint', flush=True)

    endpoint_rows = row_reader(paths[1], core, schema_parser, selected=SNAPSHOT_COLUMNS)
    endpoint = index_snapshot(endpoint_rows, core, verify_record, secret, stats[1], baseline=baseline)
    stable = {label: StableOwnerGroups() for label in ('reported_org', 'name', 'exact')}
    cohorts = {label: Cohort() for label in COHORT_LABELS}
    joint = {label: JointAccounting() for label in COHORT_LABELS}

    for site, after in endpoint.items():
        if after is None:
            continue
        before = baseline[site]
        records = (before, after)
        chains = tuple(row[2] for row in records)
        original_owners = tuple(
            exact_attribution(row, date, exact_owner, 'operator_snapshot')
            for row, date in zip(records, dates)
        )
        if args.phase == 'event':
            exact = tuple(normalize_owner(owner) for owner in original_owners)
            names = tuple(
                normalize_owner(name_owner(row[1], date, 'operator_snapshot'))
                for row, date in zip(records, dates)
            )
            organizations = tuple(reported_group(core.reported_org(row[1])) for row in records)
            stable['reported_org'].add(organizations, chains, exact)
            stable['name'].add(names, chains, exact)
            stable['exact'].add(exact, chains, exact)
        for label in cohort_labels(before[0], after[0]):
            cohorts[label].add(before, after, dates, name_owner, exact_owner)
            joint[label].add(original_owners, chains)

    primary = {label: group.result(intervals) for label, group in stable.items()} if args.phase == 'event' else {}
    broad = {label: group.summarize(summarize) for label, group in cohorts.items()}
    joint_out = {label: group.summarize() for label, group in joint.items()}
    broad_gates = {'strict_pooled_top3': gate(broad['strict_pooled'], 'top3_share'),
                   'strict_other_HHI': gate(broad['strict_other'], 'HHI')}
    gap = {}
    for label, group in broad.items():
        if not group['n']:
            continue
        key = group['metrics']['issuer_key']['changes']['HHI']
        owners = [v['changes']['HHI'] for m, v in group['metrics'].items() if m.startswith(('name_', 'exact_'))]
        gap[label] = [min(v[0] for v in owners)-key[1], max(v[1] for v in owners)-key[0]]

    if args.phase == 'prior':
        reference = json.loads((args.confirmation_source / 'local_results.json').read_text())
        for label in ('strict_pooled', 'strict_other'):
            assert broad[label]['n'] == reference['cohorts'][label]['n']
            assert broad[label]['metrics'] == reference['cohorts'][label]['metrics']
    result = {'phase': args.phase, 'dates': dates, 'inputs': [dict(x) for x in stats], 'primary': primary,
              'primary_pass': all(primary[label]['status'] == 'confirmed' for label in ('exact', 'reported_org')) if primary else None,
              'matched_cohorts': broad, 'broad_reversal_gates': broad_gates,
              'owner_minus_key_HHI_change_envelopes': gap, 'joint_accounting': joint_out}
    output = args.output or HERE / (args.phase + '_results.json')
    schema_parser.write_json(output, result)
    print(json.dumps({'primary': primary, 'primary_pass': result['primary_pass'],
                      'broad_reversal_gates': broad_gates,
                      'owner_minus_key_HHI_change_envelopes': gap,
                      'joint_accounting': joint_out}, indent=2), flush=True)


if __name__ == '__main__':
    main()
