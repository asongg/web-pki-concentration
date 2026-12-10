"""Test concentration reversals on two matched pairs of historical archives"""

import argparse
import csv
import functools
import gzip
import hashlib
import json
import secrets
import sys
import time
import warnings
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

from cryptography.utils import CryptographyDeprecationWarning

HERE = Path(__file__).resolve().parent
MODES = ('operator_snapshot', 'root_snapshot', 'operator_historical', 'root_historical')
SELECTED_COLUMNS = ('hostname', 'server', 'ca', 'certs')
SQL_MEMBER_NAME = 'crawler.sql.gz'
SCHEMA_PREFIX_BYTES = 2 * 1024 * 1024
DATES = {
    'local': ('2024-05-01', '2025-03-01'),
    'temporal': ('2024-04-01', '2025-04-01'),
}


def archive_name(date):
    year, month, day = date.split('-')
    return f'{day}-{month}-{year}.zip'


def _schema_columns(archive, schema_parser):
    with archive.open(SQL_MEMBER_NAME) as compressed, gzip.GzipFile(fileobj=compressed) as sql:
        prefix = sql.read(SCHEMA_PREFIX_BYTES).decode('utf-8', errors='replace')
    schema = schema_parser.summarize_schema(prefix)
    tables = [item for item in schema['schema_tables'] if item['table'] == 'results']
    if len(tables) != 1:
        raise ValueError('Expected a unique results table')
    return [column for column, _ in tables[0]['columns']]


def read_rows(path, core, schema_parser, *, selected=None):
    with zipfile.ZipFile(path) as archive:
        columns = _schema_columns(archive, schema_parser)
        with archive.open(SQL_MEMBER_NAME) as compressed, gzip.GzipFile(fileobj=compressed) as sql:
            yield from core.iter_rows(sql, columns, selected=selected)


def exact_mapper(source, core):
    records = defaultdict(list)
    with (source / 'ccadb_matching_records.csv').open(encoding='utf-8', newline='') as stream:
        for row in csv.DictReader(stream):
            digest = row['SHA-256 Fingerprint'].replace(':', '').upper()
            records[digest].append(row)

    @functools.lru_cache(maxsize=None)
    def owner(fp, issuer, date, mode):
        dot = date.replace('-', '.')
        candidates = {
            (row['CA Owner'] if mode.startswith('root') else
             row['Subordinate CA Owner'] or row['CA Owner']).strip().casefold()
            for row in records.get(fp, ())
            if row['Valid From (GMT)'] and row['Valid To (GMT)']
            and row['Valid From (GMT)'] <= dot <= row['Valid To (GMT)']
        } - {''}
        cn = core.field(issuer, 'CN') or ''
        if (
            mode.endswith('historical')
            and date < '2025-01-29'
            and cn.startswith('Entrust ')
            and candidates == {'sectigo'}
        ):
            return 'entrust'
        return next(iter(candidates)) if len(candidates) == 1 else ''

    return owner


def mapping_status(by_name, by_fingerprint):
    if by_name and by_fingerprint:
        return 'agree' if by_name == by_fingerprint else 'disagree'
    if by_name:
        return 'name_only'
    return 'exact_only' if by_fingerprint else 'neither'


class Cohort:
    def __init__(self):
        self.n = 0
        self.counts = defaultdict(lambda: [Counter(), Counter()])
        self.quality = [Counter(), Counter()]
        self.mapping = defaultdict(Counter)
        self.composition = Counter()

    def add(self, before, after, dates, name_owner, exact_owner):
        self.n += 1
        self.composition[before[0] + '_to_' + after[0]] += 1
        for i, (record, date) in enumerate(zip((before, after), dates)):
            _, issuer, chain, quality = record
            self.quality[i][quality] += 1
            if chain:
                self.counts['issuer_key'][i][chain[0]] += 1
                if chain[1]:
                    self.counts['issuer_certificate'][i][chain[1]] += 1
            for mode in MODES:
                name = name_owner(issuer, date, mode)
                exact = exact_owner(chain[2], issuer, date, mode) if chain and chain[2] else ''
                if name:
                    self.counts['name_' + mode][i][name] += 1
                if exact:
                    self.counts['exact_' + mode][i][exact] += 1
                self.mapping[f'{mode}_{i}'][mapping_status(name, exact)] += 1

    def summarize(self, summarize):
        if self.n == 0:
            return {'n': 0}
        measures = ['issuer_key', 'issuer_certificate'] + [
            prefix + mode for prefix in ('name_', 'exact_') for mode in MODES
        ]
        return {
            'n': self.n,
            'metrics': {measure: summarize(self.counts[measure], self.n) for measure in measures},
            'quality': [dict(counter) for counter in self.quality],
            'mapping': {key: dict(value) for key, value in self.mapping.items()},
            'header_composition': dict(self.composition),
        }


class OwnerChangeAccounting:
    def __init__(self):
        self.counts = {
            status: [Counter(), Counter()] for status in ('stable_owner', 'changed_owner')
        }
        self.n = Counter()

    def add(self, before, after, dates, exact_owner):
        old, new = before[2], after[2]
        if not old or not new or not old[2] or not new[2]:
            self.n['unresolved'] += 1
            return
        first = exact_owner(old[2], before[1], dates[0], 'operator_snapshot')
        last = exact_owner(new[2], after[1], dates[1], 'operator_snapshot')
        if not first or not last:
            self.n['unresolved'] += 1
            return
        status = 'stable_owner' if first == last else 'changed_owner'
        self.n[status] += 1
        self.counts[status][0][old[0]] += 1
        self.counts[status][1][new[0]] += 1

    def result(self, summarize):
        stable, changed = self.counts['stable_owner'], self.counts['changed_owner']
        n = self.n['stable_owner'] + self.n['changed_owner']
        if not n or not self.n['stable_owner']:
            return {'counts': dict(self.n), 'complete_cases': n}

        def hhi(counts):
            assert counts.total() == n
            return sum(count * count for count in counts.values()) / n**2

        start = hhi(stable[0] + changed[0])
        end = hhi(stable[1] + changed[1])
        stable_first = hhi(stable[1] + changed[0])
        changed_first = hhi(stable[0] + changed[1])
        # Average both replacement orders because HHI is nonlinear
        stable_effect = ((stable_first - start) + (end - changed_first)) / 2
        changed_effect = ((changed_first - start) + (end - stable_first)) / 2
        assert abs(stable_effect + changed_effect - (end - start)) < 1e-12
        return {
            'counts': dict(self.n), 'complete_cases': n,
            'complete_case_HHI': [start, end],
            'complete_case_change': end - start,
            'stable_owner_key_metrics': summarize(stable, self.n['stable_owner']),
            'stable_owner_contribution': stable_effect,
            'changed_owner_contribution': changed_effect,
        }


def gate(cohort, metric):
    if not cohort['n']:
        return {'status': 'insufficient_population'}
    n = cohort['n']
    key = cohort['metrics']['issuer_key']
    coverage = [count / n for count in key['known']]
    owner = [
        value['changes'][metric] for name, value in cohort['metrics'].items()
        if name.startswith(('name_', 'exact_'))
    ]
    owner_envelope = [min(pair[0] for pair in owner), max(pair[1] for pair in owner)]
    issuing = key['changes'][metric]
    eligible = n >= 10000 and min(coverage) >= .95
    if not eligible:
        status = 'insufficient_population_or_key_coverage'
    elif owner_envelope[0] > 0 and issuing[1] < 0:
        status = 'confirmed'
    elif owner_envelope[1] <= 0 or issuing[0] >= 0:
        status = 'opposite_or_no_change'
    else:
        status = 'inconclusive'
    return {
        'status': status,
        'metric': metric,
        'n': n,
        'key_coverage': coverage,
        'owner_change_envelope': owner_envelope,
        'key_change': issuing,
    }


def _index_baseline(rows, identity, materialize, core, stats):
    baseline = {}
    for row_number, (host, server, raw_issuer, pem) in enumerate(rows, 1):
        stats['rows'] = row_number
        if row_number % 100_000 == 0:
            print('Baseline parsed', row_number, flush=True)
        site_id = identity(host)
        if site_id is None:
            continue
        if site_id in baseline:
            baseline[site_id] = None
            stats['duplicates'] += 1
            continue
        issuer = core.issuer_label(raw_issuer)
        baseline[site_id] = materialize(server, issuer, pem) if issuer else None
    return baseline


def _matched_pairs(rows, baseline, identity, materialize, core, stats):
    seen = set()
    for row_number, (host, server, raw_issuer, pem) in enumerate(rows, 1):
        stats['rows'] = row_number
        if row_number % 100_000 == 0:
            print('Endpoint parsed', row_number, flush=True)
        site_id = identity(host)
        prior = baseline.get(site_id)
        if prior is None:
            continue
        if site_id in seen:
            raise ValueError('Duplicate endpoint hostname in the matched population; resolve before analysis')
        seen.add(site_id)
        issuer = core.issuer_label(raw_issuer)
        if issuer:
            yield prior, materialize(server, issuer, pem)


def _summarize_pairs(pairs, dates, name_owner, exact_owner, summarize):
    cohorts = {
        name: Cohort()
        for name in ('strict_pooled', 'strict_other', 'strict_cloudflare', 'excluded_disjoint')
    }
    accounting = OwnerChangeAccounting()
    for prior, post in pairs:
        # Only the recognized categories contribute to the strict matched cohorts
        if prior[0] == post[0] and prior[0] in ('cloudflare', 'other'):
            group = 'strict_' + prior[0]
            cohorts[group].add(prior, post, dates, name_owner, exact_owner)
            cohorts['strict_pooled'].add(prior, post, dates, name_owner, exact_owner)
            if group == 'strict_other':
                accounting.add(prior, post, dates, exact_owner)
        else:
            cohorts['excluded_disjoint'].add(prior, post, dates, name_owner, exact_owner)

    results = {name: cohort.summarize(summarize) for name, cohort in cohorts.items()}
    assert results['strict_pooled']['n'] == results['strict_other']['n'] + results['strict_cloudflare']['n']
    return results, accounting.result(summarize)


def _check_local_reference(results, reference_path):
    reference = json.loads(reference_path.read_text(encoding='utf-8'))
    for new_name, old_name in (
        ('strict_pooled', 'pooled'), ('strict_other', 'other'), ('strict_cloudflare', 'cloudflare')
    ):
        original = reference['groups'][old_name]
        current = results[new_name]
        if current['n'] != original['issuer_key']['n']:
            raise ValueError(f'Cohort size differs from the frozen analysis for {new_name}')
        for measure, stats in current['metrics'].items():
            expected = original[measure]
            if stats['known'] != expected['known'] or stats['changes'] != expected['changes']:
                raise ValueError(f'Concentration differs for {new_name}, {measure}')


def _wait_for_complete_zip(path):
    deadline = time.monotonic() + 20 * 60
    if not zipfile.is_zipfile(path):
        print('Baseline parsed; waiting for the endpoint ZIP to complete', flush=True)
    while not zipfile.is_zipfile(path) and time.monotonic() < deadline:
        time.sleep(10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase', choices=DATES, required=True)
    parser.add_argument('--source', type=Path, default=HERE.parent / 'webpki_matched_independent')
    parser.add_argument('--chain-source', type=Path, default=HERE.parent / 'webpki_chain_granularity')
    parser.add_argument('--archive-dir', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument(
        '--wait-for-endpoint', action='store_true',
        help='Allow the second ZIP to finish downloading during baseline processing',
    )
    args = parser.parse_args()

    source = args.source.resolve()
    archive_dir = args.archive_dir or source / 'archives'
    dates = DATES[args.phase]
    paths = [archive_dir / archive_name(date) for date in dates]
    required = paths[:1] if args.wait_for_endpoint else paths
    missing = [path.name for path in required if not zipfile.is_zipfile(path)]
    if missing:
        raise SystemExit('Missing or incomplete frozen-date archives: ' + ', '.join(missing))

    sys.path[:0] = [str(source), str(args.chain_source.resolve())]
    import inspect_schema as schema_parser
    import matched_replication as core
    from measure import summarize
    from verify_chain import verify_record

    warnings.filterwarnings('ignore', category=CryptographyDeprecationWarning)
    warnings.filterwarnings('ignore', message="Attribute's length must be.*", category=UserWarning)
    secret = secrets.token_bytes(16)

    def identity(host):
        host = host.strip().casefold().rstrip('.')
        if host in core.EMPTY:
            return None
        return hashlib.blake2b(host.encode(), key=secret, digest_size=16).digest()

    def materialize(server, issuer, pem):
        chain, quality = verify_record(pem, issuer, core, secret)
        return core.provider_label(server), issuer, chain, quality

    input_stats = [Counter(), Counter()]
    before_rows = read_rows(paths[0], core, schema_parser, selected=SELECTED_COLUMNS)
    baseline = _index_baseline(before_rows, identity, materialize, core, input_stats[0])
    if args.wait_for_endpoint:
        _wait_for_complete_zip(paths[1])
    if not zipfile.is_zipfile(paths[1]):
        raise SystemExit('The endpoint ZIP is incomplete')

    print('Baseline parsed; scanning endpoint', flush=True)
    after_rows = read_rows(paths[1], core, schema_parser, selected=SELECTED_COLUMNS)
    pairs = _matched_pairs(after_rows, baseline, identity, materialize, core, input_stats[1])
    results, accounting = _summarize_pairs(
        pairs, dates, core.make_mapper(), exact_mapper(source, core), summarize
    )
    if args.phase == 'local':
        _check_local_reference(results, args.chain_source / 'results.json')

    result = {
        'phase': args.phase,
        'dates': dates,
        'inputs': [dict(stats) for stats in input_stats],
        'cohorts': results,
        'gates': {
            'strict_pooled_top3': gate(results['strict_pooled'], 'top3_share'),
            'strict_other_HHI': gate(results['strict_other'], 'HHI'),
            'excluded_disjoint_top3': gate(results['excluded_disjoint'], 'top3_share'),
        },
        'other_owner_change_accounting': accounting,
    }
    output = args.output or HERE / f'{args.phase}_results.json'
    schema_parser.write_json(output, result)
    print(json.dumps(result['gates'], indent=2), flush=True)
    print('Accounting:', accounting, flush=True)


if __name__ == '__main__':
    main()
