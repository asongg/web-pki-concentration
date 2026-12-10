"""Measure the Sectigo transition with fixed registry ownership"""
import argparse
import csv
import functools
import hashlib
import json
import secrets
import sys
import warnings
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATES = ('2025-04-01', '2025-12-01')
ROOT_ALIASES = {'sectigo', 'sectigo (europe)'}
ORG_ALIASES = {'sectigo', 'sectigo limited', 'sectigo (europe)', 'sectigo europe limited',
               'comodo ca', 'comodo ca limited', 'comodo ca ltd'}
REGISTRY_SHA256 = '731818fc9831ae50eaedeab50d74af0c389ad8ca2525111ac3f1c94e0bcb799c'
MIRROR_SHA256 = '0cb5aab5412c20c0a07145e1279dbc8972961db0639f058ac80c0a64e6d361f2'


def normalized(label):
    return 'sectigo' if label in ROOT_ALIASES else label


class Registry:
    def __init__(self, path, core):
        with path.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        if digest not in (REGISTRY_SHA256, MIRROR_SHA256):
            raise ValueError('Registry must match the frozen export or pinned 2026-11-27 mirror')
        self.core = core
        self.by_fp = defaultdict(list)
        self.by_name = defaultdict(list)
        with path.open(newline='', encoding='utf-8-sig') as stream:
            for row in csv.DictReader(stream):
                for column in ('Valid From (GMT)', 'Valid To (GMT)'):
                    row[column] = row[column].replace('-', '.')
                self.by_fp[row['SHA-256 Fingerprint'].replace(':', '').upper()].append(row)
                self.by_name[row['Certificate Name']].append(row)

    @staticmethod
    def resolve(rows, date, mode):
        registry_date = date.replace('-', '.')
        candidates = {
            (row['CA Owner'] if mode.startswith('root') else
             row['Subordinate CA Owner'] or row['CA Owner']).strip().casefold()
            for row in rows
            if row['Valid From (GMT)'] and row['Valid To (GMT)']
            and row['Valid From (GMT)'] <= registry_date <= row['Valid To (GMT)']
        } - {''}
        return next(iter(candidates)) if len(candidates) == 1 else ''

    @functools.lru_cache(maxsize=None)
    def exact(self, fingerprint, issuer, date, mode):
        return self.resolve(self.by_fp.get(fingerprint, ()), date, mode)

    @functools.lru_cache(maxsize=None)
    def name(self, issuer, date, mode):
        cn = self.core.field(issuer, 'CN') or ''
        return self.resolve(self.by_name.get(cn, ()), date, mode)


class ConditionalHHI:
    def __init__(self):
        self.n = Counter()
        self.keys = defaultdict(lambda: [Counter(), Counter()])

    def add(self, group, keys):
        if not all(keys):
            raise ValueError('Exact owner pairing requires verified keys')
        self.n[group] += 1
        for i, key in enumerate(keys):
            self.keys[group][i][key] += 1

    def result(self):
        total = sum(self.n.values())
        if not total:
            return {'n': 0, 'groups': 0}
        denominator = sum(v * v for v in self.n.values())
        hhi = []
        for i in range(2):
            assert all(sum(self.keys[g][i].values()) == count for g, count in self.n.items())
            hhi.append(sum(v * v for g in self.n for v in self.keys[g][i].values()) / denominator)
        return {'n': total, 'groups': len(self.n), 'conditional_HHI': hhi, 'change': hhi[1] - hhi[0]}


class Quality:
    def __init__(self):
        self.n = 0
        self.known = [Counter(), Counter()]
        self.event_root = [0, 0]
        self.root_operator_differ = [0, 0]
        self.root_pair_stable = 0
        self.joint_pair_stable = 0

    def add(self, keys, roots, operators):
        self.n += 1
        for i in range(2):
            self.known[i]['key'] += int(bool(keys[i]))
            self.known[i]['root'] += int(bool(roots[i]))
            self.known[i]['operator'] += int(bool(operators[i]))
            self.event_root[i] += int(roots[i] == 'sectigo')
            self.root_operator_differ[i] += int(bool(roots[i] and operators[i]) and roots[i] != operators[i])
        if roots[0] and roots[0] == roots[1]:
            self.root_pair_stable += 1
            if operators[0] and operators[0] == operators[1]:
                self.joint_pair_stable += 1

    def result(self):
        if not self.n:
            return {'n': 0, 'passes': False}
        coverage = [
            {metric: count / self.n for metric, count in counts.items()}
            for counts in self.known
        ]
        passes = all(rate >= .95 for endpoint in coverage for rate in endpoint.values())
        return {'n': self.n, 'known': [dict(c) for c in self.known], 'coverage': coverage,
                'event_root_attribution': self.event_root,
                'root_operator_differ': self.root_operator_differ,
                'root_pair_stable': self.root_pair_stable, 'joint_pair_stable': self.joint_pair_stable,
                'passes': passes}


def compare(event, comparator):
    result = {'event': event, 'comparator': comparator}
    if not event['n'] or not comparator['n']:
        return {**result, 'status': 'insufficient_population'}
    event_change = event['change']
    contrast = event_change - comparator['change']
    direction = (event_change > 0) - (event_change < 0)
    checks = {
        'population': event['n'] >= 1000 and comparator['n'] >= 10000,
        'material_event_change': abs(event_change) >= .05,
        'material_contrast_same_direction': direction * contrast >= .05,
    }
    return {**result, 'event_minus_comparator': contrast, 'direction': direction,
            'checks': checks, 'status': 'confirmed' if all(checks.values()) else 'not_confirmed'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive-dir', type=Path, required=True)
    parser.add_argument('--registry', type=Path, required=True)
    parser.add_argument('--output', type=Path, default=HERE / 'results.json')
    parser.add_argument('--stream-downloads', action='store_true')
    args = parser.parse_args()
    sys.path[:0] = [str(HERE.parent / name) for name in (
        'webpki_matched_independent', 'webpki_chain_granularity',
        'webpki_granularity_confirmation', 'webpki_cross_event')]
    import matched_replication as core
    import inspect_schema as schema
    from confirm import archive_name, read_rows, Cohort, gate
    from verify_chain import verify_record
    from measure import summarize
    from measure_event import (
        COHORT_LABELS, SNAPSHOT_COLUMNS, JointAccounting, cohort_labels,
        exact_attribution, index_snapshot,
    )
    from stream_archive import read_rows_streaming
    from cryptography.utils import CryptographyDeprecationWarning
    warnings.filterwarnings('ignore', category=CryptographyDeprecationWarning)
    warnings.filterwarnings('ignore', message="Attribute's length must be.*", category=UserWarning)
    registry = Registry(args.registry, core)
    paths = [args.archive_dir / archive_name(date) for date in DATES]
    if not zipfile.is_zipfile(paths[0]):
        raise SystemExit('Missing complete frozen baseline')
    if not args.stream_downloads and not zipfile.is_zipfile(paths[1]):
        raise SystemExit('Missing complete frozen endpoint')
    row_reader = read_rows_streaming if args.stream_downloads else read_rows
    secret = secrets.token_bytes(16)
    stats = [Counter(), Counter()]

    baseline_rows = read_rows(paths[0], core, schema, selected=SNAPSHOT_COLUMNS)
    baseline = index_snapshot(baseline_rows, core, verify_record, secret, stats[0])
    print('Baseline complete; scanning endpoint', flush=True)
    endpoint_rows = row_reader(paths[1], core, schema, selected=SNAPSHOT_COLUMNS)
    endpoint = index_snapshot(endpoint_rows, core, verify_record, secret, stats[1], baseline=baseline)

    quality = Quality()
    reported_quality = Quality()
    reported_counts = [Counter(), Counter()]
    cohorts = {label: Cohort() for label in COHORT_LABELS}
    joint_accounting = {label: JointAccounting() for label in cohorts}
    conditional = {kind: {role: ConditionalHHI() for role in ('event', 'comparator')}
                   for kind in ('root_stable', 'joint_stable')}

    def owner(record, date, mode):
        return normalized(exact_attribution(record, date, registry.exact, mode) or '')

    for site, after in endpoint.items():
        if after is None:
            continue
        before = baseline[site]
        pair = (before, after)
        chains = tuple(row[2] for row in pair)
        keys = tuple(chain[0] if chain else None for chain in chains)
        roots = tuple(owner(row, date, 'root_snapshot') for row, date in zip(pair, DATES))
        operators = tuple(owner(row, date, 'operator_snapshot') for row, date in zip(pair, DATES))
        quality.add(keys, roots, operators)

        if all(core.reported_org(row[1]) in ORG_ALIASES for row in pair):
            reported_quality.add(keys, roots, operators)
            for i, key in enumerate(keys):
                if key:
                    reported_counts[i][key] += 1

        if roots[0] and roots[0] == roots[1]:
            role = 'event' if roots[0] == 'sectigo' else 'comparator'
            conditional['root_stable'][role].add(roots[0], keys)
            if operators[0] and operators[0] == operators[1]:
                conditional['joint_stable'][role].add((roots[0], operators[0]), keys)

        for label in cohort_labels(before[0], after[0]):
            cohorts[label].add(before, after, DATES, registry.name, registry.exact)
            joint_accounting[label].add(operators, chains)

    comparisons = {kind: compare(groups['event'].result(), groups['comparator'].result())
                   for kind, groups in conditional.items()}
    overall = quality.result()
    reported = reported_quality.result()
    reported_metric = summarize(reported_counts, reported['n']) if reported['n'] else {}
    root_direction = comparisons['root_stable'].get('direction')
    joint_direction = comparisons['joint_stable'].get('direction')
    direction_agreement = root_direction in (-1, 1) and root_direction == joint_direction
    passed = (
        overall['passes'] and reported['passes'] and reported['n'] >= 1000
        and direction_agreement
        and all(group['status'] == 'confirmed' for group in comparisons.values())
    )
    broad = {label: cohort.summarize(summarize) for label, cohort in cohorts.items()}
    result = {
        'dates': DATES, 'input_stats': [dict(counts) for counts in stats],
        'overall_quality': overall, 'reported_event_quality': reported,
        'reported_event_key_metrics': reported_metric,
        'comparisons': comparisons, 'direction_agreement': direction_agreement,
        'primary_pass': passed, 'broad_metrics': broad,
        'broad_reversal_gates': {
            'strict_pooled_top3': gate(broad['strict_pooled'], 'top3_share'),
            'strict_other_HHI': gate(broad['strict_other'], 'HHI'),
        },
        'joint_accounting': {label: cohort.summarize() for label, cohort in joint_accounting.items()},
    }
    schema.write_json(args.output, result)
    print(json.dumps({
        label: summary for label, summary in result.items()
        if label not in ('broad_metrics', 'joint_accounting')
    }, indent=2), flush=True)


if __name__ == '__main__':
    main()
