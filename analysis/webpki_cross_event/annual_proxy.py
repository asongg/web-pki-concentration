"""Measure the independent HTTP Archive issuer-name proxy"""
import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

from measure_event import normalize_owner

HERE = Path(__file__).resolve().parent
REGISTRY_DIR = HERE.parent / 'webpki_matched_independent'
DATES = ('2022-06-01', '2023-07-01')


def read_registry(path):
    registry = defaultdict(list)
    with path.open(newline='', encoding='utf-8-sig') as stream:
        for row in csv.DictReader(stream):
            registry[row['Certificate Name']].append(row)
    return registry


def owner_candidates(rows, date):
    registry_date = date.replace('-', '.')
    candidates = set()
    for row in rows:
        valid_from, valid_to = row['Valid From (GMT)'], row['Valid To (GMT)']
        if not valid_from or not valid_to or not valid_from <= registry_date <= valid_to:
            continue
        label = row['Subordinate CA Owner'] or row['CA Owner']
        owner = normalize_owner(label.strip().casefold())
        if owner:
            candidates.add(owner)
    return candidates


def attribution_quality(name, owners):
    if len(owners) > 1:
        return 'ambiguous_including_event' if 'amazon' in owners else 'ambiguous_other'
    if not owners:
        return 'no_valid_registry_match' if name else 'blank_display_name'
    return 'resolved'


def hhi(counts):
    total = sum(counts.values())
    return sum(count**2 for count in counts.values()) / total**2


def summarize_client(counts, totals, mapped, quality):
    before, after = counts
    event_counts = [sum(endpoint['amazon'].values()) for endpoint in counts]
    result = {
        'total_https_pages': totals,
        'registry_mapping_coverage': [known / total for known, total in zip(mapped, totals)],
        'event_n': event_counts,
    }
    if not all(event_counts):
        return {
            **result,
            'attribution_quality': [dict(endpoint) for endpoint in quality],
            'status': 'unavailable_event_group',
        }

    comparator = (before.keys() & after.keys()) - {'amazon'}
    baseline_counts = {owner: sum(before[owner].values()) for owner in comparator}
    denominator = sum(count**2 for count in baseline_counts.values())
    weights = {owner: count**2 / denominator for owner, count in baseline_counts.items()}
    event = [hhi(endpoint['amazon']) for endpoint in counts]
    other = [
        sum(weights[owner] * hhi(endpoint[owner]) for owner in comparator)
        for endpoint in counts
    ]
    event_change = event[1] - event[0]
    comparator_change = other[1] - other[0]
    contrast = event_change - comparator_change
    return {
        **result,
        'comparator_n': [sum(sum(endpoint[owner].values()) for owner in comparator) for endpoint in counts],
        'comparator_owners': len(comparator),
        'event_issuer_name_HHI': event,
        'comparator_conditional_name_HHI': other,
        'event_change': event_change,
        'comparator_change': comparator_change,
        'change_contrast': contrast,
        'descriptive_material_threshold': event_change <= -.05 and contrast <= -.05,
    }


def measure(data, registry):
    counts = defaultdict(lambda: [defaultdict(Counter), defaultdict(Counter)])
    totals = defaultdict(lambda: [0, 0])
    mapped = defaultdict(lambda: [0, 0])
    expected = defaultdict(set)
    quality = defaultdict(lambda: [Counter(), Counter()])
    with data.open(newline='', encoding='utf-8-sig') as stream:
        for row in csv.DictReader(stream):
            date = row['date']
            if date not in DATES:
                continue
            client, issuer = row['client'], row['issuer']
            endpoint = DATES.index(date)
            frequency = int(row['freq'])
            expected[client, endpoint].add(int(row['total_https_pages']))
            totals[client][endpoint] += frequency
            owners = owner_candidates(registry.get(issuer, ()), date)
            quality[client][endpoint][attribution_quality(issuer, owners)] += frequency
            if len(owners) == 1:
                owner = next(iter(owners))
                mapped[client][endpoint] += frequency
                counts[client][endpoint][owner][issuer] += frequency

    clients = {}
    for client, client_totals in totals.items():
        for endpoint, total in enumerate(client_totals):
            if total <= 0 or expected[client, endpoint] != {total}:
                raise ValueError(f'Unexpected HTTPS page total for {client} on {DATES[endpoint]}')
        clients[client] = summarize_client(counts[client], client_totals, mapped[client], quality[client])
    return {
        'dates': DATES,
        'identity': 'reported issuer display name',
        'design': 'annual cross-sectional aggregate',
        'clients': clients,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--input', type=Path,
        default=HERE.parent / 'webpki_aggregate_feasibility_pilot' / 'issuer_annual_counts.csv',
    )
    parser.add_argument('--registry', type=Path, default=REGISTRY_DIR / 'ccadb_matching_records.csv')
    parser.add_argument('--output', type=Path, default=HERE / 'annual_proxy_results.json')
    args = parser.parse_args()
    sys.path.insert(0, str(REGISTRY_DIR))
    from inspect_schema import write_json

    result = measure(args.input, read_registry(args.registry))
    write_json(args.output, result)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
