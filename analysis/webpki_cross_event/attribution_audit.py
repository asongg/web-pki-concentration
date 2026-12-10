"""Compare root and subordinate attribution for the observed Amazon cohort"""
import argparse
import json
import secrets
import sys
import warnings
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
COLUMNS = ('hostname', 'ca', 'certs')
MODES = ('operator_snapshot', 'root_snapshot')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, default=HERE / 'attribution_diagnostic_results.json')
    args = parser.parse_args()
    sys.path[:0] = [str(HERE.parent / name) for name in (
        'webpki_matched_independent', 'webpki_chain_granularity', 'webpki_granularity_confirmation'
    )]
    import matched_replication as core
    import inspect_schema as schema_parser
    from confirm import archive_name, exact_mapper, read_rows
    from measure import summarize
    from verify_chain import verify_record
    from measure_event import EVENT_DATES, normalize_owner, reported_group, site_identity
    from cryptography.utils import CryptographyDeprecationWarning

    warnings.filterwarnings('ignore', category=CryptographyDeprecationWarning)
    warnings.filterwarnings('ignore', message="Attribute's length must be.*", category=UserWarning)
    mapper = exact_mapper(HERE.parent / 'webpki_matched_independent', core)
    secret = secrets.token_bytes(16)

    def collect(date, prior=None):
        rows = {}
        total = 0
        archive = args.archive_dir / archive_name(date)
        for host, raw, pem in read_rows(archive, core, schema_parser, selected=COLUMNS):
            total += 1
            if total % 100000 == 0:
                print(date, 'parsed', total, flush=True)
            issuer = core.issuer_label(raw)
            if not issuer or reported_group(core.reported_org(issuer)) != 'amazon':
                continue
            identity = site_identity(host, core.EMPTY, secret)
            if identity is None:
                continue
            if prior is not None and prior.get(identity) is None:
                continue
            if identity in rows:
                rows[identity] = None
                continue
            chain, _ = verify_record(pem, issuer, core, secret)
            owners = tuple(
                normalize_owner(mapper(chain[2], issuer, date, mode)) if chain and chain[2] else None
                for mode in MODES
            )
            rows[identity] = (chain[0] if chain else None, owners)
        print(date, 'complete', total, flush=True)
        return rows

    before = collect(EVENT_DATES[0])
    after = collect(EVENT_DATES[1], before)
    matched = 0
    stats = {mode: Counter() for mode in MODES}
    owner_counts = {mode: [Counter(), Counter()] for mode in MODES}
    stable_key_counts = {mode: [Counter(), Counter()] for mode in MODES}
    all_keys = [Counter(), Counter()]
    role_disagreements = [0, 0]
    for site, post in after.items():
        if post is None:
            continue
        pre = before[site]
        matched += 1
        for endpoint, (key, owners) in enumerate((pre, post)):
            if key:
                all_keys[endpoint][key] += 1
            if all(owners) and owners[0] != owners[1]:
                role_disagreements[endpoint] += 1
        for index, mode in enumerate(MODES):
            old, new = pre[1][index], post[1][index]
            for endpoint, label in enumerate((old, new)):
                if label:
                    stats[mode][f'known_{endpoint}'] += 1
                    owner_counts[mode][endpoint][label] += 1
            if old == new == 'amazon':
                stats[mode]['event_at_both'] += 1
            if not old or not new:
                stats[mode]['unresolved_owner'] += 1
            elif old != new:
                stats[mode]['changed_owner'] += 1
            else:
                stats[mode]['same_owner'] += 1
                for endpoint, (key, _) in enumerate((pre, post)):
                    if key:
                        stable_key_counts[mode][endpoint][key] += 1

    reference = json.loads((HERE / 'event_results.json').read_text())['primary']['reported_org']['event']
    if matched != reference['n'] or [sum(counts.values()) for counts in all_keys] != reference['known']:
        raise ValueError('Audit population differs from the frozen reported-organization cohort')
    key_metrics = summarize(all_keys, matched)
    if key_metrics['changes']['HHI'] != reference['change']:
        raise ValueError('Audit key HHI differs from the frozen reported-organization result')

    modes = {}
    for mode in MODES:
        stable = stats[mode]['same_owner']
        result = {
            'counts': dict(stats[mode]),
            'owner_metrics': summarize(owner_counts[mode], matched),
        }
        if stable:
            result['stable_owner_key_metrics'] = summarize(stable_key_counts[mode], stable)
        modes[mode] = result
    output = {
        'n': matched,
        'full_key_metrics': key_metrics,
        'operator_root_mapping_differ': role_disagreements,
        'modes': modes,
    }
    schema_parser.write_json(args.output, output)
    print(json.dumps(output, indent=2), flush=True)


if __name__ == '__main__':
    main()
