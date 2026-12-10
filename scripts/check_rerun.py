"""Compare a regenerated JSON result against the saved reference"""

import argparse
import json
import math
from pathlib import Path

ANALYSIS = Path(__file__).resolve().parents[1] / 'analysis'
REFERENCES = {
    'discovery': 'webpki_granularity_confirmation/local_results.json',
    'temporal': 'webpki_granularity_confirmation/temporal_results.json',
    'amazon': 'webpki_cross_event/attribution_diagnostic_results.json',
    'amazon-broad': 'webpki_cross_event/event_results.json',
    'sectigo': 'webpki_hierarchy_confirmation/results.json',
    'retirement': 'amazon_retirement.json',
}


def differences(expected, actual, path='result'):
    if isinstance(expected, dict) and isinstance(actual, dict):
        for key in sorted(expected.keys() - actual.keys()):
            yield f'{path}.{key}: missing'
        for key in sorted(actual.keys() - expected.keys()):
            yield f'{path}.{key}: unexpected'
        for key in sorted(expected.keys() & actual.keys()):
            yield from differences(expected[key], actual[key], f'{path}.{key}')
    elif isinstance(expected, list) and isinstance(actual, list):
        if len(expected) != len(actual):
            yield f'{path}: expected {len(expected)} items, found {len(actual)}'
        for index, (left, right) in enumerate(zip(expected, actual)):
            yield from differences(left, right, f'{path}[{index}]')
    elif isinstance(expected, float) and type(actual) in (int, float):
        if not math.isclose(expected, actual, rel_tol=1e-10, abs_tol=1e-12):
            yield f'{path}: expected {expected!r}, found {actual!r}'
    elif type(expected) is not type(actual) or expected != actual:
        yield f'{path}: expected {expected!r}, found {actual!r}'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('experiment', choices=REFERENCES)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    reference = ANALYSIS / REFERENCES[args.experiment]
    try:
        expected = json.loads(reference.read_text(encoding='utf-8'))
        actual = json.loads(args.output.read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        raise SystemExit(f'Cannot compare {reference.name} and {args.output}: {error}') from error

    errors = list(differences(expected, actual))
    if errors:
        raise SystemExit('\n'.join([*errors[:25], f'{len(errors)} difference(s)']))
    print(f'{args.experiment}: matches the shipped reference')


if __name__ == '__main__':
    main()
