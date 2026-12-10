"""Regenerate report figures and tables from the saved aggregate results"""

import argparse
import csv
import json
from pathlib import Path
from typing import NamedTuple

from matplotlib import rc_context
from matplotlib.figure import Figure

ROOT = Path(__file__).resolve().parents[1]
ANALYSIS = ROOT / 'analysis'
OWNER_COLOR = '#285a88'
KEY_COLOR = '#984b36'
FIGURE_STYLE = {
    'font.size': 9,
    'pdf.fonttype': 42,
    'axes.spines.top': False,
    'axes.spines.right': False,
}


class BroadWindow(NamedTuple):
    start: str
    end: str
    sites: int
    owner_bounds: list[float]
    key_bounds: list[float]


class EventHHI(NamedTuple):
    name: str
    sites: int
    before: float
    after: float

    @property
    def relative_change(self):
        return self.after / self.before - 1


def load_result(name):
    return json.loads((ANALYSIS / name).read_text(encoding='utf-8'))


def write_csv(path, columns, rows):
    with path.open('w', encoding='utf-8', newline='') as stream:
        writer = csv.writer(stream)
        writer.writerow(columns)
        writer.writerows(rows)


def summarize_windows():
    windows = []
    decomposition = []
    largest_keys = []
    for phase in ('local', 'temporal'):
        run = load_result(f'webpki_granularity_confirmation/{phase}_results.json')
        start, end = run['dates']
        gate = run['gates']['strict_other_HHI']
        if gate['status'] != 'confirmed':
            raise ValueError(f'The stable-other HHI reversal did not pass for {phase}')
        windows.append(BroadWindow(start, end, gate['n'], gate['owner_change_envelope'], gate['key_change']))

        accounting = run['other_owner_change_accounting']
        stable = accounting['stable_owner_contribution']
        changed = accounting['changed_owner_contribution']
        total_change = accounting['complete_case_change']
        if abs(stable + changed - total_change) >= 1e-12:
            raise ValueError(f'Key-HHI contributions do not sum to the observed change for {phase}')
        decomposition.append((
            start, end, accounting['complete_cases'], accounting['counts']['stable_owner'],
            stable, changed, stable / total_change,
        ))

        before, after = run['cohorts']['strict_other']['metrics']['issuer_key']['endpoint_metrics']
        largest_keys.append((f'{start} to {end}', *before['largest_share'], *after['largest_share']))

    if [round(row[-1] * 100, 2) for row in decomposition] != [99.16, 99.37]:
        raise ValueError('Stable-owner contributions differ from the reported percentages')
    return windows, decomposition, largest_keys


def summarize_events():
    amazon = load_result('webpki_cross_event/attribution_diagnostic_results.json')
    sectigo = load_result('webpki_hierarchy_confirmation/results.json')
    if amazon['n'] != 17_987 or any(
        mode['counts']['same_owner'] != amazon['n'] for mode in amazon['modes'].values()
    ):
        raise ValueError('The Amazon cohort differs from the reported stable-owner population')
    event = sectigo['comparisons']['joint_stable']['event']
    comparator = sectigo['comparisons']['joint_stable']['comparator']
    if not sectigo['primary_pass'] or event['n'] != 25_092 or comparator['n'] != 344_540:
        raise ValueError('The Sectigo confirmation differs from the reported cohorts')

    before, after = amazon['full_key_metrics']['endpoint_metrics']
    amazon_largest = ('Amazon', *before['largest_share'], *after['largest_share'])
    summaries = [
        EventHHI('Amazon', amazon['n'], before['HHI'][0], after['HHI'][0]),
        EventHHI('Sectigo', event['n'], *event['conditional_HHI']),
        EventHHI('Other CA groups', comparator['n'], *comparator['conditional_HHI']),
    ]
    if round(amazon_largest[-1] * 100, 1) != 46.1:
        raise ValueError('Amazon largest-key share differs from the reported percentage')
    if [round(-event.relative_change * 100, 1) for event in summaries] != [60.9, 48.6, 1.7]:
        raise ValueError('Issuing-key HHI changes differ from the reported percentages')

    return summaries, amazon_largest


def summarize_retirement():
    retirement = load_result('amazon_retirement.json')
    snapshots = sorted(retirement.items())
    if (
        [result['exact_incident_chain'] for _, result in snapshots] != [26_839, 23]
        or retirement['2023-05-30']['within_printed_leaf_dates'] != 2
    ):
        raise ValueError('Retirement counts differ from the reported results')

    rows = []
    for date, result in snapshots:
        population = result['amazon_labeled']
        presentations = result['exact_incident_chain']
        rows.append((date, population, presentations, presentations / population,
                     result['within_printed_leaf_dates']))
    return rows


def write_tables(output, windows, decomposition, largest_keys, events, retirement):
    write_csv(
        output / 'broad_hhi.csv',
        ('start', 'end', 'n', 'owner_low', 'owner_high', 'key_low', 'key_high'),
        [(run.start, run.end, run.sites, *run.owner_bounds, *run.key_bounds) for run in windows],
    )
    write_csv(
        output / 'decomposition.csv',
        ('start', 'end', 'complete_cases', 'stable_sites', 'stable_effect', 'changed_effect', 'stable_fraction'),
        decomposition,
    )
    write_csv(
        output / 'largest_key.csv',
        ('cohort', 'before_low', 'before_high', 'after_low', 'after_high'),
        largest_keys,
    )
    write_csv(
        output / 'events.csv',
        ('cohort', 'n', 'before_hhi', 'after_hhi', 'relative_change'),
        [(*event, event.relative_change) for event in events],
    )
    write_csv(
        output / 'retirement.csv',
        ('date', 'amazon_labeled', 'verified_old', 'verified_old_share', 'within_printed_leaf_dates'),
        retirement,
    )


def plot_broad_windows(path, windows):
    figure = Figure(figsize=(3.4, 2.1), layout='constrained')
    axis = figure.subplots()
    for index, window in enumerate(windows):
        midpoint = 1 - index
        ranges = (
            (midpoint + .15, window.owner_bounds, OWNER_COLOR, 'CA owner'),
            (midpoint - .15, window.key_bounds, KEY_COLOR, 'Issuing key'),
        )
        for y, bounds, color, label in ranges:
            axis.plot(bounds, [y, y], marker='|', lw=2, color=color, label=label if index == 0 else None)
    axis.axvline(0, ls=':', color='0.35', lw=1)
    axis.set(
        yticks=[1, 0], yticklabels=['May 2024–Mar 2025', 'Apr 2024–Apr 2025'],
        ylim=(-.42, 1.42), xlim=(-.2, .05), xlabel='Change in HHI',
    )
    axis.legend(loc='upper left', bbox_to_anchor=(-.13, 1.25), ncol=2, frameon=False)
    figure.savefig(path)


def plot_events(path, events):
    figure = Figure(figsize=(3.4, 2.15), layout='constrained')
    axis = figure.subplots()
    for index, event in enumerate(events):
        y = 2 - index
        axis.plot([event.before, event.after], [y, y], lw=1.2, color='0.5', zorder=1)
        axis.scatter(
            event.before, y, facecolors='white', edgecolors=OWNER_COLOR,
            label='Before' if index == 0 else None, zorder=2,
        )
        axis.scatter(
            event.after, y, marker='D', color=KEY_COLOR,
            label='After' if index == 0 else None, zorder=3,
        )
    axis.set(
        yticks=[2, 1, 0], yticklabels=[event.name for event in events], ylim=(-.4, 2.4),
        xlim=(0, 1.05), xlabel='Issuing-key HHI',
    )
    axis.legend(loc='upper left', bbox_to_anchor=(0, 1.22), ncol=2, frameon=False)
    figure.savefig(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / 'build')
    output = parser.parse_args().output
    output.mkdir(parents=True, exist_ok=True)

    windows, decomposition, largest_keys = summarize_windows()
    events, amazon_largest = summarize_events()
    retirement = summarize_retirement()
    write_tables(output, windows, decomposition, [*largest_keys, amazon_largest], events, retirement)
    with rc_context(FIGURE_STYLE):
        plot_broad_windows(output / 'broad_hhi.pdf', windows)
        plot_events(output / 'event_hhi.pdf', events)
    print(f'Figures and tables written to {output}')


if __name__ == '__main__':
    main()
