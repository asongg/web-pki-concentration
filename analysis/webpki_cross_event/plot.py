"""Plot the Amazon comparison and the broad-cohort concentration changes"""
import argparse
import json
from pathlib import Path

import matplotlib.pyplot as plt
from matplotlib.lines import Line2D

HERE = Path(__file__).resolve().parent
EVENT_COLOR = '#166e7a'
COMPARATOR_COLOR = '#b85e3a'


def interval(axis, y, limits, color):
    lower, upper = limits
    axis.errorbar(
        (lower + upper) / 2, y, xerr=(upper - lower) / 2, fmt='o', color=color,
        capsize=4, elinewidth=2, markersize=6,
    )


def plot_amazon(axis, event, audit):
    attributions = [
        ('exact', 'Exact registry owner'),
        ('reported_org', 'Reported issuer organization'),
        ('name', 'Issuer-name registry proxy'),
        ('diagnostic', 'Stable exact owners (exploratory)'),
    ]
    for row, (attribution, _) in enumerate(attributions):
        if attribution == 'diagnostic':
            interval(axis, row, audit['full_key_metrics']['changes']['HHI'], EVENT_COLOR)
            continue
        result = event['primary'][attribution]
        if 'change' in result['event']:
            interval(axis, row - .13, result['event']['change'], EVENT_COLOR)
        else:
            axis.text(
                -.45, row - .13, 'No resolved event group',
                color='#777777', va='center', fontsize=9,
            )
        if 'change' in result['comparator']:
            interval(axis, row + .13, result['comparator']['change'], COMPARATOR_COLOR)

    axis.set_yticks(range(len(attributions)), [label for _, label in attributions])
    axis.set_ylim(len(attributions) - .45, -.55)
    axis.axvline(0, color='#303840', linewidth=.8)
    axis.set_title('2022–2023 event cohort comparison', fontweight='bold')
    axis.set_xlabel('Change in conditional issuing-key HHI')
    handles = [
        Line2D([0], [0], marker='o', color=EVENT_COLOR, linestyle='', label='Event organization'),
        Line2D([0], [0], marker='o', color=COMPARATOR_COLOR, linestyle='', label='Other stable owners'),
    ]
    axis.legend(
        handles=handles, frameon=False, loc='lower center',
        bbox_to_anchor=(.5, -.23), ncol=2, fontsize=9,
    )
    axis.grid(axis='x', alpha=.2)


def plot_broad_cohorts(axis, prior, event):
    periods = [('2024–2025 discovery', prior), ('2022–2023 event', event)]
    metrics = [
        ('owner_HHI', 'Owner HHI', '#526b85'),
        ('key_HHI', 'Issuing-key HHI', COMPARATOR_COLOR),
        ('owner_minus_key', 'Owner–key gap', EVENT_COLOR),
    ]
    for row, (_, result) in enumerate(periods):
        changes = result['joint_accounting']['strict_other']['changes']
        for offset, (name, label, color) in enumerate(metrics, start=-1):
            axis.barh(
                row + offset * .20, changes[name], height=.16, color=color,
                label=label if row == 0 else None,
            )
    axis.set_yticks(range(len(periods)), [label for label, _ in periods])
    axis.set_ylim(1.6, -.6)
    axis.axvline(0, color='#303840', linewidth=.8)
    axis.set_title('Other-header cohort concentration', fontweight='bold')
    axis.set_xlabel('HHI change on paired complete cases')
    axis.legend(frameon=False, loc='best')
    axis.grid(axis='x', alpha=.2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--event', type=Path, default=HERE / 'event_results.json')
    parser.add_argument('--prior', type=Path, default=HERE / 'prior_results.json')
    parser.add_argument('--audit', type=Path, default=HERE / 'attribution_diagnostic_results.json')
    parser.add_argument('--output', type=Path, default=HERE / 'cross_event_results.png')
    args = parser.parse_args()
    event = json.loads(args.event.read_text())
    prior = json.loads(args.prior.read_text())
    audit = json.loads(args.audit.read_text())
    figure, axes = plt.subplots(1, 2, figsize=(12.5, 5.2), layout='constrained')
    plot_amazon(axes[0], event, audit)
    plot_broad_cohorts(axes[1], prior, event)
    for axis in axes:
        axis.spines[['top', 'right']].set_visible(False)
    figure.suptitle(
        'Web PKI concentration at organizational and issuing-key levels',
        fontsize=14, fontweight='bold',
    )
    figure.savefig(args.output, dpi=180, facecolor='white')


if __name__ == '__main__':
    main()
