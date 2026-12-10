"""Plot the Sectigo comparison and the broad-cohort concentration changes"""
import argparse
import json
from pathlib import Path

import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
EVENT_COLOR = '#146e79'
COMPARATOR_COLOR = '#b5633d'
ZERO_COLOR = '#323c47'


def plot_stable_ownership(axis, comparisons):
    categories = [
        ('root_stable', 'Unchanged root owner'),
        ('joint_stable', 'Unchanged root + subordinate'),
    ]
    roles = [
        ('event', 'Event root-owner group', EVENT_COLOR),
        ('comparator', 'Other stable groups', COMPARATOR_COLOR),
    ]
    for row, (category, _) in enumerate(categories):
        result = comparisons[category]
        for offset, (role, label, color) in enumerate(roles):
            y = row + (offset - .5) * .24
            if 'change' in result[role]:
                axis.barh(
                    y, result[role]['change'], height=.2, color=color,
                    label=label if row == 0 else '',
                )
            else:
                axis.text(0, y, 'Insufficient group', va='center', fontsize=9)
    axis.set_yticks(range(len(categories)), [label for _, label in categories])
    axis.set_ylim(1.55, -.55)
    axis.axvline(0, color=ZERO_COLOR, linewidth=.8)
    for threshold in (-.05, .05):
        axis.axvline(threshold, color='#8b9299', linewidth=.8, linestyle='--')
    axis.set_xlabel('Change in conditional issuer-key HHI')
    axis.set_title('Prespecified stable-ownership tests', fontweight='bold')
    axis.legend(loc='best', frameon=False)
    axis.grid(axis='x', alpha=.2)


def plot_broad_cohorts(axis, joint_accounting):
    cohorts = [
        ('all_matched', 'All matched'),
        ('strict_pooled', 'Strict pooled'),
        ('strict_other', 'Strict other'),
    ]
    metrics = [
        ('owner_HHI', 'Owner HHI', '#526b85'),
        ('key_HHI', 'Key HHI', COMPARATOR_COLOR),
        ('owner_minus_key', 'Owner–key gap', EVENT_COLOR),
    ]
    for row, (cohort, _) in enumerate(cohorts):
        changes = joint_accounting[cohort]['changes']
        for offset, (metric, label, color) in enumerate(metrics, start=-1):
            axis.barh(
                row + offset * .19, changes[metric], height=.16, color=color,
                label=label if row == 0 else None,
            )
    axis.set_yticks(range(len(cohorts)), [label for _, label in cohorts])
    axis.set_ylim(len(cohorts) - .45, -.55)
    axis.axvline(0, color=ZERO_COLOR, linewidth=.8)
    axis.set_xlabel('HHI change on paired complete cases')
    axis.set_title('Broader cohort scope diagnostics', fontweight='bold')
    axis.legend(loc='best', frameon=False)
    axis.grid(axis='x', alpha=.2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, default=HERE / 'results.json')
    parser.add_argument('--output', type=Path, default=HERE / 'hierarchy_results.png')
    args = parser.parse_args()
    result = json.loads(args.input.read_text())
    figure, axes = plt.subplots(1, 2, figsize=(12.5, 4.8), layout='constrained')
    plot_stable_ownership(axes[0], result['comparisons'])
    plot_broad_cohorts(axes[1], result['joint_accounting'])
    for axis in axes:
        axis.spines[['top', 'right']].set_visible(False)
    figure.suptitle(
        'April–December 2025 Web PKI concentration comparison',
        fontweight='bold', fontsize=14,
    )
    figure.savefig(args.output, dpi=180, facecolor='white')


if __name__ == '__main__':
    main()
