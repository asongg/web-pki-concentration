"""Plot confirmation intervals and the stable-owner HHI decomposition"""

import argparse
import json
from pathlib import Path

import matplotlib.pyplot as plt
from matplotlib.lines import Line2D

HERE = Path(__file__).resolve().parent
OWNER_COLOR = "#4b6884"
KEY_COLOR = "#b85e3a"


def interval(ax, y, bounds, scale, color):
    low, high = (value * scale for value in bounds)
    ax.errorbar(
        (low + high) / 2, y, xerr=(high - low) / 2,
        fmt="o", color=color, capsize=4, elinewidth=2,
    )


def label_panel(ax, labels, title, xlabel):
    ax.set_yticks(range(len(labels)), labels)
    ax.set_ylim(len(labels) - .45, -.55)
    ax.axvline(0, linewidth=.8, color="#313842")
    ax.set_title(title, fontweight="bold")
    ax.set_xlabel(xlabel)
    ax.grid(axis="x", alpha=.2)
    ax.spines[["top", "right"]].set_visible(False)


def comparison(ax, entries, title, xlabel, scale):
    for row, (_, gate) in enumerate(entries):
        interval(ax, row - .12, gate["owner_change_envelope"], scale, OWNER_COLOR)
        interval(ax, row + .12, gate["key_change"], scale, KEY_COLOR)
    label_panel(ax, [label for label, _ in entries], title, xlabel)


def plot_accounting(ax, periods):
    for row, (_, result) in enumerate(periods):
        accounting = result["other_owner_change_accounting"]
        ax.barh(
            row - .12, accounting["stable_owner_contribution"], height=.20,
            color="#146f79", label="Stable owner" if row == 0 else "",
        )
        ax.barh(
            row + .12, accounting["changed_owner_contribution"], height=.20,
            color="#a8aeb4", label="Changed owner" if row == 0 else "",
        )
    label_panel(
        ax,
        [label for label, _ in periods],
        "Other-header transition accounting",
        "Contribution to HHI change",
    )
    ax.legend(loc="lower left", frameon=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local", type=Path, default=HERE / "local_results.json")
    parser.add_argument("--temporal", type=Path, default=HERE / "temporal_results.json")
    parser.add_argument("--output", type=Path, default=HERE / "confirmation_results.png")
    args = parser.parse_args()
    local = json.loads(args.local.read_text(encoding="utf-8"))
    temporal = json.loads(args.temporal.read_text(encoding="utf-8"))
    periods = [("May 2024 – Mar 2025", local), ("Apr 2024 – Apr 2025", temporal)]

    figure, axes = plt.subplots(1, 3, figsize=(15, 5), layout="constrained")
    pooled_entries = [
        (label, result["gates"]["strict_pooled_top3"]) for label, result in periods
    ] + [
        ("Excluded, May–Mar", local["gates"]["excluded_disjoint_top3"]),
        ("Excluded, Apr–Apr", temporal["gates"]["excluded_disjoint_top3"]),
    ]
    comparison(
        axes[0], pooled_entries, "Pooled top-three share", "Change (percentage points)", 100
    )
    other_entries = [(label, result["gates"]["strict_other_HHI"]) for label, result in periods]
    comparison(axes[1], other_entries, "Other-header HHI", "Change in HHI", 1)
    plot_accounting(axes[2], periods)

    handles = [
        Line2D([0], [0], marker="o", color=OWNER_COLOR, linestyle="", label="CA owner (all 8 conventions)"),
        Line2D([0], [0], marker="o", color=KEY_COLOR, linestyle="", label="Verified issuer key"),
    ]
    figure.legend(handles=handles, loc="outside lower center", ncol=2, frameon=False)
    figure.suptitle(
        "Separate-date validation of Web PKI concentration reversals", fontsize=15, fontweight="bold"
    )
    figure.savefig(args.output, dpi=180, facecolor="white")
    plt.close(figure)


if __name__ == "__main__":
    main()
