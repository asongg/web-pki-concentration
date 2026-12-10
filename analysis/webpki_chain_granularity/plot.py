"""Plot concentration changes across CA identity levels"""

import argparse
import json
from pathlib import Path

import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
MEASURES = (
    ("name_operator_snapshot", "CA operator (name mapping)"),
    ("exact_operator_snapshot", "CA operator (exact certificate)"),
    ("issuer_key", "Direct issuer public key"),
    ("issuer_certificate", "Direct issuer certificate"),
    ("terminal_presented_key", "Terminal presented CA key"),
)
PANELS = (
    ("cloudflare", "Cloudflare-labelled"),
    ("other", "Other stable headers"),
    ("pooled", "Full matched pool"),
)
METRICS = (
    ("HHI", 1, "Change in HHI"),
    ("top3_share", 100, "Change in top-three share (pp)"),
)


def plot_panel(ax, measures, metric, scale, xlabel):
    for position, (measure, _) in enumerate(MEASURES):
        low, high = measures[measure]["changes"][metric]
        low, high = low * scale, high * scale
        if low > 0:
            color = "#157786"
        elif high < 0:
            color = "#aa583b"
        else:
            color = "#6f7881"
        ax.errorbar(
            (low + high) / 2, position, xerr=(high - low) / 2,
            fmt="o", capsize=4, color=color,
        )
    ax.set(xlabel=xlabel, yticks=range(len(MEASURES)), yticklabels=[label for _, label in MEASURES])
    ax.axvline(0, color="#3d444b", lw=.8)
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="x", alpha=.2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=HERE / "results.json")
    parser.add_argument("--output", type=Path, default=HERE / "granularity_results.png")
    args = parser.parse_args()
    groups = json.loads(args.results.read_text(encoding="utf-8"))["groups"]

    figure, axes = plt.subplots(2, 3, figsize=(15, 7.0), layout="constrained", sharey=True)
    for row, (metric, scale, xlabel) in enumerate(METRICS):
        for ax, (group, title) in zip(axes[row], PANELS):
            plot_panel(ax, groups[group], metric, scale, xlabel)
            if row == 0:
                ax.set_title(title, fontweight="bold")

    axes[0, 0].invert_yaxis()
    figure.suptitle(
        "Historical CA concentration across identity levels", fontweight="bold", fontsize=15
    )
    figure.savefig(args.output, dpi=180, facecolor="white")
    plt.close(figure)


if __name__ == "__main__":
    main()
