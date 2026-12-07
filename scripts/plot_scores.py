#!/usr/bin/env python3
"""Regenerate the optional static figure using Matplotlib and committed reports."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import matplotlib as mpl

mpl.use("Agg")
import matplotlib.pyplot as plt


def stack(values, bin_width=.014):
    """Stack close observations vertically. Preserve every exact horizontal coordinate."""
    bins = defaultdict(list)
    for value in sorted(values):
        bins[round(value / bin_width)].append(value)
    return [(x, (i - (len(group) - 1) / 2) * .109)
            for group in bins.values() for i, x in enumerate(group)]


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--validation", default="reports/control_validation.json")
    cli.add_argument("--comparisons", default="reports/comparisons.json")
    cli.add_argument("--output", default="reports/control-scores.svg")
    args = cli.parse_args()
    controls = json.loads(Path(args.validation).read_text())
    targets = json.loads(Path(args.comparisons).read_text())
    target = next(r["score"] for r in targets["target_pairs"] if r["artifacts"] == targets["primary_artifacts"])
    mpl.rcParams.update({"svg.hashsalt": "SOLOTSHI-FORENSIC-001", "svg.fonttype": "none",
                         "font.family": "DejaVu Sans", "axes.unicode_minus": False})
    groups = [[], [], []]
    for row in controls["scores"]["primary"]["held_out"]:
        same_language = controls["projects"][row["a"]]["language"] == controls["projects"][row["b"]]["language"]
        index = 2 if row["positive"] else (0 if same_language else 1)
        groups[index].append(row["score"])
    fig, ax = plt.subplots(figsize=(8.8, 4.1), facecolor="white")
    fig.subplots_adjust(left=.254, right=.963, bottom=.25, top=.775)
    fig.text(.035, .925, "Where the historical pair falls among control programs",
             fontsize=15, fontweight="bold", color="#22303d")
    labels = [f"Different authors\nSame language · {len(groups[0])} pairs",
              f"Different authors\nC and C++ · {len(groups[1])} pairs",
              f"Same author\nDistinct programs · {len(groups[2])} pairs"]
    colors = ["#60788a", "#267c80", "#75538b"]
    for group, y, color in zip(groups, (2, 1, 0), colors):
        xy = stack(group)
        ax.scatter([v for v, d in xy], [y + d for v, d in xy], s=28,
                   facecolor=color, edgecolor="white", linewidth=.6, zorder=3)
    ax.axvline(target, linestyle=(0, (4, 3)), color="#ad4b27", linewidth=1.35, zorder=2)
    ax.text(target, 1.045, f"E4M 2.01 × Bitcoin 0.1.0   {target:.3f}",
            ha="center", transform=ax.get_xaxis_transform(), fontsize=10, color="#973d1e", fontweight="bold")
    ax.set(xlim=(0, 1), ylim=(-.46, 2.44), yticks=(2, 1, 0), yticklabels=labels)
    ax.set_xticks([i / 10 for i in range(11)])
    ax.tick_params(axis="y", length=0, labelsize=10, pad=10, labelcolor="#26353f")
    ax.tick_params(axis="x", labelsize=9, length=3, color="#798a94", labelcolor="#41525e")
    ax.grid(axis="x", color="#e5eaed", lw=.65)
    for spine in ("top", "left", "right"):
        ax.spines[spine].set_visible(False)
    ax.spines["bottom"].set_color("#aab6bc")
    ax.set_xlabel("Normalized structural similarity", fontsize=10, labelpad=7, color="#26353f")
    fig.text(.035, .048, "Each dot is one program pair. Pairs can share a program. All same-author pairs use C.",
             fontsize=9, color="#49575f")
    fig.savefig(args.output, metadata={"Date": None, "Creator": "SOLOTSHI / Matplotlib",
                "Title": "Structural similarity in historical targets and controls"})
    plt.close(fig)
    if Path(args.output).suffix.lower() == ".svg":
        svg = Path(args.output)
        svg.write_text("\n".join(line.rstrip() for line in svg.read_text().splitlines()) + "\n")


if __name__ == "__main__":
    main()
