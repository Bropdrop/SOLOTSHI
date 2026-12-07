#!/usr/bin/env python3
"""Regenerate the control-only drift plot offline with Matplotlib 3.10.8."""
import argparse
import json
import math
from pathlib import Path

import matplotlib as mpl
mpl.use("Agg")
from matplotlib import pyplot as plt
from matplotlib.ticker import FuncFormatter, MaxNLocator


STUDY = Path(__file__).resolve().parent
SERIES = (
    ("primary", "Primary score"),
    ("exit", "Error and exit topology"),
    ("resource", "Resource ordering"),
    ("guard", "Conditions and guards"),
    ("decomposition", "Decomposition and calls"),
    ("conversion_buffer", "Conversions and buffers"),
)


def number(x, precision=3):
    if abs(x) < 0.5 * 10 ** -precision:
        return f"{0:.{precision}f}"
    return f"{x:+.{precision}f}".replace("-", "−")


def render(report, output):
    rows = []
    for key, label in SERIES:
        result = report["estimates"][f"drift/{key}/negative_minus_positive"]
        value, (low, high) = result["value"], result["ci95"]
        if any(v is None or not math.isfinite(v) for v in (value, low, high)) or low > high:
            raise ValueError(f"Undefined or invalid control drift estimate for {key}")
        rows.append((label, value, low, high))
    support = report["pair_counts"]
    theme = {"font.family": "DejaVu Sans", "svg.fonttype": "none",
             "svg.hashsalt": "SOLOTSHI-FORENSIC-002-drift-v1", "axes.unicode_minus": True}
    with mpl.rc_context(theme):
        fig = plt.figure(figsize=(10.2, 5.05), facecolor="white")
        left, right = .275, .695
        ax = fig.add_axes([left, .275, right-left, .485])
        ink, muted, family, primary = "#182633", "#485968", "#377580", "#153e64"
        fig.text(.035, .928, "Structural drift across control programs", fontsize=19,
                 fontweight="bold", color=ink, va="center")
        fig.text(.035, .857, "Median distance for different-author pairs minus median distance for same-author pairs.",
                 fontsize=11, color=muted, va="center")
        ycoords = [5.60, 4.40, 3.40, 2.40, 1.40, .40]
        ax.set_ylim(-.17, 6.12)
        radius = max(abs(x) for _, m, lo, hi in rows for x in (m, lo, hi))
        ax.set_xlim(-max(.05, radius*1.10), max(.05, radius*1.10))
        ax.xaxis.set_major_locator(MaxNLocator(nbins=8, steps=[1, 2, 5, 10], symmetric=True))
        ax.xaxis.set_major_formatter(FuncFormatter(lambda x,_: number(x, 2) if x else "0"))
        ax.tick_params(axis="x", length=3, color="#a3b0b5", labelcolor=muted, labelsize=9)
        ax.set_yticks([])
        ax.spines[["top", "left", "right"]].set_visible(False)
        ax.spines["bottom"].set_color("#b7c2c8")
        ax.set_axisbelow(True)
        ax.grid(axis="x", linewidth=.65, color="#e2e7e9")
        ax.axvline(0, linewidth=1.1, color="#7a8993", zorder=1)
        ax.set_xlabel("Difference in median drift (distance units)", labelpad=10, fontsize=10, color=ink)
        fig.text(.035, .788, "Measure", fontsize=9, color=muted, fontweight="bold")
        fig.text(.731, .788, "Gap", fontsize=9, color=muted, fontweight="bold")
        fig.text(.823, .788, "95% interval", fontsize=9, color=muted, fontweight="bold")

        for i, ((label, value, low, high), y) in enumerate(zip(rows, ycoords)):
            color = primary if i == 0 else family
            ax.hlines(y, low, high, color=color, lw=2.2, zorder=3)
            ax.vlines([low, high], y-.115, y+.115, color=color, lw=1.3, zorder=3)
            ax.scatter([value], [y], marker="D" if i == 0 else "o", s=38,
                       color=color, edgecolor="white", lw=.7, zorder=4)
            fy = fig.transFigure.inverted().transform(ax.transData.transform((0, y)))[1]
            weight = "bold" if i == 0 else "normal"
            fig.text(.035, fy, label, fontsize=11, color=ink, fontweight=weight, va="center")
            fig.text(.731, fy, number(value), fontsize=10.5, color=ink, va="center", fontweight=weight)
            fig.text(.823, fy, f"[{number(low)}, {number(high)}]", fontsize=10.5, color=ink, va="center")
        fig.text(.035, .119, "Distance equals 1 minus similarity. A positive gap means same-author pairs had less median drift.",
                 fontsize=10, color=muted)
        note = (f"FORENSIC-002   ·   {support['positive']} same-author and {support['negative']} different-author pairs"
                f"   ·   {report['draws']:,} author-cluster bootstrap draws")
        fig.text(.035, .060, note, fontsize=9, color=muted)
        output.parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(output, format="svg", metadata={"Date": None, "Creator": "SOLOTSHI FORENSIC-002",
                    "Title": "Structural drift across control programs",
                    "Description": "Differences in median normalized distance with 95% author-cluster bootstrap intervals."})
        plt.close(fig)
        output.write_text("\n".join(line.rstrip() for line in output.read_text().splitlines()) + "\n")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input", type=Path, default=STUDY / "results/validation.json")
    p.add_argument("--output", type=Path, default=STUDY / "results/drift.svg")
    args = p.parse_args()
    report = json.loads(args.input.read_text())
    if report.get("study") != "FORENSIC-002":
        raise ValueError("Expected the FORENSIC-002 control validation report")
    render(report, args.output)


if __name__ == "__main__":
    main()
