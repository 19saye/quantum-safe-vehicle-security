"""Render the branching work-package dependency graph for the thesis."""

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import math


OUT = Path(__file__).parent / "work_package_flow"


def node(ax, x, y, code, description, color):
    w, h = 1.8, 0.9
    ax.add_patch(FancyBboxPatch((x - w / 2, y - h / 2), w, h,
                                boxstyle="round,pad=0.03,rounding_size=0.05",
                                facecolor=color, edgecolor="#334155", linewidth=1.3))
    ax.text(x, y + 0.14, code, ha="center", va="center", fontsize=10, weight="bold")
    ax.text(x, y - 0.12, description, ha="center", va="center", fontsize=7.7)


def edge(ax, a, b, color="#52677D", rad=0.0):
    dx, dy = b[0] - a[0], b[1] - a[1]
    length = math.hypot(dx, dy)
    ux, uy = dx / length, dy / length
    half_w, half_h = 0.9, 0.45
    source_clip = min(half_w / abs(ux) if ux else float("inf"),
                      half_h / abs(uy) if uy else float("inf"))
    target_clip = min(half_w / abs(ux) if ux else float("inf"),
                      half_h / abs(uy) if uy else float("inf"))
    start = (a[0] + ux * source_clip, a[1] + uy * source_clip)
    end = (b[0] - ux * target_clip, b[1] - uy * target_clip)
    ax.add_patch(FancyArrowPatch(start, end, arrowstyle="-|>", mutation_scale=12,
                                connectionstyle=f"arc3,rad={rad}", linewidth=1.35,
                                color=color, shrinkA=0, shrinkB=0))


def main():
    fig, ax = plt.subplots(figsize=(10.5, 4.4))
    ax.set_xlim(0, 10.5)
    ax.set_ylim(0, 4.4)
    ax.axis("off")
    positions = {
        "WP1": (1.25, 2.2), "WP2": (3.4, 3.25), "WP3": (5.55, 3.25),
        "WP4": (7.7, 3.25), "WP5": (5.55, 1.0), "WP6": (8.6, 1.0),
    }
    descriptions = {
        "WP1": "Requirements / threats", "WP2": "Protocol specification",
        "WP3": "C software prototype", "WP4": "Crypto benchmark",
        "WP5": "Synthetic telemetry", "WP6": "Evidence-bounded synthesis",
    }
    colors = {"WP1": "#EAF2F8", "WP2": "#EAF2F8", "WP3": "#EAF2F8",
              "WP4": "#F5F1E8", "WP5": "#F5F1E8", "WP6": "#EAF4EC"}
    for key, (x, y) in positions.items():
        node(ax, x, y, key, descriptions[key], colors[key])
    edge(ax, positions["WP1"], positions["WP2"])
    edge(ax, positions["WP2"], positions["WP3"])
    edge(ax, positions["WP3"], positions["WP4"])
    edge(ax, positions["WP1"], positions["WP5"], rad=0.05)
    edge(ax, positions["WP3"], positions["WP5"])
    edge(ax, positions["WP4"], positions["WP6"], rad=0.05)
    edge(ax, positions["WP5"], positions["WP6"])
    ax.text(7.7, 3.85, "WP4 measurement status: pending", ha="center", fontsize=7.5, color="#8B5E20")
    ax.text(5.4, 0.28, "WP5 is a separate synthetic-data analysis; it is not evidence of OTA cryptographic security.",
            ha="center", fontsize=8, color="#7A3434")
    fig.suptitle("Work-package dependencies and evaluation branches", fontsize=13, weight="bold", y=0.98)
    fig.tight_layout(rect=(0, 0.03, 1, 0.92))
    for ext, dpi in [("png", 300), ("pdf", None)]:
        path = OUT.with_suffix(f".{ext}")
        fig.savefig(path, dpi=dpi, bbox_inches="tight", facecolor="white")
        print(f"Saved: {path}")


if __name__ == "__main__":
    main()
