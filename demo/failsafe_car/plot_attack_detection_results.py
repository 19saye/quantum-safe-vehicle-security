"""Create a thesis figure from the held-out synthetic evaluation CSV."""

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd


ROOT = Path(__file__).parent
DATA = ROOT / "data" / "attack_detection_evaluation.csv"
OUTPUT = ROOT / "data" / "attack_detection_metrics"


def main() -> None:
    df = pd.read_csv(DATA)
    scenarios = ["replay", "spoofing", "fdia"]
    models = ["Isolation Forest", "3.5-MAD baseline"]
    metrics = [
        ("recall", "Recall", (0, 1.18)),
        ("f1", "F1-score", (0, 1.18)),
        ("false_positive_rate", "False-positive rate", (0, 0.05)),
    ]
    colors = ["#315A7D", "#D28A36"]
    fig, axes = plt.subplots(1, 3, figsize=(11.5, 4.0), constrained_layout=True)
    x = np.arange(len(scenarios))
    width = 0.34

    for ax, (metric, title, limits) in zip(axes, metrics):
        for model_index, (model, color) in enumerate(zip(models, colors)):
            values = [
                float(df.loc[(df.model == model) & (df.scenario == scenario), metric].iloc[0])
                for scenario in scenarios
            ]
            bars = ax.bar(
                x + (model_index - 0.5) * width,
                values,
                width,
                label=model,
                color=color,
                edgecolor="white",
                linewidth=0.6,
            )
            for bar, value in zip(bars, values):
                label_y = value + (limits[1] * 0.025)
                ax.text(bar.get_x() + bar.get_width() / 2, label_y, f"{value:.3f}",
                        ha="center", va="bottom", fontsize=7, rotation=90)
        ax.set_title(title, fontsize=11, weight="semibold")
        ax.set_xticks(x, ["Replay", "Spoofing", "FDIA"])
        ax.set_ylim(*limits)
        ax.grid(axis="y", alpha=0.25, linewidth=0.6)
        ax.set_axisbelow(True)
        ax.spines[["top", "right"]].set_visible(False)
        ax.tick_params(axis="both", labelsize=8)

    axes[0].set_ylabel("Metric value", fontsize=9)
    axes[0].legend(frameon=False, fontsize=8, loc="upper left")
    fig.suptitle("Held-out synthetic attack screening", fontsize=13, weight="bold")
    fig.text(
        0.5,
        -0.025,
        "10,000 generated records; chronological 80/20 normal-data split; "
        "1,999 held-out normal and 1,999 synthetic attack records per scenario.",
        ha="center",
        fontsize=8,
        color="#444444",
    )
    for extension, dpi in [("png", 300), ("pdf", None)]:
        target = OUTPUT.with_suffix(f".{extension}")
        fig.savefig(target, dpi=dpi, bbox_inches="tight", facecolor="white")
        print(f"Saved: {target}")


if __name__ == "__main__":
    main()
