"""Render an accurate overview of the implemented OTA software prototype."""

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch


OUT = Path(__file__).parent / "ota_architecture"


def box(ax, xy, width, height, title, body, facecolor):
    x, y = xy
    patch = FancyBboxPatch(
        (x, y), width, height,
        boxstyle="round,pad=0.025,rounding_size=0.04",
        linewidth=1.4, edgecolor="#334155", facecolor=facecolor,
    )
    ax.add_patch(patch)
    ax.text(x + width / 2, y + height - 0.12, title,
            ha="center", va="top", fontsize=10, weight="bold", color="#172033")
    ax.text(x + width / 2, y + height / 2 - 0.04, body,
            ha="center", va="center", fontsize=8.2, linespacing=1.35, color="#263449")


def arrow(ax, start, end, label=None, color="#315A7D"):
    ax.add_patch(FancyArrowPatch(start, end, arrowstyle="-|>", mutation_scale=13,
                                linewidth=1.6, color=color, connectionstyle="arc3"))
    if label:
        mx, my = (start[0] + end[0]) / 2, (start[1] + end[1]) / 2
        ax.text(mx, my + 0.08, label, ha="center", va="bottom", fontsize=7.5, color=color)


def main():
    fig, ax = plt.subplots(figsize=(11.5, 5.3))
    ax.set_xlim(0, 11.5)
    ax.set_ylim(0, 5.3)
    ax.axis("off")

    box(ax, (0.35, 2.35), 2.4, 1.65, "Simulated ECU",
        "32-byte request nonce\nEphemeral HQC-128 key pair\nFile-backed ID, model, version",
        "#EAF2F8")
    box(ax, (4.25, 2.35), 2.75, 1.65, "Distribution server role",
        "HQC encapsulation\n112-byte manifest + firmware\nHKDF, AES-256-GCM, ML-DSA-44 sign",
        "#F5F1E8")
    box(ax, (8.65, 2.35), 2.45, 1.65, "ECU verification",
        "1. Signature and trust anchor\n2. Target, nonce, version\n3. HQC decapsulation + HKDF\n4. GCM tag + SHA-256 digest",
        "#EAF4EC")

    arrow(ax, (2.8, 3.25), (4.2, 3.25), "request")
    arrow(ax, (7.05, 3.25), (8.6, 3.25), "signed package")
    ax.text(3.5, 2.82, "Local Unix-domain socket\napplication framing: 64-byte chunks\n(sequence + length header)",
            ha="center", va="top", fontsize=7.6, color="#475569")

    box(ax, (1.25, 0.45), 3.75, 1.05, "Successful verification",
        "Write 64-byte demonstration firmware\nand advance file-backed version",
        "#EDF5EE")
    box(ax, (6.5, 0.45), 3.75, 1.05, "Rejected package / interrupted stream",
        "Abort; preserve installed firmware and\nfile-backed version in tested cases",
        "#FBEDEE")
    arrow(ax, (9.55, 2.3), (4.0, 1.55), "checks pass", color="#38805A")
    arrow(ax, (9.75, 2.3), (8.5, 1.55), "check fails", color="#A44343")

    ax.text(5.75, 0.08,
            "Software-only prototype: framing is not UDS or ISO-TP; no CAN-FD bus or physical ECU is used.",
            ha="center", va="bottom", fontsize=8, color="#7A3434", weight="semibold")
    fig.suptitle("Implemented OTA prototype and evidence boundary", fontsize=14, weight="bold", y=0.98)
    fig.tight_layout(rect=(0, 0.04, 1, 0.94))
    for ext, dpi in [("png", 300), ("pdf", None)]:
        path = OUT.with_suffix(f".{ext}")
        fig.savefig(path, dpi=dpi, bbox_inches="tight", facecolor="white")
        print(f"Saved: {path}")


if __name__ == "__main__":
    main()
