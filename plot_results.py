from __future__ import annotations

import csv
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from dh_psi.experiment import summarize

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"
FIGURES = ROOT / "figures"


def read_rows(name: str) -> list[dict[str, str]]:
    with (RESULTS / name).open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def style() -> None:
    plt.rcParams.update(
        {
            "font.family": "serif",
            "font.size": 9,
            "axes.grid": True,
            "grid.alpha": 0.25,
            "figure.dpi": 180,
            "savefig.bbox": "tight",
        }
    )


def plot_runtime(rows: list[dict[str, str]]) -> None:
    selected = [row for row in rows if float(row["overlap_ratio"]) == 0.25]
    series: dict[str, dict[int, list[float]]] = defaultdict(lambda: defaultdict(list))
    for row in selected:
        label = row["method"] if row["method"] != "dh_psi" else f"DH-PSI G{row['group']}"
        series[label][int(row["playlist_size"])].append(float(row["total_seconds"]))
    fig, ax = plt.subplots(figsize=(6.6, 3.5))
    for label, values in series.items():
        sizes = sorted(values)
        medians = [summarize(values[size])[0] for size in sizes]
        ax.plot(sizes, medians, marker="o", linewidth=1.5, label=label)
    ax.set_xlabel("Songs per playlist")
    ax.set_ylabel("Median runtime (seconds, log scale)")
    ax.set_yscale("log")
    ax.legend(frameon=False, ncol=2)
    fig.savefig(FIGURES / "runtime_scaling.png")
    plt.close(fig)


def plot_bandwidth(rows: list[dict[str, str]]) -> None:
    selected = [
        row
        for row in rows
        if float(row["overlap_ratio"]) == 0.25 and int(row["repetition"]) == 0
    ]
    series: dict[str, dict[int, float]] = defaultdict(dict)
    for row in selected:
        label = row["method"] if row["method"] != "dh_psi" else f"DH-PSI G{row['group']}"
        series[label][int(row["playlist_size"])] = int(row["total_wire_bytes"]) / 1024
    fig, ax = plt.subplots(figsize=(6.6, 3.5))
    for label, values in series.items():
        sizes = sorted(values)
        ax.plot(sizes, [values[size] for size in sizes], marker="s", linewidth=1.5, label=label)
    ax.set_xlabel("Songs per playlist")
    ax.set_ylabel("Wire data (KiB)")
    ax.legend(frameon=False, ncol=2)
    fig.savefig(FIGURES / "bandwidth_scaling.png")
    plt.close(fig)


def plot_attacks(rows: list[dict[str, str]]) -> None:
    series: dict[str, list[tuple[int, float]]] = defaultdict(list)
    names = {"plain": "Plain", "sha256": "SHA-256", "dh_psi_passive_direct": "DH-PSI direct match"}
    for row in rows:
        series[names[row["method"]]].append((int(row["dictionary_size"]), float(row["recovery_percent"])))
    fig, ax = plt.subplots(figsize=(6.6, 3.5))
    for label, points in series.items():
        points.sort()
        ax.plot([p[0] for p in points], [p[1] for p in points], marker="o", linewidth=1.5, label=label)
    ax.set_xscale("log")
    ax.set_xlabel("Dictionary size")
    ax.set_ylabel("Alice playlist recovered (%)")
    ax.set_ylim(-2, 102)
    ax.legend(frameon=False)
    fig.savefig(FIGURES / "dictionary_recovery.png")
    plt.close(fig)


def plot_protocol() -> None:
    fig, ax = plt.subplots(figsize=(6.6, 3.7))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 10)
    ax.axis("off")
    ax.text(1.5, 9.3, "Alice: set A, secret a", ha="center", weight="bold")
    ax.text(8.5, 9.3, "Bob: set B, secret b", ha="center", weight="bold")
    ax.plot([1.5, 1.5], [1, 8.8], color="#555555", linewidth=1)
    ax.plot([8.5, 8.5], [1, 8.8], color="#555555", linewidth=1)
    messages = [
        (8.0, 1.5, 8.5, "shuffle {H(x)^a : x in A}"),
        (6.5, 8.5, 1.5, "shuffle {H(y)^b : y in B}"),
        (4.8, 8.5, 1.5, "{H(x)^(ab) : x in A}"),
        (2.8, 1.5, 8.5, "clear intersection only"),
    ]
    for y, x1, x2, label in messages:
        ax.annotate("", xy=(x2, y), xytext=(x1, y), arrowprops={"arrowstyle": "->", "lw": 1.3})
        ax.text(5, y + 0.25, label, ha="center", fontsize=8)
    ax.text(1.5, 4.0, "Reblind Bob tokens\nand compare H(.)^(ab)", ha="center", fontsize=8)
    ax.text(8.5, 5.5, "Reblind Alice tokens", ha="center", fontsize=8)
    fig.savefig(FIGURES / "protocol_flow.png", facecolor="white")
    plt.close(fig)


def main() -> None:
    FIGURES.mkdir(parents=True, exist_ok=True)
    style()
    benchmark = read_rows("benchmark_results.csv")
    attacks = read_rows("dictionary_attack_results.csv")
    plot_runtime(benchmark)
    plot_bandwidth(benchmark)
    plot_attacks(attacks)
    plot_protocol()
    print(f"wrote figures to {FIGURES}")


if __name__ == "__main__":
    main()

