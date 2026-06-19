"""Reproducible benchmark and dictionary-attack experiment runner."""

from __future__ import annotations

import csv
import hashlib
import statistics
from pathlib import Path

from .attacks import passive_dh_direct_match, recover_plain, recover_sha256
from .baselines import hash_match, plain_match
from .dataset import generate_playlist_pair, make_universe, write_example_dataset
from .groups import get_group
from .protocol import run_dh_psi

DEFAULT_SEED = 20260619
PLAYLIST_SIZES = (50, 100, 500, 1000)
OVERLAP_RATIOS = (0.05, 0.10, 0.25, 0.50)
GROUPS = (14, 15)
REPETITIONS = 5


def deterministic_secret(label: str, seed: int, repetition: int, q: int) -> int:
    """Derive a reproducible full-width experimental exponent.

    This is intentionally separate from the default runtime API, which uses
    operating-system randomness. The label separates Alice and Bob streams.
    """

    material = f"II4021-DH-PSI-BENCHMARK|{label}|{seed}|{repetition}".encode()
    return int.from_bytes(hashlib.sha256(material).digest(), "big") % (q - 1) + 1


def _write_rows(path: Path, fieldnames: list[str], rows: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def run_benchmarks(output_dir: str | Path, *, quick: bool = False) -> tuple[Path, Path]:
    output = Path(output_dir)
    sizes = (10, 25) if quick else PLAYLIST_SIZES
    ratios = (0.25,) if quick else OVERLAP_RATIOS
    groups = (14,) if quick else GROUPS
    repetitions = 2 if quick else REPETITIONS
    rows: list[dict[str, object]] = []

    for size in sizes:
        for ratio in ratios:
            pair = generate_playlist_pair(size, size, ratio, seed=DEFAULT_SEED + size + round(ratio * 1000))
            # Warm-up uses a separate deterministic secret and is not recorded.
            run_dh_psi(pair.alice[: min(10, size)], pair.bob[: min(10, size)], group_number=groups[0], alice_secret=17, bob_secret=19, shuffle_seed=1)
            for repetition in range(repetitions):
                plain = plain_match(pair.alice, pair.bob)
                hashed = hash_match(pair.alice, pair.bob)
                for result in (plain, hashed):
                    rows.append(
                        {
                            "seed": pair.seed,
                            "repetition": repetition,
                            "method": result.method,
                            "group": "",
                            "playlist_size": size,
                            "overlap_ratio": ratio,
                            "expected_count": len(pair.expected_intersection),
                            "detected_count": len(result.intersection),
                            "correct": result.intersection == pair.expected_intersection,
                            "total_seconds": f"{result.total_seconds:.9f}",
                            "alice_blind_seconds": "",
                            "bob_blind_seconds": "",
                            "bob_reblind_seconds": "",
                            "alice_compare_seconds": "",
                            "protected_bytes": result.wire_bytes,
                            "total_wire_bytes": result.wire_bytes,
                        }
                    )
                for group_number in groups:
                    group = get_group(group_number)
                    psi = run_dh_psi(
                        pair.alice,
                        pair.bob,
                        group_number=group_number,
                        alice_secret=deterministic_secret("alice", pair.seed, repetition, group.q),
                        bob_secret=deterministic_secret("bob", pair.seed, repetition, group.q),
                        shuffle_seed=pair.seed + repetition,
                    )
                    rows.append(
                        {
                            "seed": pair.seed,
                            "repetition": repetition,
                            "method": "dh_psi",
                            "group": group_number,
                            "playlist_size": size,
                            "overlap_ratio": ratio,
                            "expected_count": len(pair.expected_intersection),
                            "detected_count": len(psi.intersection),
                            "correct": psi.intersection == pair.expected_intersection,
                            "total_seconds": f"{psi.timings['total_seconds']:.9f}",
                            "alice_blind_seconds": f"{psi.timings['alice_blind_seconds']:.9f}",
                            "bob_blind_seconds": f"{psi.timings['bob_blind_seconds']:.9f}",
                            "bob_reblind_seconds": f"{psi.timings['bob_reblind_seconds']:.9f}",
                            "alice_compare_seconds": f"{psi.timings['alice_compare_seconds']:.9f}",
                            "protected_bytes": psi.transcript.protected_bytes,
                            "total_wire_bytes": psi.transcript.total_bytes,
                        }
                    )

    benchmark_path = output / "benchmark_results.csv"
    fields = list(rows[0])
    _write_rows(benchmark_path, fields, rows)

    attack_pair = generate_playlist_pair(1000, 1000, 0.25, seed=DEFAULT_SEED)
    universe = make_universe(50_000)
    plain = plain_match(attack_pair.alice, attack_pair.bob)
    hashed = hash_match(attack_pair.alice, attack_pair.bob)
    attack_group = get_group(14)
    dh = run_dh_psi(
        attack_pair.alice,
        attack_pair.bob,
        group_number=14,
        alice_secret=deterministic_secret("attack-alice", DEFAULT_SEED, 0, attack_group.q),
        bob_secret=deterministic_secret("attack-bob", DEFAULT_SEED, 0, attack_group.q),
        shuffle_seed=DEFAULT_SEED,
    )
    attack_rows: list[dict[str, object]] = []
    dictionary_sizes = (100, 1000) if quick else (100, 1000, 10_000, 50_000)
    for dictionary_size in dictionary_sizes:
        dictionary = universe[:dictionary_size]
        for method, recovered in (
            ("plain", recover_plain(plain.exposed_tokens, dictionary)),
            ("sha256", recover_sha256(hashed.exposed_tokens, dictionary)),
            ("dh_psi_passive_direct", passive_dh_direct_match(dh.transcript.protected_messages, dictionary)),
        ):
            attack_rows.append(
                {
                    "seed": DEFAULT_SEED,
                    "method": method,
                    "dictionary_size": dictionary_size,
                    "playlist_size": len(attack_pair.alice),
                    "recovered_count": len(recovered),
                    "recovery_percent": f"{100 * len(recovered) / len(attack_pair.alice):.3f}",
                }
            )
    attack_path = output / "dictionary_attack_results.csv"
    _write_rows(attack_path, list(attack_rows[0]), attack_rows)
    write_example_dataset(output.parent / "data" / "example_playlists.json", seed=DEFAULT_SEED)
    return benchmark_path, attack_path


def summarize(values: list[float]) -> tuple[float, float]:
    median = statistics.median(values)
    if len(values) < 2:
        return median, 0.0
    quartiles = statistics.quantiles(values, n=4, method="inclusive")
    return median, quartiles[2] - quartiles[0]
