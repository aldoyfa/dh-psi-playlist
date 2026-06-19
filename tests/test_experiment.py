from __future__ import annotations

import csv

from dh_psi.attacks import passive_dh_direct_match, recover_sha256
from dh_psi.baselines import hash_match
from dh_psi.dataset import generate_playlist_pair
from dh_psi.experiment import deterministic_secret, run_benchmarks
from dh_psi.groups import get_group


def test_dataset_is_repeatable_and_exact() -> None:
    first = generate_playlist_pair(50, 60, 0.2, seed=42)
    second = generate_playlist_pair(50, 60, 0.2, seed=42)
    assert first == second
    assert len(first.alice) == 50
    assert len(first.bob) == 60
    assert len(first.expected_intersection) == 10


def test_dictionary_recovery_and_no_direct_dh_match() -> None:
    playlist = ["track_000001", "track_000010", "track_001000"]
    result = hash_match(playlist, [])
    recovered = recover_sha256(result.exposed_tokens, ["track_000001", "track_000002"])
    assert recovered == ("track_000001",)
    assert passive_dh_direct_match([], playlist) == ()


def test_deterministic_experimental_secrets_are_full_width_and_separated() -> None:
    group = get_group(14)
    alice = deterministic_secret("alice", 42, 0, group.q)
    bob = deterministic_secret("bob", 42, 0, group.q)
    assert alice == deterministic_secret("alice", 42, 0, group.q)
    assert alice != bob
    assert alice.bit_length() >= 240


def test_quick_experiment_csv_schema(tmp_path) -> None:
    benchmark, attack = run_benchmarks(tmp_path / "results", quick=True)
    with benchmark.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows
    assert {"method", "playlist_size", "correct", "total_seconds", "total_wire_bytes"} <= set(rows[0])
    assert all(row["correct"] == "True" for row in rows)
    with attack.open(encoding="utf-8", newline="") as handle:
        attack_rows = list(csv.DictReader(handle))
    assert {row["method"] for row in attack_rows} == {"plain", "sha256", "dh_psi_passive_direct"}
