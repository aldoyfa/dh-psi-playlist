"""Deterministic, popularity-skewed synthetic playlist generation."""

from __future__ import annotations

import json
import random
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PlaylistPair:
    alice: tuple[str, ...]
    bob: tuple[str, ...]
    expected_intersection: tuple[str, ...]
    seed: int


def make_universe(size: int = 50_000) -> tuple[str, ...]:
    if size < 2:
        raise ValueError("universe must contain at least two songs")
    return tuple(f"track_{index:06d}" for index in range(size))


def _weighted_unique(
    rng: random.Random,
    universe: tuple[str, ...],
    count: int,
    excluded: set[str],
) -> list[str]:
    if count < 0 or count > len(universe) - len(excluded):
        raise ValueError("requested sample does not fit the available universe")
    # Inverse-transform sampling for a bounded power-law distribution with
    # exponent 0.8. This is equivalent to a continuous Zipf-like popularity
    # model but avoids rebuilding a 50,000-entry cumulative table per draw.
    exponent = 0.8
    one_minus = 1.0 - exponent
    normalizer = len(universe) ** one_minus - 1.0
    selected: list[str] = []
    chosen = set(excluded)
    while len(selected) < count:
        rank = int((rng.random() * normalizer + 1.0) ** (1.0 / one_minus)) - 1
        candidate = universe[min(rank, len(universe) - 1)]
        if candidate not in chosen:
            chosen.add(candidate)
            selected.append(candidate)
    return selected


def generate_playlist_pair(
    alice_size: int,
    bob_size: int,
    overlap_ratio: float,
    *,
    seed: int,
    universe_size: int = 50_000,
) -> PlaylistPair:
    if alice_size < 0 or bob_size < 0:
        raise ValueError("playlist sizes must be non-negative")
    if not 0 <= overlap_ratio <= 1:
        raise ValueError("overlap_ratio must be between zero and one")
    universe = make_universe(universe_size)
    overlap_count = round(min(alice_size, bob_size) * overlap_ratio)
    if alice_size + bob_size - overlap_count > universe_size:
        raise ValueError("universe is too small for the requested playlists")
    rng = random.Random(seed)
    common = _weighted_unique(rng, universe, overlap_count, set())
    alice_only = _weighted_unique(rng, universe, alice_size - overlap_count, set(common))
    excluded = set(common) | set(alice_only)
    bob_only = _weighted_unique(rng, universe, bob_size - overlap_count, excluded)
    alice = common + alice_only
    bob = common + bob_only
    rng.shuffle(alice)
    rng.shuffle(bob)
    return PlaylistPair(tuple(alice), tuple(bob), tuple(sorted(common)), seed)


def write_example_dataset(path: str | Path, *, seed: int = 20260619) -> Path:
    pair = generate_playlist_pair(100, 100, 0.25, seed=seed)
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(
            {
                "seed": seed,
                "alice_playlist": pair.alice,
                "bob_playlist": pair.bob,
                "expected_intersection": pair.expected_intersection,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return output
