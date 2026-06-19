"""Two-party commutative Diffie-Hellman PSI simulation."""

from __future__ import annotations

import json
import random
from dataclasses import dataclass
from time import perf_counter

from .core import (
    canonicalize_set,
    deserialize_elements,
    hash_to_group,
    sample_secret,
    serialize_elements,
    validate_secret,
)
from .groups import get_group


@dataclass(frozen=True)
class ProtocolTranscript:
    alice_blinded: bytes
    bob_blinded: bytes
    alice_double_blinded: bytes
    result_message: bytes

    @property
    def protected_messages(self) -> tuple[bytes, bytes, bytes]:
        return (self.alice_blinded, self.bob_blinded, self.alice_double_blinded)

    @property
    def protected_bytes(self) -> int:
        return sum(len(message) for message in self.protected_messages)

    @property
    def total_bytes(self) -> int:
        return self.protected_bytes + len(self.result_message)


@dataclass(frozen=True)
class PSIResult:
    intersection: tuple[str, ...]
    group_number: int
    timings: dict[str, float]
    transcript: ProtocolTranscript


def _shuffle_pairs(pairs: list[tuple[str, int]], seed: int | None) -> None:
    if seed is None:
        random.SystemRandom().shuffle(pairs)
    else:
        random.Random(seed).shuffle(pairs)


def run_dh_psi(
    alice: list[str] | tuple[str, ...],
    bob: list[str] | tuple[str, ...],
    *,
    group_number: int = 14,
    alice_secret: int | None = None,
    bob_secret: int | None = None,
    shuffle_seed: int | None = None,
) -> PSIResult:
    """Run an educational PSI flow in which both parties learn only the result.

    The returned order is lexical for reproducibility. The protocol transcript
    models three protected messages plus Alice's clear result message to Bob.
    """

    group = get_group(group_number)
    left = canonicalize_set(alice)
    right = canonicalize_set(bob)
    alpha = sample_secret(group) if alice_secret is None else alice_secret
    beta = sample_secret(group) if bob_secret is None else bob_secret
    validate_secret(alpha, group)
    validate_secret(beta, group)
    timings: dict[str, float] = {}

    started = perf_counter()
    alice_pairs = [(item, pow(hash_to_group(item, group), alpha, group.p)) for item in left]
    _shuffle_pairs(alice_pairs, shuffle_seed)
    alice_payload = serialize_elements((value for _, value in alice_pairs), group)
    timings["alice_blind_seconds"] = perf_counter() - started

    started = perf_counter()
    bob_pairs = [(item, pow(hash_to_group(item, group), beta, group.p)) for item in right]
    _shuffle_pairs(bob_pairs, None if shuffle_seed is None else shuffle_seed + 1)
    bob_payload = serialize_elements((value for _, value in bob_pairs), group)
    timings["bob_blind_seconds"] = perf_counter() - started

    started = perf_counter()
    received_alice = deserialize_elements(alice_payload, group)
    double_alice = tuple(pow(value, beta, group.p) for value in received_alice)
    double_alice_payload = serialize_elements(double_alice, group)
    timings["bob_reblind_seconds"] = perf_counter() - started

    started = perf_counter()
    received_bob = deserialize_elements(bob_payload, group)
    double_bob = {pow(value, alpha, group.p) for value in received_bob}
    returned_alice = deserialize_elements(double_alice_payload, group)
    matches = tuple(
        sorted(item for (item, _), token in zip(alice_pairs, returned_alice) if token in double_bob)
    )
    timings["alice_compare_seconds"] = perf_counter() - started
    timings["total_seconds"] = sum(timings.values())

    result_message = json.dumps(matches, separators=(",", ":")).encode("utf-8")
    transcript = ProtocolTranscript(alice_payload, bob_payload, double_alice_payload, result_message)
    return PSIResult(matches, group.number, timings, transcript)

