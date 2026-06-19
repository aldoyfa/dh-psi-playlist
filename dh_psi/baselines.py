"""Clear-text and deterministic-hash comparison methods."""

from __future__ import annotations

import json
from dataclasses import dataclass
from time import perf_counter

from .core import canonicalize_set, sha256_token


@dataclass(frozen=True)
class BaselineResult:
    method: str
    intersection: tuple[str, ...]
    total_seconds: float
    wire_bytes: int
    exposed_tokens: tuple[bytes, ...]


def plain_match(alice: list[str] | tuple[str, ...], bob: list[str] | tuple[str, ...]) -> BaselineResult:
    started = perf_counter()
    left = canonicalize_set(alice)
    right = set(canonicalize_set(bob))
    intersection = tuple(sorted(item for item in left if item in right))
    payload = json.dumps(left, separators=(",", ":")).encode("utf-8")
    result_payload = json.dumps(intersection, separators=(",", ":")).encode("utf-8")
    elapsed = perf_counter() - started
    return BaselineResult("plain", intersection, elapsed, len(payload) + len(result_payload), tuple(x.encode() for x in left))


def hash_match(alice: list[str] | tuple[str, ...], bob: list[str] | tuple[str, ...]) -> BaselineResult:
    started = perf_counter()
    left = canonicalize_set(alice)
    right_tokens = {sha256_token(item) for item in canonicalize_set(bob)}
    left_tokens = tuple(sha256_token(item) for item in left)
    intersection = tuple(sorted(item for item, token in zip(left, left_tokens) if token in right_tokens))
    result_payload = json.dumps(intersection, separators=(",", ":")).encode("utf-8")
    elapsed = perf_counter() - started
    return BaselineResult("sha256", intersection, elapsed, 4 + len(left_tokens) * 32 + len(result_payload), left_tokens)
