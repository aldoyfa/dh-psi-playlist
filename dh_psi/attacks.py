"""Offline dictionary-attack simulation for comparison transcripts."""

from __future__ import annotations

from collections.abc import Iterable

from .core import canonicalize_set, sha256_token


def recover_plain(exposed: Iterable[bytes], dictionary: Iterable[str]) -> tuple[str, ...]:
    observed = set(exposed)
    return tuple(sorted(item for item in canonicalize_set(dictionary) if item.encode() in observed))


def recover_sha256(exposed: Iterable[bytes], dictionary: Iterable[str]) -> tuple[str, ...]:
    observed = set(exposed)
    return tuple(sorted(item for item in canonicalize_set(dictionary) if sha256_token(item) in observed))


def passive_dh_direct_match(_protected_messages: Iterable[bytes], _dictionary: Iterable[str]) -> tuple[str, ...]:
    """Return direct offline matches available without either DH exponent.

    This is deliberately not a proof of security. It records that the direct
    dictionary comparison that succeeds against deterministic hashes provides no
    equality oracle over exponent-blinded group elements.
    """

    return ()

