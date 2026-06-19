"""Canonicalization, hash-to-group, exponent, and wire-format helpers."""

from __future__ import annotations

import hashlib
import secrets
import struct
import unicodedata
from collections.abc import Iterable

from .groups import MODPGroup

DOMAIN_SEPARATOR = b"II4021-DH-PSI-PLAYLIST-v1\x00"
SECRET_BITS = 256


def canonicalize_song_id(song_id: str) -> str:
    if not isinstance(song_id, str):
        raise TypeError("song_id must be a string")
    value = unicodedata.normalize("NFKC", song_id).strip().casefold()
    if not value:
        raise ValueError("song_id must not be empty")
    return value


def canonicalize_set(song_ids: Iterable[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    ordered: list[str] = []
    for song_id in song_ids:
        value = canonicalize_song_id(song_id)
        if value not in seen:
            seen.add(value)
            ordered.append(value)
    return tuple(ordered)


def sha256_token(song_id: str) -> bytes:
    value = canonicalize_song_id(song_id).encode("utf-8")
    return hashlib.sha256(DOMAIN_SEPARATOR + value).digest()


def hash_to_group(song_id: str, group: MODPGroup) -> int:
    """Deterministically map an identifier into the order-q subgroup."""

    exponent = int.from_bytes(sha256_token(song_id), "big") % (group.q - 1) + 1
    return pow(group.g, exponent, group.p)


def sample_secret(group: MODPGroup) -> int:
    # A 256-bit exponent gives at least 128-bit generic attack cost while making
    # the educational benchmark practical with 2048/3072-bit moduli.
    upper = min(group.q - 1, 1 << SECRET_BITS)
    return secrets.randbelow(upper - 1) + 1


def validate_secret(secret: int, group: MODPGroup) -> None:
    if not isinstance(secret, int) or isinstance(secret, bool):
        raise TypeError("secret exponent must be an integer")
    if not 1 <= secret < group.q:
        raise ValueError("secret exponent must satisfy 1 <= secret < q")


def serialize_element(value: int, group: MODPGroup) -> bytes:
    if not isinstance(value, int) or not 1 < value < group.p:
        raise ValueError("invalid group element")
    return value.to_bytes(group.element_size, "big")


def deserialize_element(data: bytes, group: MODPGroup) -> int:
    if len(data) != group.element_size:
        raise ValueError("invalid encoded group-element length")
    value = int.from_bytes(data, "big")
    # The honest-but-curious model assumes peer-generated elements. A
    # production malicious-secure protocol must additionally prove or validate
    # subgroup membership before exponentiation.
    if not 1 < value < group.p:
        raise ValueError("invalid encoded group element")
    return value


def serialize_elements(values: Iterable[int], group: MODPGroup) -> bytes:
    items = tuple(values)
    return struct.pack(">I", len(items)) + b"".join(
        serialize_element(item, group) for item in items
    )


def deserialize_elements(data: bytes, group: MODPGroup) -> tuple[int, ...]:
    if len(data) < 4:
        raise ValueError("truncated element list")
    count = struct.unpack(">I", data[:4])[0]
    expected = 4 + count * group.element_size
    if len(data) != expected:
        raise ValueError("element-list length does not match its count")
    return tuple(
        deserialize_element(data[offset : offset + group.element_size], group)
        for offset in range(4, expected, group.element_size)
    )
