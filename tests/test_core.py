from __future__ import annotations

import pytest

from dh_psi.core import (
    canonicalize_set,
    canonicalize_song_id,
    deserialize_elements,
    hash_to_group,
    serialize_elements,
    validate_secret,
)
from dh_psi.groups import get_group


def test_canonicalization_and_deduplication() -> None:
    assert canonicalize_song_id("  Track_001  ") == "track_001"
    assert canonicalize_set(["Track_001", " track_001 ", "TRACK_002"]) == ("track_001", "track_002")
    with pytest.raises(ValueError):
        canonicalize_song_id("   ")
    with pytest.raises(TypeError):
        canonicalize_song_id(123)  # type: ignore[arg-type]


@pytest.mark.parametrize("group_number", [14, 15])
def test_hash_to_group_and_serialization(group_number: int) -> None:
    group = get_group(group_number)
    value = hash_to_group("track_001", group)
    assert value == hash_to_group(" TRACK_001 ", group)
    assert pow(value, group.q, group.p) == 1
    encoded = serialize_elements([value, hash_to_group("track_002", group)], group)
    assert deserialize_elements(encoded, group)[0] == value


def test_rejects_invalid_secrets_and_messages() -> None:
    group = get_group(14)
    for invalid in (0, group.q, -1):
        with pytest.raises(ValueError):
            validate_secret(invalid, group)
    with pytest.raises(ValueError):
        deserialize_elements(b"\x00\x00\x00\x01short", group)
    with pytest.raises(ValueError):
        get_group(13)

