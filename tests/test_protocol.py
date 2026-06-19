from __future__ import annotations

import pytest

from dh_psi.baselines import hash_match, plain_match
from dh_psi.protocol import run_dh_psi


@pytest.mark.parametrize(
    ("alice", "bob", "expected"),
    [
        ([], [], ()),
        (["a", "b"], ["c", "d"], ()),
        (["a", "b", "c"], ["b", "c", "d"], ("b", "c")),
        (["A", "b", "b"], ["a", "B"], ("a", "b")),
    ],
)
@pytest.mark.parametrize("group_number", [14, 15])
def test_methods_return_exact_intersection(alice: list[str], bob: list[str], expected: tuple[str, ...], group_number: int) -> None:
    plain = plain_match(alice, bob)
    hashed = hash_match(alice, bob)
    psi = run_dh_psi(alice, bob, group_number=group_number, alice_secret=65537, bob_secret=131071, shuffle_seed=7)
    assert plain.intersection == expected
    assert hashed.intersection == expected
    assert psi.intersection == expected


def test_protected_transcript_contains_no_raw_identifiers() -> None:
    alice = ["private_song_alice", "shared_song"]
    bob = ["private_song_bob", "shared_song"]
    result = run_dh_psi(alice, bob, alice_secret=17, bob_secret=19, shuffle_seed=3)
    protected = b"".join(result.transcript.protected_messages)
    for identifier in alice + bob:
        assert identifier.encode() not in protected
    assert b"shared_song" in result.transcript.result_message
    assert b"private_song" not in result.transcript.result_message
    assert result.transcript.total_bytes > result.transcript.protected_bytes

