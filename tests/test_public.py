"""Public contract tests for blind RSA token issuance."""

from __future__ import annotations

import pytest

from blindsig import (
    begin_issue,
    blind_message,
    decode_token,
    encode_token,
    finalize_token,
    hash_message,
    keygen,
    sign_blinded,
    verify_token,
)

SEED = bytes(range(32))
SEED2 = bytes(range(1, 33))
MESSAGE = b"hello blind"
REQUEST = b"request-seed-01"
KEY = keygen(SEED)
MODULUS = 1000036000099


def test_public_key_derivation() -> None:
    key = keygen(SEED)
    assert key["n"] == MODULUS
    assert key["e"] == 16067
    assert key["d"] == 412287621611
    assert pow(pow(7, key["e"], key["n"]), key["d"], key["n"]) == 7
    assert keygen(SEED2)["e"] == 27161
    assert keygen(SEED[:16] + b"\xff" * 16)["e"] != key["e"]
    with pytest.raises(ValueError):
        keygen(SEED + b"\x00")
    with pytest.raises(ValueError):
        keygen(SEED[:16])


def test_public_message_mapping() -> None:
    assert hash_message(MESSAGE) == 492565152213
    assert hash_message(b"world") == 762900101911
    assert hash_message(MESSAGE) == hash_message(MESSAGE)
    assert hash_message(b"x" * 256) == 60855865654
    for message in (MESSAGE, b"x" * 256):
        digest = hash_message(message)
        assert 2 <= digest <= MODULUS - 2
    with pytest.raises(ValueError):
        hash_message(b"")
    with pytest.raises(ValueError):
        hash_message(b"x" * 257)


def test_public_blinding_stage() -> None:
    state = begin_issue(KEY)
    assert state["phase"] == "opened"
    blinded = blind_message(state, MESSAGE, REQUEST)
    assert blinded["phase"] == "blinded"
    assert blinded["factor"] == 38889162036
    assert blinded["blinded"] == 616041554457
    assert blinded["request"] == "08b5f5a2e41bfd4f"
    assert state["phase"] == "opened"
    with pytest.raises(ValueError):
        blind_message(blinded, MESSAGE, REQUEST)


def test_public_issue_pipeline() -> None:
    state = blind_message(begin_issue(KEY), MESSAGE, REQUEST)
    signed = sign_blinded(state, KEY)
    assert signed["phase"] == "signed"
    assert state["phase"] == "blinded"
    assert signed["signature"] == 854520869550
    issued = finalize_token(signed, KEY)
    assert issued["phase"] == "issued"
    assert issued["token"] == "bsig1 009ff7dd536a"
    assert verify_token(KEY, MESSAGE, issued["token"]) is True
    assert verify_token(KEY, b"other", issued["token"]) is False


def test_public_token_text() -> None:
    assert encode_token(1) == "bsig1 000000000001"
    assert encode_token(687058277226) == "bsig1 009ff7dd536a"
    assert decode_token("bsig1 009ff7dd536a") == 687058277226
    assert decode_token(encode_token(4321)) == 4321
    for bad in (
        "BSIG1 009ff7dd536a",
        "bsig1 009ff7dd536a\n",
        "bsig1 9ff7dd536a",
        "bsig1 009ff7dd536a0",
        "bsig1 000000000000",
    ):
        with pytest.raises(ValueError):
            decode_token(bad)
    with pytest.raises(ValueError):
        encode_token(0)