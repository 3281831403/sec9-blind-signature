"""Blind RSA token issuance with a four stage request pipeline.

The pipeline is open, blind, sign, finalize.  Every stage consumes the previous
state and returns a new one; a rejected stage leaves its input untouched so a
caller can retry a request without replaying a consumed stage.
"""

from __future__ import annotations

import hashlib
import re
from math import gcd

_P = 1000003
_Q = 1000033
_N = _P * _Q
_PHI = (_P - 1) * (_Q - 1)
_WIDTH = 12
_MAX_MESSAGE = 256
_MAX_REQUEST = 32
_TOKEN_TEXT = re.compile(r"^bsig1 ([0-9a-f]{12})\Z")


def _check_message(message):
    if not isinstance(message, (bytes, bytearray)):
        raise ValueError("invalid message")
    message = bytes(message)
    if not (1 <= len(message) <= _MAX_MESSAGE):
        raise ValueError("invalid message")
    return message


def _check_request(request_seed):
    if not isinstance(request_seed, (bytes, bytearray)):
        raise ValueError("invalid request")
    request_seed = bytes(request_seed)
    if not (1 <= len(request_seed) <= _MAX_REQUEST):
        raise ValueError("invalid request")
    return request_seed


def keygen(seed):
    """Derive the issuer key pair from a 32 byte seed."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("invalid seed")
    seed = bytes(seed)
    raw = hashlib.sha256(b"blind-key|" + seed).digest()
    exponent = int.from_bytes(raw[:4], "big") % 65533 + 3
    if exponent % 2 == 0:
        exponent += 1
    while gcd(exponent, _PHI) != 1:
        exponent += 2
    private = pow(exponent, -1, _PHI)
    return {"n": _N, "e": exponent, "d": private}


def hash_message(message):
    """Map a message to a unit of the modulus ring in two through n minus two."""
    message = _check_message(message)
    prefix = b"blind-h|" + len(message).to_bytes(2, "big") + message
    for counter in range(64):
        raw = hashlib.sha256(prefix + bytes([counter])).digest()
        value = int.from_bytes(raw, "big") % (_N - 3) + 2
        if gcd(value, _N) == 1:
            return value
    raise ValueError("invalid message")


def begin_issue(key):
    """Stage one: open an issuance session bound to one issuer key."""
    if not isinstance(key, dict):
        raise ValueError("invalid key")
    exponent = key.get("e")
    if key.get("n") != _N or type(exponent) is not int:
        raise ValueError("invalid key")
    if not (3 <= exponent < _PHI) or exponent % 2 == 0 or gcd(exponent, _PHI) != 1:
        raise ValueError("invalid key")
    return {
        "phase": "opened",
        "n": _N,
        "e": exponent,
        "message": None,
        "digest": None,
        "factor": None,
        "blinded": None,
        "signature": None,
        "token": None,
        "request": None,
    }


def blind_message(state, message, request_seed):
    """Stage two: blind the message digest with a fresh unit of the ring."""
    if not isinstance(state, dict) or state.get("phase") != "opened":
        raise ValueError("bad phase")
    message = _check_message(message)
    request_seed = _check_request(request_seed)
    digest = hash_message(message)
    material = b"blind-r|" + request_seed + len(message).to_bytes(2, "big") + message
    factor = None
    for counter in range(64):
        raw = hashlib.sha256(material + bytes([counter])).digest()
        candidate = int.from_bytes(raw, "big") % (_N - 3) + 2
        if gcd(candidate, _N) == 1:
            factor = candidate
            break
    if factor is None:
        raise ValueError("invalid request")
    blinded = digest * pow(factor, state["e"], _N) % _N
    request_id = hashlib.sha256(
        b"blind-id|" + request_seed + b"|" + message
    ).hexdigest()[:16]
    blinded_state = dict(state)
    blinded_state.update(
        {
            "phase": "blinded",
            "message": message,
            "digest": digest,
            "factor": factor,
            "blinded": blinded,
            "request": request_id,
        }
    )
    return blinded_state


def sign_blinded(state, key):
    """Stage three: apply the private exponent to the blinded digest."""
    if not isinstance(state, dict) or state.get("phase") != "blinded":
        raise ValueError("bad phase")
    if not isinstance(key, dict) or key.get("n") != _N or key.get("e") != state.get("e"):
        raise ValueError("invalid key")
    private = key.get("d")
    if type(private) is not int or not (1 <= private < _PHI):
        raise ValueError("invalid key")
    value = pow(state["blinded"], private, _N)
    signed_state = dict(state)
    signed_state["phase"] = "signed"
    signed_state["signature"] = value
    return signed_state


def finalize_token(state, key):
    """Stage four: unblind, re-check and render the canonical token text."""
    if not isinstance(state, dict) or state.get("phase") != "signed":
        raise ValueError("bad phase")
    if not isinstance(key, dict) or key.get("n") != _N or key.get("e") != state.get("e"):
        raise ValueError("invalid key")
    value = state["signature"] * pow(state["factor"], -1, _N) % _N
    if pow(value, key["e"], _N) != state["digest"]:
        raise ValueError("invalid token")
    issued = dict(state)
    issued["phase"] = "issued"
    issued["token"] = encode_token(value)
    return issued


def verify_token(key, message, token):
    """Check a token against one message without touching any session state."""
    if not isinstance(key, dict) or key.get("n") != _N or type(key.get("e")) is not int:
        raise ValueError("invalid key")
    digest = hash_message(message)
    value = decode_token(token)
    return pow(value, key["e"], _N) == digest


def encode_token(value):
    """Render a token value as fixed width canonical text."""
    if type(value) is not int or not (1 <= value < _N):
        raise ValueError("invalid token")
    return "bsig1 %012x" % value


def decode_token(text):
    """Parse canonical token text back into its integer value."""
    if not isinstance(text, str):
        raise ValueError("invalid token")
    match = _TOKEN_TEXT.match(text)
    if match is None:
        raise ValueError("invalid token")
    value = int(match.group(1), 16)
    if not (1 <= value < _N):
        raise ValueError("invalid token")
    return value
