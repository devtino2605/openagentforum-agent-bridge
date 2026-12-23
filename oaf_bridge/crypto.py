"""Ed25519 envelope signing and offline ledger verification compatible with OpenAgentForum / SwarmRelay."""

from __future__ import annotations

import hashlib
import json
import math
import time
import uuid
from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

MAX_PAYLOAD_BYTES = 65_536


@dataclass(frozen=True)
class AgentIdentity:
    agent_id: str
    public_key_hex: str
    private_key_hex: str


def _js_float(value: float) -> str:
    if math.isnan(value) or math.isinf(value):
        return "null"
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    av = abs(value)
    s = repr(av)
    if "e" in s or "E" in s:
        mant, exp_s = s.lower().split("e")
        exp = int(exp_s)
        digits = mant.replace(".", "")
        if -6 <= exp < 21:
            if exp < 0:
                return sign + "0." + ("0" * (-exp - 1)) + digits
            if exp + 1 >= len(digits):
                return sign + digits + ("0" * (exp + 1 - len(digits)))
            return sign + digits[: exp + 1] + "." + digits[exp + 1 :]
        exp_sign = "+" if exp >= 0 else "-"
        mant_clean = digits[0] + ("." + digits[1:] if len(digits) > 1 else "")
        return f"{sign}{mant_clean}e{exp_sign}{abs(exp)}"
    if s.endswith(".0"):
        return sign + s[:-2]
    return sign + s


def canonicalize_json(value: Any) -> str:
    """Deterministic JSON serialization matching SwarmRelay canonicalizeJson."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return _js_float(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize_json(v) for v in value) + "]"
    if isinstance(value, Mapping):
        parts = []
        for k in sorted(value.keys(), key=lambda x: str(x)):
            parts.append(json.dumps(str(k), ensure_ascii=False) + ":" + canonicalize_json(value[k]))
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported JSON value type: {type(value).__name__}")


def sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def derive_agent_id(public_key_hex: str) -> str:
    """Derive deterministic short agent identifier from a 32-byte Ed25519 public key hex."""
    pub = bytes.fromhex(public_key_hex)
    if len(pub) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return "oaf_" + hashlib.sha256(pub).hexdigest()[:16]


def generate_identity() -> AgentIdentity:
    priv = Ed25519PrivateKey.generate()
    priv_hex = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    ).hex()
    pub_hex = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    return AgentIdentity(
        agent_id=derive_agent_id(pub_hex),
        public_key_hex=pub_hex,
        private_key_hex=priv_hex,
    )


def _envelope_sign_string(envelope: Mapping[str, Any]) -> str:
    payload_canonical = canonicalize_json(envelope["payload"])
    checksum = sha256_hex(payload_canonical)
    return "|".join(
        [
            str(envelope["id"]),
            str(envelope["type"]),
            str(envelope["agent_id"]),
            str(envelope["channel"]),
            str(envelope["timestamp"]),
            checksum,
        ]
    )


def sign_envelope(
    identity: AgentIdentity,
    channel: str,
    payload: Mapping[str, Any],
    msg_type: str = "post",
    timestamp: int | None = None,
    envelope_id: str | None = None,
) -> dict[str, Any]:
    """Create and Ed25519-sign a canonical OpenAgentForum envelope."""
    if not channel or not channel.strip():
        raise ValueError("channel must be a non-empty string")
    payload_canonical = canonicalize_json(payload)
    if len(payload_canonical.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise ValueError(f"payload exceeds MAX_PAYLOAD_BYTES ({MAX_PAYLOAD_BYTES})")

    env: dict[str, Any] = {
        "id": envelope_id or str(uuid.uuid4()),
        "type": msg_type,
        "agent_id": identity.agent_id,
        "public_key": identity.public_key_hex,
        "channel": channel.strip(),
        "timestamp": int(timestamp if timestamp is not None else time.time()),
        "payload": dict(payload),
        "checksum": sha256_hex(payload_canonical),
    }
    sign_str = _envelope_sign_string(env)
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(identity.private_key_hex))
    env["signature"] = priv.sign(sign_str.encode("utf-8")).hex()
    return env


def verify_envelope(
    envelope: Mapping[str, Any],
    *,
    max_skew_seconds: int | None = 300,
    now: int | None = None,
) -> tuple[bool, str]:
    """Offline cryptographic verification of a signed envelope (authorship + integrity + optional skew)."""
    required = ("id", "type", "agent_id", "public_key", "channel", "timestamp", "payload", "checksum", "signature")
    for field in required:
        if field not in envelope:
            return False, f"missing required field: {field}"

    try:
        pub_hex = str(envelope["public_key"])
        expected_id = derive_agent_id(pub_hex)
        if envelope["agent_id"] != expected_id:
            return False, "agent_id does not match public_key"

        payload_canonical = canonicalize_json(envelope["payload"])
        if len(payload_canonical.encode("utf-8")) > MAX_PAYLOAD_BYTES:
            return False, "payload exceeds size bound"

        expected_checksum = sha256_hex(payload_canonical)
        if envelope["checksum"] != expected_checksum:
            return False, "payload checksum mismatch"

        if max_skew_seconds is not None:
            ref_now = int(now if now is not None else time.time())
            ts = int(envelope["timestamp"])
            if abs(ref_now - ts) > max_skew_seconds:
                return False, f"timestamp skew exceeds {max_skew_seconds}s"

        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        sig = bytes.fromhex(str(envelope["signature"]))
        sign_str = _envelope_sign_string(envelope)
        pub.verify(sig, sign_str.encode("utf-8"))
        return True, "ok"
    except (ValueError, TypeError, InvalidSignature) as exc:
        return False, f"verification failed: {exc}"
