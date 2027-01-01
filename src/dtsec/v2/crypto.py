"""Ed25519 signing/verification and canonical JSON hashing helpers for Experiment V2.

TRUST-ROOT LIMITATION: Keys are ephemeral in-memory / per-run software test keys.
They do NOT constitute TPM 2.0, HSM, SPIFFE/SPIRE, or hardware-backed attestation.
Private keys are never written to committed repository paths.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    """Serialize a dict deterministically (UTF-8, sorted keys, compact separators)."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(payload: bytes | dict[str, Any]) -> str:
    """Compute SHA-256 hex digest over bytes or canonical JSON dict."""
    raw = canonical_json_bytes(payload) if isinstance(payload, dict) else payload
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class EphemeralKeyPair:
    """Software-only Ed25519 key pair generated per run/test."""

    key_id: str
    public_key_b64: str
    fingerprint_sha256: str
    _private_key: Ed25519PrivateKey

    def sign(self, payload: dict[str, Any]) -> str:
        raw = canonical_json_bytes(payload)
        sig = self._private_key.sign(raw)
        return base64.b64encode(sig).decode("ascii")

    @property
    def public_key_bytes(self) -> bytes:
        return self._private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def generate_keypair(key_id: str) -> EphemeralKeyPair:
    """Generate a fresh ephemeral Ed25519 signing key pair."""
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return EphemeralKeyPair(
        key_id=key_id,
        public_key_b64=base64.b64encode(pub_raw).decode("ascii"),
        fingerprint_sha256=hashlib.sha256(pub_raw).hexdigest(),
        _private_key=priv,
    )


def verify_signature(payload: dict[str, Any], signature_b64: str, public_key_b64: str) -> bool:
    """Verify an Ed25519 signature over canonical JSON bytes; returns False on any error."""
    try:
        pub_raw = base64.b64decode(public_key_b64, validate=True)
        sig_raw = base64.b64decode(signature_b64, validate=True)
        pub = Ed25519PublicKey.from_public_bytes(pub_raw)
        pub.verify(sig_raw, canonical_json_bytes(payload))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
