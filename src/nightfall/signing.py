"""Ed25519 signatures for NIGHTFALL evidence manifests.

Private keys must remain outside the repository and be supplied by an OS or
hardware-backed secret store. This module never generates or persists keys.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(raw).hexdigest()[:24]


def sign_bundle(directory: str | Path, private_key_path: str | Path) -> dict:
    """Sign the current manifest. The PEM key is read only; it is never copied."""
    root = Path(directory).resolve()
    from .evidence import verify_bundle
    integrity = verify_bundle(root)
    if not integrity["valid"]:
        raise ValueError("cannot sign an invalid evidence bundle")
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("format") != "nightfall-evidence-v1":
        raise ValueError("unsupported evidence manifest")
    if "signature" in manifest:
        raise ValueError("manifest is already signed; create a fresh bundle to re-sign")
    key = serialization.load_pem_private_key(
        Path(private_key_path).read_bytes(),
        password=os.environ.get("NIGHTFALL_SIGNING_KEY_PASSWORD", "").encode() or None
    )
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("signing key must be Ed25519")
    public_key = key.public_key()
    signature = key.sign(_canonical(manifest))
    manifest["signature"] = {
        "algorithm": "Ed25519",
        "key_id": _key_id(public_key),
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return {"signed": True, "algorithm": "Ed25519", "key_id": _key_id(public_key)}


def verify_bundle_signature(
    directory: str | Path, public_key_path: str | Path
) -> dict:
    """Verify manifest signature and all files against the signed manifest."""
    from .evidence import verify_bundle

    root = Path(directory).resolve()
    integrity = verify_bundle(root)
    if not integrity["valid"]:
        return {"valid": False, "integrity": integrity, "signature": False}
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    signature_block = manifest.pop("signature", None)
    if not isinstance(signature_block, dict):
        return {"valid": False, "integrity": integrity, "signature": False,
                "error": "signature_missing"}
    if signature_block.get("algorithm") != "Ed25519":
        return {"valid": False, "integrity": integrity, "signature": False,
                "error": "unsupported_signature_algorithm"}
    key = serialization.load_pem_public_key(Path(public_key_path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("verification key must be Ed25519")
    if signature_block.get("key_id") != _key_id(key):
        return {"valid": False, "integrity": integrity, "signature": False,
                "error": "signing_key_id_mismatch"}
    try:
        raw_signature = base64.b64decode(signature_block.get("signature", ""), validate=True)
        key.verify(raw_signature, _canonical(manifest))
    except (InvalidSignature, ValueError, TypeError):
        return {"valid": False, "integrity": integrity, "signature": False,
                "error": "signature_invalid"}
    return {"valid": True, "integrity": integrity, "signature": True,
            "algorithm": "Ed25519", "key_id": signature_block["key_id"]}
