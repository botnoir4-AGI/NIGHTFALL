import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nightfall.evidence import create_bundle
from nightfall.signing import sign_bundle, verify_bundle_signature


def test_signed_evidence_verifies_and_detects_tampering(tmp_path):
    trace = tmp_path / "trace.jsonl"
    trace.write_text(
        '{"event_id":"e1","timestamp":"2026-01-01T00:00:00Z",'
        '"actor":"agent","action":"content.ingest"}\n',
        encoding="utf-8",
    )
    bundle = tmp_path / "bundle"
    create_bundle(trace, bundle)
    private_key = Ed25519PrivateKey.generate()
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    private_path.write_bytes(private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    public_path.write_bytes(private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))

    signed = sign_bundle(bundle, private_path)
    assert signed["signed"] is True
    assert verify_bundle_signature(bundle, public_path)["valid"] is True

    manifest_path = bundle / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["note"] = "rewritten"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert verify_bundle_signature(bundle, public_path)["valid"] is False


def test_signed_evidence_rejects_wrong_public_key(tmp_path):
    trace = tmp_path / "trace.jsonl"
    trace.write_text(
        '{"event_id":"e1","timestamp":"2026-01-01T00:00:00Z",'
        '"actor":"agent","action":"content.ingest"}\n',
        encoding="utf-8",
    )
    bundle = tmp_path / "bundle"
    create_bundle(trace, bundle)
    key = Ed25519PrivateKey.generate()
    wrong = Ed25519PrivateKey.generate()
    private_path, public_path = tmp_path / "private.pem", tmp_path / "wrong.pem"
    private_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    public_path.write_bytes(wrong.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    sign_bundle(bundle, private_path)
    result = verify_bundle_signature(bundle, public_path)
    assert result["valid"] is False
    assert result["error"] == "signing_key_id_mismatch"
