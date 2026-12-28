"""Tamper-evident local evidence bundles using SHA-256 manifests."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .engine import analyze
from .reporting import to_json
from .schema import load_jsonl

REQUIRED_FILES = {"trace.jsonl", "findings.json"}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_bundle(trace: str | Path, destination: str | Path) -> dict:
    source, output = Path(trace).resolve(), Path(destination).resolve()
    output.mkdir(parents=True, exist_ok=True)
    report = to_json(analyze(load_jsonl(source))) + "\n"
    report_path = output / "findings.json"
    report_path.write_text(report, encoding="utf-8")
    copied_trace = output / "trace.jsonl"
    copied_trace.write_bytes(source.read_bytes())
    manifest = {
        "format": "nightfall-evidence-v1",
        "files": {
            "trace.jsonl": sha256_file(copied_trace),
            "findings.json": sha256_file(report_path),
        },
        "note": "Hashes detect modification; this manifest is not a digital signature."
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                         encoding="utf-8")
    return manifest


def verify_bundle(directory: str | Path) -> dict:
    root = Path(directory).resolve()
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("format") != "nightfall-evidence-v1":
        raise ValueError("unsupported evidence manifest format")
    files = manifest.get("files")
    if not isinstance(files, dict) or set(files) != REQUIRED_FILES:
        raise ValueError("evidence manifest must contain exactly the required files")
    checks = {}
    for name, expected in files.items():
        candidate = (root / name).resolve()
        if root not in candidate.parents or not candidate.is_file():
            checks[name] = False
        else:
            checks[name] = sha256_file(candidate) == expected
    return {"valid": all(checks.values()), "checks": checks}
