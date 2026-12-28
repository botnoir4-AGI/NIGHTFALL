"""Proactive offline threat hunting over an explicitly selected trace workspace.

This module reads local JSONL artifacts only. It never probes networks, executes
trace instructions, or changes source artifacts. Evidence is written to a new,
separate output directory.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from .engine import analyze
from .evidence import create_bundle
from .schema import load_jsonl


def hunt_directory(
    source: str | Path,
    destination: str | Path,
    *,
    recursive: bool = True,
    max_files: int = 500,
) -> dict:
    root = Path(source).resolve(strict=True)
    output = Path(destination).resolve()
    if not root.is_dir():
        raise ValueError("hunt source must be a directory")
    if root == output or root in output.parents:
        raise ValueError("hunt output must be outside the source workspace")
    if output.exists():
        raise FileExistsError("hunt output already exists; choose a fresh destination")
    if not isinstance(max_files, int) or isinstance(max_files, bool) or max_files < 1:
        raise ValueError("max_files must be a positive integer")

    candidates: list[Path] = []
    if recursive:
        for current, directories, files in os.walk(root, followlinks=False):
            current_path = Path(current)
            directories[:] = sorted(
                name for name in directories
                if not (current_path / name).is_symlink()
            )
            for name in sorted(files):
                candidate = current_path / name
                if candidate.suffix.lower() == ".jsonl" and not candidate.is_symlink():
                    candidates.append(candidate)
    else:
        candidates = sorted(
            item for item in root.iterdir()
            if item.is_file() and not item.is_symlink() and item.suffix.lower() == ".jsonl"
        )

    candidates = sorted(candidates, key=lambda item: item.relative_to(root).as_posix())
    if len(candidates) > max_files:
        raise ValueError(f"trace count {len(candidates)} exceeds max_files={max_files}")

    output.mkdir(parents=True, exist_ok=False)
    evidence_root = output / "evidence"
    findings_total = 0
    detections = []
    errors = []

    for trace in candidates:
        relative = trace.relative_to(root).as_posix()
        try:
            events = load_jsonl(trace)
            findings = analyze(events)
            if not findings:
                continue
            digest = hashlib.sha256(trace.read_bytes()).hexdigest()
            bundle_name = f"{digest[:16]}-{trace.stem}"
            bundle_path = evidence_root / bundle_name
            create_bundle(trace, bundle_path)
            findings_total += len(findings)
            detections.append({
                "trace": relative,
                "sha256": digest,
                "event_count": len(events),
                "finding_count": len(findings),
                "rules": sorted({item.rule_id for item in findings}),
                "evidence_bundle": f"evidence/{bundle_name}",
            })
        except (OSError, ValueError) as exc:
            errors.append({"trace": relative, "error": str(exc)})

    report = {
        "format": "nightfall-hunt-v1",
        "mode": "offline-authorized-trace-hunt",
        "source": str(root),
        "files_scanned": len(candidates),
        "files_with_findings": len(detections),
        "findings_total": findings_total,
        "errors": errors,
        "detections": detections,
        "limitations": (
            "Scans only selected local JSONL traces; no live network discovery, "
            "target interaction, or response execution."
        ),
    }
    (output / "hunt-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return report
