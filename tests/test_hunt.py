from pathlib import Path

import pytest

from nightfall.hunt import hunt_directory

ROOT = Path(__file__).parents[1]


def test_hunt_finds_known_trace_and_preserves_evidence(tmp_path):
    source = tmp_path / "traces"
    source.mkdir()
    (source / "positive.jsonl").write_bytes(
        (ROOT / "examples/traces/agent_boundary_violation.jsonl").read_bytes()
    )
    (source / "benign.jsonl").write_bytes(
        (ROOT / "examples/traces/benign_control.jsonl").read_bytes()
    )

    result = hunt_directory(source, tmp_path / "hunt-output")

    assert result["files_scanned"] == 2
    assert result["files_with_findings"] == 1
    assert result["findings_total"] > 0
    bundle = tmp_path / "hunt-output" / result["detections"][0]["evidence_bundle"]
    assert (bundle / "trace.jsonl").is_file()
    assert (bundle / "findings.json").is_file()
    assert (bundle / "manifest.json").is_file()


def test_hunt_rejects_output_inside_source(tmp_path):
    source = tmp_path / "traces"
    source.mkdir()
    with pytest.raises(ValueError, match="outside"):
        hunt_directory(source, source / "output")


def test_hunt_refuses_to_overwrite_existing_output(tmp_path):
    source = tmp_path / "traces"
    source.mkdir()
    output = tmp_path / "existing"
    output.mkdir()
    with pytest.raises(FileExistsError, match="fresh destination"):
        hunt_directory(source, output)


def test_hunt_enforces_file_limit(tmp_path):
    source = tmp_path / "traces"
    source.mkdir()
    for name in ("a.jsonl", "b.jsonl"):
        (source / name).write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="max_files"):
        hunt_directory(source, tmp_path / "out", max_files=1)
