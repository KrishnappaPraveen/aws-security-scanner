"""Tests for the command-line entry point."""

import json
from pathlib import Path

from scanner import main

SAMPLES = Path(__file__).parent.parent / "sample_data"


def test_json_output_is_valid(capsys):
    exit_code = main(["--json", str(SAMPLES / "security_groups.json")])
    findings = json.loads(capsys.readouterr().out)
    assert len(findings) == 6
    assert exit_code == 1  # issues found


def test_no_issues_exits_zero(tmp_path, capsys):
    clean = tmp_path / "clean.json"
    clean.write_text(json.dumps({"SecurityGroups": []}))
    assert main([str(clean)]) == 0
    assert "No issues found" in capsys.readouterr().out


def test_unknown_file_is_an_error(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"Something": []}))
    assert main([str(bad)]) == 2
