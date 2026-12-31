"""Leak & edition-separation tests proving EffectParity Lite contains zero Pro code."""
from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest

import effectparity
from effectparity.cli import build_parser, main as cli_main


def test_lite_edition_marker_and_no_pro_modules_importable() -> None:
    assert effectparity.EDITION == "lite"
    for mod in (
        "effectparity.launchers",
        "effectparity.drift",
        "effectparity.crossgate",
        "effectparity.closure",
        "effectparity.overblock",
        "effectparity.html_report",
        "effectparity.judgment",
    ):
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module(mod)


def test_lite_package_tree_has_no_pro_files() -> None:
    pkg_dir = Path(effectparity.__file__).parent
    files = {p.name for p in pkg_dir.glob("*.py")}
    for pro_file in (
        "launchers.py",
        "drift.py",
        "crossgate.py",
        "closure.py",
        "overblock.py",
        "html_report.py",
        "judgment.py",
    ):
        assert pro_file not in files


def test_lite_cli_excludes_all_pro_subcommands_and_html_format() -> None:
    parser = build_parser()
    sub_actions = [a for a in parser._actions if hasattr(a, "choices") and isinstance(a.choices, dict)]
    choices = set(sub_actions[0].choices.keys())
    assert {"test", "init-specs", "list-presets", "version"}.issubset(choices)
    for pro_cmd in ("baseline", "diff", "parity", "closure", "report"):
        assert pro_cmd not in choices


def test_lite_cli_end_to_end_rules_and_version(tmp_path: Path, capsys) -> None:
    assert cli_main(["version"]) == 0
    assert "(lite)" in capsys.readouterr().out

    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps({"deny": ["Bash(cat .env:*)"], "default": "allow"}), encoding="utf-8")
    out_json = tmp_path / "out.json"
    rc = cli_main([
        "test",
        "--gate", "rules",
        "--rules", str(rules),
        "--preset", "secret-protection",
        "--format", "json",
        "-o", str(out_json),
        "--fail-on-gap",
    ])
    assert rc == 1
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["edition"] == "lite"
    assert data["summary"]["effect_gap"] >= 1
