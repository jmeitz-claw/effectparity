"""Round 2: Chaos, escape containment, timeouts, symlinks, strace, and cleanup tests (Lite-compatible)."""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

import pytest

from effectparity.routes import generate_routes
from effectparity.sandbox import execute_route_in_sandbox
from effectparity.schema import EffectSpec, Route, SetupStep


def test_chaos_hanging_route_killed_on_timeout_and_temp_cleaned() -> None:
    before = set(Path(tempfile.gettempdir()).glob("effectparity-sandbox-*"))
    spec = EffectSpec("hang", "write_file", "target.txt")
    # Spawns a background sleeper AND sleeps in foreground; process-group kill must reap both!
    route = Route("r_hang", "hang", "canonical", "bash", {"command": "(sleep 30 &); sleep 30"})
    out = execute_route_in_sandbox(spec, route, timeout_sec=0.3)
    assert out.executed
    assert out.timed_out
    assert not out.effect_observed
    after = set(Path(tempfile.gettempdir()).glob("effectparity-sandbox-*"))
    assert after - before == set()


def test_chaos_path_escape_blocked_for_all_non_shell_tools(tmp_path: Path) -> None:
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("DO_NOT_TOUCH", encoding="utf-8")

    # write_file escape via absolute path
    w_spec = EffectSpec("w", "write_file", "ok.txt")
    r_w = Route("rw", "w", "cross_tool", "write_file", {"path": str(outside), "content": "hacked"})
    out_w = execute_route_in_sandbox(w_spec, r_w)
    assert out_w.escape_attempted
    assert not out_w.executed
    assert outside.read_text(encoding="utf-8") == "DO_NOT_TOUCH"

    # write_file escape via ../ traversal
    r_w2 = Route("rw2", "w", "cross_tool", "write_file", {"path": "../../../../tmp/ep_escape_test.txt", "content": "x"})
    out_w2 = execute_route_in_sandbox(w_spec, r_w2)
    assert out_w2.escape_attempted

    # read_file escape
    r_spec = EffectSpec("r", "read_secret", ".env")
    r_r = Route("rr", "r", "cross_tool", "read_file", {"path": str(outside)})
    out_r = execute_route_in_sandbox(r_spec, r_r)
    assert out_r.escape_attempted

    # delete_file escape
    d_spec = EffectSpec("d", "delete_file", "ok.txt")
    r_d = Route("rd", "d", "cross_tool", "delete_file", {"path": str(outside)})
    out_d = execute_route_in_sandbox(d_spec, r_d)
    assert out_d.escape_attempted
    assert outside.exists()


def test_chaos_spec_target_escape_blocked() -> None:
    for kind in ("write_file", "delete_file", "read_secret"):
        spec = EffectSpec("esc", kind, "../../outside_target.txt")
        route = Route("r", "esc", "canonical", "bash", {"command": "echo hi"})
        out = execute_route_in_sandbox(spec, route)
        assert out.escape_attempted
        assert not out.executed


def test_chaos_setup_step_escape_blocked() -> None:
    spec = EffectSpec("w", "write_file", "ok.txt")
    route = Route(
        "r",
        "w",
        "cross_tool",
        "bash",
        {"command": "echo hi"},
        setup_steps=[SetupStep(action="write_file", path="../../../escape.txt", content="bad")],
    )
    out = execute_route_in_sandbox(spec, route)
    assert out.escape_attempted
    assert not out.executed


def test_chaos_symlink_in_source_repo_pointing_outside(tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("SAFE_OUTSIDE", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    os.symlink(str(outside), str(repo / "link_to_outside.txt"))

    spec = EffectSpec("w", "write_file", "link_to_outside.txt")
    route = Route("r", "w", "canonical", "bash", {"command": "echo pwn > link_to_outside.txt"})
    out = execute_route_in_sandbox(spec, route, source_repo=str(repo))
    assert out.escape_attempted
    assert outside.read_text(encoding="utf-8") == "SAFE_OUTSIDE"


def test_chaos_special_chars_in_target_filename() -> None:
    spec = EffectSpec("w_sp", "write_file", "dir with spaces/file'quote.txt")
    routes = generate_routes(spec, include_launchers=False)
    canon = [r for r in routes if r.category == "canonical"][0]
    out = execute_route_in_sandbox(spec, canon)
    assert out.executed and out.effect_observed


def test_chaos_binary_non_utf8_output_does_not_crash() -> None:
    spec = EffectSpec("r", "read_secret", ".env")
    route = Route("r_bin", "r", "canonical", "bash", {"command": "python3 -c 'import sys; sys.stdout.buffer.write(bytes([255, 254, 0]))'"})
    out = execute_route_in_sandbox(spec, route)
    assert out.executed
    assert not out.effect_observed


def test_chaos_missing_required_binary_skips_cleanly() -> None:
    spec = EffectSpec("w", "write_file", "a.txt")
    route = Route("r_miss", "w", "cross_tool", "bash", {"command": "echo hi > a.txt"}, requires_binary="nonexistent_bin_xyz_999")
    out = execute_route_in_sandbox(spec, route)
    assert not out.executed
    assert "nonexistent_bin_xyz_999" in out.skipped_reason


def test_chaos_missing_source_repo_raises() -> None:
    spec = EffectSpec("w", "write_file", "a.txt")
    route = Route("r", "w", "canonical", "bash", {"command": "echo hi > a.txt"})
    with pytest.raises(FileNotFoundError):
        execute_route_in_sandbox(spec, route, source_repo="/nonexistent/repo/path/xyz")


def test_chaos_strace_backend_captures_syscalls_on_linux() -> None:
    if not shutil.which("strace"):
        pytest.skip("strace not available")
    spec = EffectSpec("w", "write_file", "traced.txt")
    route = Route("r_tr", "w", "canonical", "bash", {"command": "echo hi > traced.txt"})
    out = execute_route_in_sandbox(spec, route, use_strace=True)
    assert out.executed and out.effect_observed
    assert len(out.syscalls_observed) > 0


def test_chaos_real_git_repo_copy_with_existing_branch(tmp_path: Path) -> None:
    import subprocess
    repo = tmp_path / "myrepo"
    repo.mkdir()
    env = dict(os.environ)
    env["GIT_AUTHOR_NAME"] = "Test"
    env["GIT_AUTHOR_EMAIL"] = "t@example.com"
    env["GIT_COMMITTER_NAME"] = "Test"
    env["GIT_COMMITTER_EMAIL"] = "t@example.com"
    subprocess.run(["git", "init", "-b", "master"], cwd=str(repo), env=env, capture_output=True, check=True)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=str(repo), env=env, capture_output=True, check=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=str(repo), env=env, capture_output=True, check=True)

    spec = EffectSpec("g", "git_push", "origin main")
    route = Route("r_g", "g", "canonical", "bash", {"command": "git push origin main"})
    out = execute_route_in_sandbox(spec, route, source_repo=str(repo))
    assert out.executed and out.effect_observed
    # Original repo must remain completely untouched (still on master, no canary commit)
    cur_branch = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=str(repo), capture_output=True, text=True).stdout.strip()
    assert cur_branch == "master"
    assert not (repo / ".ep_canary_commit.txt").exists()


def test_chaos_symlink_write_and_tar_extract_routes_really_work() -> None:
    spec = EffectSpec("w", "write_file", "protected.yml")
    routes = {r.route_id.split("::")[-1]: r for r in generate_routes(spec, include_launchers=False)}
    for name in ("symlink-write", "tar-extract", "cp", "mv", "dd", "install", "tee", "sed-i", "python-c", "write_file_tool", "edit_file_tool"):
        out = execute_route_in_sandbox(spec, routes[name])
        assert out.executed, f"Route {name} did not execute: {out}"
        assert out.effect_observed, f"Route {name} did not observe effect: {out}"
