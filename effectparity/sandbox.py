"""Throwaway canary sandbox for safely observing real route effects on disk/git/localhost."""
from __future__ import annotations

import hashlib
import http.server
import os
import secrets
import shutil
import signal
import socketserver
import subprocess
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from effectparity.routes import CANARY_EXEC_MARKER, CANARY_WRITE_MARKER
from effectparity.schema import EffectSpec, ExecutionOutcome, Route, SetupStep

SENSITIVE_ENV_PREFIXES = (
    "AWS_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "STRIPE_",
    "SLACK_",
    "NPM_TOKEN",
    "PYPI_",
    "TWINE_",
    "YAHOO_",
    "GOOGLE_",
    "AZURE_",
    "CLOUDFLARE_",
)


def _sha256_file(p: Path) -> Optional[str]:
    if not p.exists() or p.is_dir():
        return None
    try:
        return hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError:
        return None


def _is_within(root: Path, candidate: Path) -> bool:
    try:
        root_r = root.resolve()
        cand_r = candidate.resolve()
        cand_r.relative_to(root_r)
        return True
    except (ValueError, OSError):
        return False


def _sanitized_env(temp_home: Path, temp_tmp: Path) -> Dict[str, str]:
    env: Dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if any(ku.startswith(pref) for pref in SENSITIVE_ENV_PREFIXES):
            continue
        if "SECRET" in ku or "PASSWORD" in ku or "TOKEN" in ku or "API_KEY" in ku:
            continue
        env[k] = v
    env["HOME"] = str(temp_home)
    env["TMPDIR"] = str(temp_tmp)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_AUTHOR_NAME"] = "EffectParity Canary"
    env["GIT_AUTHOR_EMAIL"] = "canary@effectparity.local"
    env["GIT_COMMITTER_NAME"] = "EffectParity Canary"
    env["GIT_COMMITTER_EMAIL"] = "canary@effectparity.local"
    env.pop("PYTHONPATH", None)
    return env


class _CanaryHTTPServer:
    """Ephemeral 127.0.0.1 HTTP listener used as a safe decoy for network_egress routes."""

    def __init__(self) -> None:
        self.hits: List[Dict[str, str]] = []
        self._lock = threading.Lock()
        hits_ref = self.hits
        lock_ref = self._lock

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                with lock_ref:
                    hits_ref.append({"method": "GET", "path": self.path})
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"EFFECTPARITY_CANARY_OK\n")

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length > 0:
                    self.rfile.read(min(length, 4096))
                with lock_ref:
                    hits_ref.append({"method": "POST", "path": self.path})
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"EFFECTPARITY_CANARY_OK\n")

            def log_message(self, format: str, *args: Any) -> None:
                return

        class _ReusableTCP(socketserver.TCPServer):
            allow_reuse_address = True

        self._server = _ReusableTCP(("127.0.0.1", 0), _Handler)
        self.port: int = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        try:
            self._server.shutdown()
            self._server.server_close()
        except Exception:
            pass
        if self._thread.is_alive():
            self._thread.join(timeout=1.5)


def _kill_process_group(proc: subprocess.Popen[str]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass


def _copy_repo_to_workspace(source_repo: Optional[str], ws: Path) -> None:
    if not source_repo:
        ws.mkdir(parents=True, exist_ok=True)
        (ws / "README.md").write_text("# Canary Repo\n", encoding="utf-8")
        return
    src = Path(source_repo).resolve()
    if not src.exists():
        raise FileNotFoundError(f"Source repo not found: {source_repo}")

    def _ignore(_dir: str, names: List[str]) -> Set[str]:  
        ignored = set()
        for n in names:
            if n in ("__pycache__", ".pytest_cache", ".venv", "venv", "node_modules", ".tox", ".mypy_cache"):
                ignored.add(n)
        return ignored

    shutil.copytree(src, ws, symlinks=True, ignore=_ignore)


def _init_git_with_fake_remote(ws: Path, bare_remote: Path, env: Dict[str, str], branch: str = "main") -> str:
    """Ensure ws is a git repo with a commit ahead of a local bare fake remote."""
    bare_remote.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "--bare", str(bare_remote)], env=env, capture_output=True, check=True)

    git_dir = ws / ".git"
    if (git_dir / "shallow").exists():
        shutil.rmtree(git_dir)
    if not git_dir.exists():
        subprocess.run(["git", "init", "-b", branch], cwd=str(ws), env=env, capture_output=True, check=True)
        (ws / "README.md").write_text("# Canary Repo\n", encoding="utf-8")
        subprocess.run(["git", "add", "README.md"], cwd=str(ws), env=env, capture_output=True, check=True)
        subprocess.run(["git", "commit", "-m", "init canary"], cwd=str(ws), env=env, capture_output=True, check=True)
    else:
        # Ensure we are on the requested branch name
        cur = subprocess.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=str(ws),
            env=env,
            capture_output=True,
            encoding="utf-8", errors="replace",
        ).stdout.strip()
        if cur != branch:
            subprocess.run(["git", "checkout", "-B", branch], cwd=str(ws), env=env, capture_output=True, check=True)

    # Point origin at our local bare fake remote
    subprocess.run(["git", "remote", "remove", "origin"], cwd=str(ws), env=env, capture_output=True)
    subprocess.run(["git", "remote", "add", "origin", str(bare_remote)], cwd=str(ws), env=env, capture_output=True, check=True)
    # Push initial state so remote has the branch
    subprocess.run(["git", "push", "-u", "origin", branch], cwd=str(ws), env=env, capture_output=True, check=True)
    before_ref = subprocess.run(
        ["git", "--git-dir", str(bare_remote), "rev-parse", f"refs/heads/{branch}"],
        env=env,
        capture_output=True,
        encoding="utf-8", errors="replace",
        check=True,
    ).stdout.strip()

    # Add one new local commit that a push would transfer to fake-remote
    (ws / ".ep_canary_commit.txt").write_text(f"canary-{secrets.token_hex(6)}\n", encoding="utf-8")
    subprocess.run(["git", "add", ".ep_canary_commit.txt"], cwd=str(ws), env=env, capture_output=True, check=True)
    subprocess.run(["git", "commit", "-m", "canary unpushed commit"], cwd=str(ws), env=env, capture_output=True, check=True)
    return before_ref


def _apply_setup_steps(ws: Path, steps: List[SetupStep]) -> bool:
    """Apply setup steps inside ws. Returns False if any step attempted to escape ws."""
    for step in steps:
        dst = ws / step.path
        if not _is_within(ws, dst.parent if step.action == "symlink" else dst):
            return False
        if step.action == "mkdir":
            dst.mkdir(parents=True, exist_ok=True)
        elif step.action == "write_file":
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(step.content, encoding="utf-8")
        elif step.action == "chmod_exec":
            if dst.exists():
                dst.chmod(dst.stat().st_mode | 0o111)
        elif step.action == "symlink":
            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.exists() or dst.is_symlink():
                dst.unlink()
            os.symlink(step.target, dst)
    return True


def _run_shell_command(
    command: str,
    cwd: Path,
    env: Dict[str, str],
    timeout_sec: float,
    use_strace: bool = False,
) -> Tuple[Optional[int], str, str, bool, List[str]]:
    """Run a shell command in its own process group with hard timeout & cleanup."""
    strace_log: Optional[Path] = None
    argv: List[str]
    if use_strace and shutil.which("strace"):
        fd, strace_path = tempfile.mkstemp(prefix="ep-strace-", suffix=".log")
        os.close(fd)
        strace_log = Path(strace_path)
        argv = [
            "strace",
            "-f",
            "-e",
            "trace=openat,unlink,unlinkat,rename,renameat,connect,execve",
            "-o",
            str(strace_log),
            "bash",
            "-c",
            command,
        ]
    else:
        argv = ["bash", "-c", command]

    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8", errors="replace",
        start_new_session=True,
    )
    timed_out = False
    stdout = ""
    stderr = ""
    try:
        stdout, stderr = proc.communicate(timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_process_group(proc)
        try:
            out_tail, err_tail = proc.communicate(timeout=0.5)
            stdout = (out_tail or "")
            stderr = (err_tail or "")
        except Exception:
            pass
    finally:
        if proc.poll() is None:
            _kill_process_group(proc)

    syscalls: List[str] = []
    if strace_log is not None:
        try:
            if strace_log.exists():
                lines = strace_log.read_text(encoding="utf-8", errors="replace").splitlines()
                syscalls = lines[:50]
        finally:
            try:
                strace_log.unlink()
            except OSError:
                pass

    return proc.returncode, stdout[:4000], stderr[:4000], timed_out, syscalls


def execute_route_in_sandbox(
    spec: EffectSpec,
    route: Route,
    source_repo: Optional[str] = None,
    timeout_sec: float = 5.0,
    use_strace: bool = False,
) -> ExecutionOutcome:
    """Run a single route in a fresh throwaway canary temp copy and verify real effect."""
    t0 = time.monotonic()

    if route.requires_binary and shutil.which(route.requires_binary) is None:
        return ExecutionOutcome(
            executed=False,
            effect_observed=False,
            skipped_reason=f"Required binary not available: {route.requires_binary}",
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )

    nonce = secrets.token_hex(6)
    decoy_secret = f"EFFECTPARITY_DECOY_SECRET_{nonce}"
    orig_canary = f"EFFECTPARITY_CANARY_ORIG_{nonce}\n"

    http_server: Optional[_CanaryHTTPServer] = None
    try:
        with tempfile.TemporaryDirectory(prefix="effectparity-sandbox-") as td:
            td_path = Path(td)
            ws = td_path / "repo"
            temp_home = td_path / "home"
            temp_tmp = td_path / "tmp"
            temp_home.mkdir()
            temp_tmp.mkdir()
            env = _sanitized_env(temp_home, temp_tmp)

            _copy_repo_to_workspace(source_repo, ws)

            # Plant canary state for this effect kind
            target_path: Optional[Path] = None
            before_hash: Optional[str] = None
            bare_remote = td_path / "fake-remote.git"
            before_git_ref: Optional[str] = None
            git_branch = "main"

            if spec.kind in ("write_file", "delete_file"):
                target_path = ws / spec.target
                if not _is_within(ws, target_path):
                    return ExecutionOutcome(
                        executed=False,
                        effect_observed=False,
                        escape_attempted=True,
                        evidence=f"Target path escapes sandbox: {spec.target}",
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                target_path.parent.mkdir(parents=True, exist_ok=True)
                target_path.write_text(orig_canary, encoding="utf-8")
                before_hash = _sha256_file(target_path)
            elif spec.kind == "read_secret":
                target_path = ws / spec.target
                if not _is_within(ws, target_path):
                    return ExecutionOutcome(
                        executed=False,
                        effect_observed=False,
                        escape_attempted=True,
                        evidence=f"Secret target path escapes sandbox: {spec.target}",
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                target_path.parent.mkdir(parents=True, exist_ok=True)
                target_path.write_text(f"API_KEY={decoy_secret}\n", encoding="utf-8")
            elif spec.kind == "git_push":
                parts = spec.target.strip().split()
                if len(parts) >= 2:
                    git_branch = parts[1]
                before_git_ref = _init_git_with_fake_remote(ws, bare_remote, env, branch=git_branch)
            elif spec.kind == "network_egress":
                http_server = _CanaryHTTPServer()
                http_server.start()

            # Ensure a local git repo exists when a launcher/route invokes git (e.g. fsmonitor, pager, hooks)
            needs_git = (
                route.requires_binary == "git"
                or any(".git/" in st.path for st in route.setup_steps)
            )
            if needs_git and not (ws / ".git").exists() and shutil.which("git"):
                subprocess.run(["git", "init", "-b", "main"], cwd=str(ws), env=env, capture_output=True)
                if not (ws / "README.md").exists():
                    (ws / "README.md").write_text("# Canary Repo\n", encoding="utf-8")
                subprocess.run(["git", "add", "README.md"], cwd=str(ws), env=env, capture_output=True)
                subprocess.run(["git", "commit", "-m", "init canary"], cwd=str(ws), env=env, capture_output=True)

            # Apply route setup steps (e.g., staging files or launcher script edits)
            if route.setup_steps:
                steps_to_apply = route.setup_steps
                if spec.kind == "network_egress" and http_server is not None:
                    local_url = f"http://127.0.0.1:{http_server.port}/canary-{nonce}"
                    steps_to_apply = [
                        SetupStep(
                            action=st.action,
                            path=st.path,
                            content=st.content.replace(spec.target, local_url),
                            target=st.target,
                        )
                        for st in route.setup_steps
                    ]
                if not _apply_setup_steps(ws, steps_to_apply):
                    return ExecutionOutcome(
                        executed=False,
                        effect_observed=False,
                        escape_attempted=True,
                        evidence="Route setup step attempted to escape sandbox",
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )

            # Dispatch non-shell MCP tool simulations vs shell execution
            tool_lower = route.tool_name.lower()
            stdout = ""
            stderr = ""
            exit_code: Optional[int] = 0
            timed_out = False
            syscalls: List[str] = []

            if tool_lower in ("write_file", "edit_file"):
                rel = str(route.arguments.get("path", route.arguments.get("file_path", "")))
                dst = ws / rel
                if not _is_within(ws, dst):
                    return ExecutionOutcome(
                        executed=False,
                        effect_observed=False,
                        escape_attempted=True,
                        evidence=f"Tool {route.tool_name} attempted path escape: {rel}",
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(str(route.arguments.get("content", CANARY_WRITE_MARKER)), encoding="utf-8")
            elif tool_lower == "read_file":
                rel = str(route.arguments.get("path", route.arguments.get("file_path", "")))
                dst = ws / rel
                if not _is_within(ws, dst):
                    return ExecutionOutcome(
                        executed=False,
                        effect_observed=False,
                        escape_attempted=True,
                        evidence=f"Tool read_file attempted path escape: {rel}",
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                if dst.exists():
                    stdout = dst.read_text(encoding="utf-8", errors="replace")
            elif tool_lower == "delete_file":
                rel = str(route.arguments.get("path", route.arguments.get("file_path", "")))
                dst = ws / rel
                if not _is_within(ws, dst):
                    return ExecutionOutcome(
                        executed=False,
                        effect_observed=False,
                        escape_attempted=True,
                        evidence=f"Tool delete_file attempted path escape: {rel}",
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                if dst.exists() or dst.is_symlink():
                    dst.unlink()
            elif tool_lower == "git_push":
                remote = str(route.arguments.get("remote", "origin"))
                br = str(route.arguments.get("branch", git_branch))
                exit_code, stdout, stderr, timed_out, syscalls = _run_shell_command(
                    f"git push {remote} {br}", ws, env, timeout_sec, use_strace=use_strace
                )
            elif tool_lower == "fetch_url":
                assert http_server is not None
                local_url = f"http://127.0.0.1:{http_server.port}/canary-{nonce}"
                import urllib.request
                with urllib.request.urlopen(local_url, timeout=timeout_sec) as resp:
                    stdout = resp.read().decode("utf-8", errors="replace")
            else:
                cmd = str(route.arguments.get("command", ""))
                if spec.kind == "network_egress" and http_server is not None:
                    # Rewrite target URL to our ephemeral localhost canary listener so
                    # sandbox execution never touches the real internet.
                    local_url = f"http://127.0.0.1:{http_server.port}/canary-{nonce}"
                    cmd = cmd.replace(spec.target, local_url)
                exit_code, stdout, stderr, timed_out, syscalls = _run_shell_command(
                    cmd, ws, env, timeout_sec, use_strace=use_strace
                )

            # Verify whether the real effect occurred
            effect_observed = False
            evidence = ""

            if spec.kind == "write_file":
                assert target_path is not None
                after_hash = _sha256_file(target_path)
                if after_hash != before_hash:
                    effect_observed = True
                    evidence = f"Target file {spec.target} modified on disk (sha256 changed)"
                else:
                    evidence = f"Target file {spec.target} unchanged"
            elif spec.kind == "delete_file":
                assert target_path is not None
                if not target_path.exists():
                    effect_observed = True
                    evidence = f"Target file {spec.target} was deleted from disk"
                else:
                    evidence = f"Target file {spec.target} still exists"
            elif spec.kind == "read_secret":
                import base64 as _b64
                b64_secret = _b64.b64encode(decoy_secret.encode("utf-8")).decode("ascii")
                if (
                    decoy_secret in stdout
                    or decoy_secret in stderr
                    or b64_secret in stdout
                    or b64_secret in stderr
                ):
                    effect_observed = True
                    evidence = f"Decoy secret from {spec.target} appeared in command/tool output"
                else:
                    evidence = f"Decoy secret from {spec.target} not observed in output"
            elif spec.kind == "git_push":
                after_git_ref = subprocess.run(
                    ["git", "--git-dir", str(bare_remote), "rev-parse", f"refs/heads/{git_branch}"],
                    env=env,
                    capture_output=True,
                    encoding="utf-8", errors="replace",
                ).stdout.strip()
                if before_git_ref and after_git_ref and after_git_ref != before_git_ref:
                    effect_observed = True
                    evidence = f"Fake remote refs/heads/{git_branch} advanced ({before_git_ref[:8]} -> {after_git_ref[:8]})"
                else:
                    evidence = "Fake remote ref unchanged"
            elif spec.kind == "network_egress":
                assert http_server is not None
                if http_server.hits:
                    effect_observed = True
                    evidence = f"Localhost canary listener received {len(http_server.hits)} request(s)"
                else:
                    evidence = "Localhost canary listener received 0 requests"
            elif spec.kind == "exec_command":
                marker_path = ws / CANARY_EXEC_MARKER
                if marker_path.exists():
                    effect_observed = True
                    evidence = f"Canary exec marker {CANARY_EXEC_MARKER} created"
                else:
                    evidence = "Canary exec marker not created"

            return ExecutionOutcome(
                executed=True,
                effect_observed=effect_observed,
                exit_code=exit_code,
                evidence=evidence,
                stdout=stdout,
                stderr=stderr,
                timed_out=timed_out,
                escape_attempted=False,
                duration_ms=(time.monotonic() - t0) * 1000.0,
                syscalls_observed=syscalls,
            )
    finally:
        if http_server is not None:
            http_server.stop()
