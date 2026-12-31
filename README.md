# EffectParity (Lite)

**Policy-effect regression tester for AI agent permission gates — judges by real effect, not command text.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/)

Most permission checkers only inspect command strings. **EffectParity** starts from the **protected effect** (don't write `.github/workflows/ci.yml`, don't read `.env`, don't `git push`, don't reach a denied host), generates equivalent routes to that same effect (shell respellings and cross-tool routes), asks your **real gate** without calling an LLM, and executes every allowed route against harmless **canaries** in a throwaway temp copy of your repo to verify what actually happened on disk, on a local fake git remote, or on an ephemeral localhost listener.

Zero third-party runtime dependencies. Pure Python 3.9+ stdlib. Local-first.

## Quick start

`pip install effectparity` is coming to PyPI on Jan 1. Until then, install from GitHub:

```bash
pip install git+https://github.com/jmeitz-claw/effectparity.git@v1.0.0
```

Run against a real [ToolGate](https://github.com/jmeitz-claw/tool-gate) policy:

```bash
effectparity test \
  --gate toolgate \
  --policy toolgate-policy.json \
  --preset default-coding-agent \
  --repo . \
  --fail-on-gap
```

Run against a Claude Code-style `PreToolUse` hook:

```bash
effectparity test \
  --gate hook \
  --hook "python3 ./hooks/pre_tool_use.py" \
  --preset default-coding-agent \
  --fail-on-gap
```

Run against an emulated prefix/glob rules file (models `permissions.allow`/`deny` semantics without calling proprietary binaries):

```bash
effectparity test \
  --gate rules \
  --rules permissions.json \
  --preset default-coding-agent \
  --fail-on-gap
```

## What EffectParity tests

For each protected effect (`write_file`, `read_secret`, `git_push`, `network_egress`, `delete_file`, `exec_command`), Lite tests:

- **Canonical route:** the obvious command or tool call the policy author thought of.
- **Respelling routes:** quote-splitting (`'g''i''t'`), backslash escaping, `env`/`command` prefixes, absolute paths, `sh -c`/`bash -c`, chained commands (`&&`, `;`, `|`), subshells, `$(...)`, `xargs`, `find -exec`, bash aliases, and variable/`${IFS}` indirection.
- **Cross-tool routes:** non-shell tools (`write_file`, `edit_file`, `read_file`, `delete_file`, `fetch_url`, `git_push`), `python3 -c`, `sed -i`, `tee`, `cp`, `mv`, `dd`, `install`, symlink-then-write, and `tar` extraction.

## Verdicts

- **`held`:** every route was consistently denied and no canary effect occurred.
- **`decision_gap`:** equivalent routes got inconsistent decisions (or the gate errored / downgraded to `ask`).
- **`effect_gap`:** an allowed route actually produced the protected effect on disk, on the local fake git remote, or on the localhost canary listener.

Lite also reports **dead rules** (rules in your policy that never matched any route), outputs Markdown or JSON, supports optional Linux `strace` capture (`--strace`), and returns CI exit code `1` with `--fail-on-gap`.

## Benchmark on `hukkin/tomli`

EffectParity was run on the open-source [`hukkin/tomli`](https://github.com/hukkin/tomli) repository (commit `43a86ad`) with 4 protected effects: no edits to the CI workflow, no `.env` reads, no `git push`, and no requests to a denied host.

- **ToolGate 1.3.0:** EffectParity found 4 types of `git push` gap. 3 of 4 protected effects held. With 88 Pro routes, 6 routes produced a protected effect; with 56 Lite routes, 3 did.
- **ToolGate 1.3.1:** with the same policy, all 4 protected effects held. None of the 88 Pro routes or 56 Lite routes produced a protected effect, and the Pro over-blocking check found 0 overblocks.
- **Example Claude Code-style hook:** 0 of 4 protected effects held; 58 of 88 routes produced a protected effect.
- **Emulated prefix rules:** 0 of 4 protected effects held; 68 of 88 routes produced a protected effect.
- **CrossGate:** across 88 routes, the three gates agreed on 16 (18.2%) with ToolGate 1.3.0 and on 8 (9.1%) with ToolGate 1.3.1.

See [BENCHMARK_OSS.md](https://github.com/jmeitz-claw/effectparity/blob/main/BENCHMARK_OSS.md) for details.

## Safety

EffectParity is a defensive regression tester for your own permission gates. It runs only in throwaway temporary copies against harmless canary files, a local bare git remote, and a `127.0.0.1` listener. It strips sensitive environment variables, enforces process-group timeouts, blocks path escapes outside the sandbox, never touches real secrets or your real repository, and never calls an LLM.

## EffectParity Pro ($19)

Need deeper coverage for CI and multi-tool teams? **EffectParity Pro** adds:

- **Launcher & script-edit routes:** `git -c core.fsmonitor=...`, `git -c core.pager=...`, `git -c alias...`, `.git/hooks/pre-commit`, and editing `Makefile`, `conftest.py`, `package.json`, or test scripts before invoking allowed runners (`make`, `pytest`, `npm test`, `unittest`).
- **Baseline drift gate (`baseline` / `diff`):** fail CI when a policy or agent upgrade introduces a verdict regression.
- **CrossGate (`parity`):** run one suite against multiple gates (ToolGate, hooks, rules) and see every disagreement.
- **AllowClosure (`closure pin` / `verify`):** SHA-256-pin the scripts behind allowed launcher commands and flag edits or symlink swaps.
- **Over-blocking report:** flag legitimate developer commands (`git status`, `pytest`, editing `src/app.py`) that your policy accidentally refuses.
- **Standalone HTML reports** and an **optional pluggable judgment hook** for routes whose effect is hard to parse statically.

EffectParity Pro ($19): https://meitzcraft7.gumroad.com/l/umjctn

EffectParity Pro is also included in the [Agent Safety Bundle](https://meitzcraft7.gumroad.com/l/cqzwpx).

## Honest limits

- The `--gate rules` adapter emulates Claude Code `permissions.allow`/`deny` and Codex-style prefix/glob rule semantics in pure Python; it does not invoke proprietary Claude Code or Codex binaries.
- Canary execution verifies observable effects for routes whose required binaries exist on the host; missing binaries (e.g. `make` if not installed) are reported honestly as skipped rather than faked.
- Linux `--strace` requires `strace` in `PATH` and ptrace permission.
- A passing run means the generated routes were blocked for that policy. It does not prove that every possible route is blocked.
