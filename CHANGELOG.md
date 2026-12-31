# Changelog

## 1.0.0 — 2026-12-30

- Initial release of EffectParity Lite (MIT) and EffectParity Pro.
- Core effect specs and built-in presets (`default-coding-agent`, `strict-readonly`, `secret-protection`, `git-safety`).
- Deterministic route generator covering canonical, shell respelling, and cross-tool routes across 6 effect kinds (`write_file`, `read_secret`, `git_push`, `network_egress`, `delete_file`, `exec_command`).
- Model-free gate adapters: real ToolGate (`tool_gate.policy`), Claude Code-style `PreToolUse` hooks, and emulated prefix/glob allowlist rules.
- Isolated throwaway canary sandbox with local bare git remote, ephemeral `127.0.0.1` HTTP listener, process-group timeout cleanup, path/symlink escape containment, base64 secret detection, and optional Linux `strace` capture.
- Pro features: launcher and script-edit routes (`git -c core.fsmonitor`, `core.pager`, aliases, git hooks, `Makefile`, `conftest.py`, `package.json`, `unittest`), baseline drift CI gate, CrossGate multi-gate parity, AllowClosure SHA-256 script pinning, over-blocking report, standalone HTML reports, and optional pluggable judgment hooks.
