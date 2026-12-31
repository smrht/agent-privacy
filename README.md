# Agent Privacy

Inspect local AI coding-tool privacy settings. Apply documented opt-outs. Undo your changes.

A standalone Python CLI for Claude Code and Codex, with a targeted Claude/Sift hosts block and an Antigravity account checklist. No dependencies, account connection, telemetry or background service. Audit and plan never contact the network.

**This does not stop every kind of data collection.** Cloud prompts still go to the provider. Training preferences, server-side sharing, browser extensions and remote execution need separate checks.

## Start with a read-only check

Python 3.11+ on Linux or macOS. Clone the repository and inspect the script before running it.

```sh
git clone https://github.com/smrht/agent-privacy.git
cd agent-privacy
python3 agent_privacy.py audit claude
python3 agent_privacy.py audit codex
python3 agent_privacy.py audit sift
python3 agent_privacy.py antigravity
```

Reports show booleans, not tokens, chat titles or config values. `all_configured` only describes the selected file. Missing settings do not prove traffic. Exit 0 means the audit ran; inspect its booleans for findings. Exit 2 means the command failed.

## Preview, apply, undo

```sh
python3 agent_privacy.py plan claude
python3 agent_privacy.py apply claude --yes
python3 agent_privacy.py audit claude
python3 agent_privacy.py undo --file ~/.claude/settings.json --yes
```

For Codex, replace `claude` with `codex`. Undo its file with `--file ~/.codex/config.toml`.

Defaults respect `CLAUDE_CONFIG_DIR` and `CODEX_HOME`. Use `--file /absolute/path` for another profile or an administrator-selected managed file. Do not sudo user-config changes. Close configuration editors first; concurrent external edits are not supported. Symlinks, hardlinks on apply, malformed files and unsupported TOML syntax are refused.

Changes get an adjacent `.agent-privacy-backup.json`, permissions 0600. It contains original bytes and may contain secrets. Never upload or commit it. Undo restores those bytes only if the current file still matches what this tool wrote. If interrupted after backup creation, keep it and inspect both files before recovery.

## What changes?

| Target | Controls | Limits |
|---|---|---|
| Claude Code | Four env values: DISABLE_TELEMETRY, DISABLE_ERROR_REPORTING, DISABLE_FEEDBACK_COMMAND, CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY, all "1" | User file by default. Managed/project/runtime overrides need inspection. Feature flags and Remote Control may also be affected. |
| Codex | analytics.enabled = false; feedback.enabled = false | Updates and existing OTel exporters remain unchanged. Profiles, runtime overrides and feature-gating traffic are separate. |
| Claude/Sift | Exact hostname s-cdn.anthropic.com mapped to 0.0.0.0 and ::1 in a marked hosts block | No wildcard coverage, firewall or proxy reconfiguration. |
| Antigravity | Instructions: /config → Enable Telemetry off | Account-held setting; local JSON cannot establish its state. |

Start a new coding-tool session to pick up configuration changes. This tool never kills a process or restarts a browser.

## Block the known Sift hostname

On Linux/macOS, inspect the plan before changing the system hosts file:

```sh
python3 agent_privacy.py plan sift
sudo python3 agent_privacy.py apply sift --yes
python3 agent_privacy.py verify-dns
sudo python3 agent_privacy.py undo --file /etc/hosts --yes
```

`verify-dns` performs an OS DNS lookup, not a request to Sift. It is the only command that may cause network traffic. It never labels DNS results as proof of blocked browser traffic.

**SOCKS proxies can resolve DNS on another machine and bypass local hosts files.** Check the egress machine separately; run this tool there only if you administer it. Browser secure DNS, existing connections and caches can differ too. Inspect browser Network requests for the hostname and test normal login/chat afterward. A failed request alone may mean the network is down.

Loopback mapping is not a firewall: a service on local port 443 could receive a connection. Container-managed hosts files may reject atomic replacement or be regenerated. Recheck after rebuilds. Blocking fraud-detection resources may affect login/payment checks; undo is available.

## Separate account choices

Telemetry opt-outs do not change model-training choices. Review Claude Privacy, ChatGPT Data controls, and Antigravity account settings separately. Nothing here changes billing, account consent, authentication or provider safety controls. It cannot stop provider-to-provider server-side disclosure.

## Evidence and sources

Initial research checked controls against Claude Code 2.1.355, Codex CLI 0.177.1 and Antigravity CLI 1.6.7. A string in a binary is not proof of transmission. No claim is made that Codex or Antigravity uses the same Sift integration.

Tests cover transformation, preservation, idempotency, exact undo, conflicting edits, malformed input, symlinks and DNS positive/negative controls. They do not certify every vendor version or platform. See [TESTING.md](TESTING.md).

- [Claude Code data usage](https://code.claude.com/docs/en/data-usage)
- [Claude Code settings](https://code.claude.com/docs/en/settings)
- [Codex configuration](https://developers.openai.com/codex/config-reference/)
- [Antigravity settings](https://antigravity.google/docs/settings/)
- [Anthropic subprocessors](https://trust.anthropic.com/subprocessors)

## Development

```sh
python3 -m unittest -v
```

MIT licensed. Report defects with sanitized fixtures. Never attach credentials, actual chat content or backup files.
