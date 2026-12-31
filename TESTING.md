# Release verification

Version 0.1.0, 31 December 2026.

22 standard-library unittest cases passed on Linux with Python 3.11+. They include subprocess tests for audit → plan → apply → audit → undo on temporary fixtures for all three writable targets. Missing consent and malformed input fail. Config values are not printed in failure output. DNS checks include a public-address negative control and a loopback positive control.

Read-only checks on an existing Linux installation confirmed the four Claude managed values, local hosts entries and local-only OS resolution. Those checks do not prove that every process or proxy uses those settings.

No release mutation tests were run on live vendor accounts or system hosts files. macOS uses the same standard-library code and paths but has not received a live-machine release test. Windows is not supported in this release. No claim is made about zero network traffic from the AI products.

Run `python3 -m unittest -v` to reproduce fixture tests. Tests use disposable directories; they do not call provider APIs. Set TMPDIR to a suitable local directory if needed.

Design choices: terminal interface for inspectable configuration changes; Python standard library instead of an installer dependency; exact Sift hostname instead of a broad vendor denylist; conflict-safe byte restoration instead of overwriting newer edits. These are maintainer choices, not vendor guarantees.
