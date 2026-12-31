#!/usr/bin/env python3
"""Local privacy controls. Python 3.11+, standard library only."""
import argparse
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import tempfile
import tomllib

VERSION = "0.1.0"
FLAGS = dict.fromkeys(("DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING",
                      "DISABLE_FEEDBACK_COMMAND", "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY"), "1")
HOST = "s-cdn.anthropic.com"
BEGIN = "# BEGIN agent-privacy sift"
END = "# END agent-privacy sift"
BLOCK = f"{BEGIN}\n0.0.0.0 {HOST}\n::1 {HOST}\n{END}\n"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def safe_path(path):
    path = Path(os.path.abspath(os.path.expanduser(str(path))))
    for item in (path, *path.parents):
        if item.is_symlink():
            raise ValueError("Symlink paths are refused; select the real file explicitly.")
    if path.exists() and not path.is_file():
        raise ValueError("Target must be a regular file.")
    return path


def read(path):
    return path.read_bytes() if path.exists() else b""


def parse(data, target):
    text = data.decode("utf-8")
    if target == "claude":
        obj = json.loads(text or "{}")
        if not isinstance(obj, dict) or not isinstance(obj.get("env", {}), dict):
            raise ValueError("Expected a JSON object with an env object.")
        return obj
    if target == "codex":
        return tomllib.loads(text)
    return text


def transform(data, target):
    obj = parse(data, target)
    if target == "claude":
        obj.setdefault("env", {}).update(FLAGS)
        return (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode()
    if target == "codex":
        expected = copy.deepcopy(obj)
        for key in ("analytics", "feedback"):
            if key in obj and not isinstance(obj[key], dict):
                raise ValueError("Expected TOML table.")
            expected.setdefault(key, {})["enabled"] = False
        text = data.decode()
        for key in ("analytics", "feedback"):
            pattern = rf"(?m)^\[{key}\][ \t]*(?:#.*)?$"
            match = re.search(pattern, text)
            if match:
                start = match.end()
                rest = text[start:]
                next_table = re.search(r"(?m)^\s*\[", rest)
                end = start + next_table.start() if next_table else len(text)
                body = text[start:end]
                line = r"(?m)^[ \t]*enabled[ \t]*=.*$"
                if re.search(line, body):
                    body = re.sub(line, "enabled = false", body)
                else:
                    body = "\nenabled = false" + body
                text = text[:start] + body + text[end:]
            elif key not in obj:
                text = text.rstrip() + f"\n\n[{key}]\nenabled = false\n"
            else:
                raise ValueError("Nonstandard TOML table syntax. Edit this setting manually.")
        if tomllib.loads(text) != expected:
            raise ValueError("TOML semantic preservation check failed; no write.")
        return text.encode()
    if BEGIN in obj or END in obj:
        if obj.count(BEGIN) != 1 or obj.count(END) != 1 or BLOCK not in obj:
            raise ValueError("Existing managed hosts block differs; inspect it first.")
        return data
    return (obj + ("" if not obj or obj.endswith("\n") else "\n") + BLOCK).encode()


def write_atomic(path, data, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".agent-privacy-", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def apply(path, target):
    path = safe_path(path)
    backup = safe_path(str(path) + ".agent-privacy-backup.json")
    before = read(path)
    after = transform(before, target)
    if before == after:
        return "already configured; no write"
    if backup.exists():
        raise ValueError("Backup already exists; undo or resolve it before applying again.")
    if path.exists() and path.stat().st_nlink != 1:
        raise ValueError("Hardlinked targets are refused.")
    mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o600
    if path.exists() and path.stat().st_uid != os.geteuid():
        raise ValueError("Run as the target owner; ownership will not be changed.")
    record = {"version": 1, "target": str(path), "existed": path.exists(),
              "before": before.hex(), "after_sha256": digest(after), "mode": mode}
    # Exclusive durable backup before changing the target.
    fd = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(record, stream)
        stream.flush()
        os.fsync(stream.fileno())
    if read(path) != before:
        raise ValueError("File changed during apply; backup retained, no write.")
    write_atomic(path, after, mode)
    return "applied; private backup saved beside target"


def undo(path):
    path = safe_path(path)
    backup = safe_path(str(path) + ".agent-privacy-backup.json")
    record = json.loads(backup.read_text())
    if record.get("version") != 1 or record.get("target") != str(path):
        raise ValueError("Backup does not match target.")
    if digest(read(path)) != record["after_sha256"]:
        raise ValueError("Target changed since apply; refusing to overwrite newer edits.")
    if path.exists() and path.stat().st_uid != os.geteuid():
        raise ValueError("Run as the target owner.")
    if record["existed"]:
        write_atomic(path, bytes.fromhex(record["before"]), record["mode"])
    else:
        path.unlink()
    backup.unlink()
    return "restored exact previous bytes"


def audit(path, target):
    data = read(safe_path(path))
    obj = parse(data, target)
    if target == "claude":
        checks = {k: obj.get("env", {}).get(k) == v for k, v in FLAGS.items()}
    elif target == "codex":
        checks = {k: isinstance(obj.get(k), dict) and obj[k].get("enabled") is False
                  for k in ("analytics", "feedback")}
    else:
        addresses = []
        for line in obj.splitlines():
            parts = line.split("#", 1)[0].split()
            if len(parts) > 1 and HOST in parts[1:]:
                addresses.append(parts[0])
        checks = {"hosts_entries_present": bool(addresses),
                  "all_entries_local": bool(addresses) and all(local(a) for a in addresses)}
    return {"target": target, "scope": "selected file only",
            "checks": checks, "all_configured": all(checks.values()),
            "network_egress_verified": False}


def local(address):
    ip = ipaddress.ip_address(address)
    return ip.is_loopback or ip.is_unspecified


def verify_dns():
    addresses = sorted({row[4][0] for row in socket.getaddrinfo(HOST, 443)})
    return {"target": HOST, "all_resolved_addresses_local": bool(addresses) and all(map(local, addresses)),
            "scope": "OS resolver only; proxies, browser DNS and existing connections not tested",
            "network_egress_verified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("audit", "plan", "apply"):
        p = sub.add_parser(command)
        p.add_argument("target", choices=("claude", "codex", "sift"))
        p.add_argument("--file", type=Path, help="Override the selected settings/hosts file.")
        if command == "apply":
            p.add_argument("--yes", action="store_true", required=True)
    p = sub.add_parser("undo")
    p.add_argument("--file", type=Path, required=True)
    p.add_argument("--yes", action="store_true", required=True)
    sub.add_parser("verify-dns")
    sub.add_parser("antigravity")
    args = parser.parse_args()
    try:
        if args.command == "antigravity":
            print("Account setting: open /config in Antigravity and turn Enable Telemetry off.\n"
                  "Account state cannot be verified from local settings.json. Training controls are separate.")
            return 0
        if args.command == "verify-dns":
            result = verify_dns()
        else:
            if args.command == "undo":
                print(undo(args.file))
                return 0
            defaults = {
                "claude": Path(os.environ.get("CLAUDE_CONFIG_DIR", str(Path.home() / ".claude"))) / "settings.json",
                "codex": Path(os.environ.get("CODEX_HOME", str(Path.home() / ".codex"))) / "config.toml",
                "sift": Path("/etc/hosts")}
            path = safe_path(args.file or defaults[args.target])
            if args.command == "apply":
                print(apply(path, args.target))
                return 0
            result = audit(path, args.target)
            if args.command == "plan":
                before = read(path)
                after = transform(before, args.target)
                result["would_change"] = before != after
                result["backup_required"] = before != after
                result["values"] = FLAGS if args.target == "claude" else (
                    {"analytics.enabled": False, "feedback.enabled": False}
                    if args.target == "codex" else {"blocked_hostname": HOST})
        print(json.dumps(result, indent=2))
        return 0
    except (OSError, ValueError, KeyError) as error:
        # Never echo config bytes or exception strings (they can contain secrets).
        print(f"Stopped ({type(error).__name__}). No success claimed. Check file permissions, syntax, "
              "symlinks, existing backup or edits after apply.", file=__import__("sys").stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
