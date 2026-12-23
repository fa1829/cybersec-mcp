"""Tamper-evident audit log of every tool invocation.

OWASP MCP Top 10 lists "lack of audit and telemetry" as its own risk category:
when an agent calls tools autonomously, an unlogged call is an action nobody
can reconstruct afterwards.

Each record carries the SHA-256 of the previous record, so any edit or deletion
in the middle of the file breaks the chain and ``verify_chain`` reports where.
A chain alone cannot show that records were cut off the *end*, so a small anchor
file beside the log stores the expected record count and head hash.
This is tamper-*evident*, not tamper-*proof*: an attacker who can write the file
can recompute the whole chain and the anchor. Ship the file to append-only storage if you need
more than evidence of local edits.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from . import config

try:
    import fcntl
except ImportError:  # native Windows: single-process use only
    fcntl = None  # type: ignore[assignment]

GENESIS = "0" * 64

# Arguments that must never reach disk, in full or in part.
_NEVER_LOG = {"password"}


def _digest(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _redact_args(args: dict[str, Any]) -> dict[str, Any]:
    """Log the shape of an argument set without logging its secrets."""
    out: dict[str, Any] = {}
    for key, value in args.items():
        if key in _NEVER_LOG:
            out[key] = f"<redacted len={len(str(value))}>"
        elif isinstance(value, str) and len(value) > 256:
            out[key] = value[:256] + "…"
        else:
            out[key] = value
    return out


def anchor_path(path: Path) -> Path:
    if config.AUDIT_ANCHOR_PATH is not None and path == config.AUDIT_PATH:
        return config.AUDIT_ANCHOR_PATH
    return path.with_name(path.name + ".anchor")


@contextmanager
def _locked(path: Path) -> Iterator[None]:
    """Serialise writers: two MCP clients can each run their own server process."""
    fd = os.open(path.with_name(path.name + ".lock"), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)  # closing releases the lock


def _read_anchor(path: Path) -> tuple[int, str] | None:
    """Return (count, head), or None if there is no anchor yet."""
    try:
        data = json.loads(anchor_path(path).read_text(encoding="utf-8"))
        return int(data["count"]), str(data["head"])
    except FileNotFoundError:
        return None
    except (ValueError, KeyError, TypeError):
        return -1, "unreadable"


def _write_anchor(path: Path, count: int, head: str) -> None:
    target = anchor_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    fd = os.open(temporary, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps({"count": count, "head": head}) + "\n")
    os.replace(temporary, target)  # atomic: never leaves a half-written anchor


def _last_entry(path: Path) -> dict[str, Any] | None:
    if not path.exists() or path.stat().st_size == 0:
        return None
    with path.open("rb") as handle:
        size = handle.seek(0, os.SEEK_END)
        handle.seek(max(0, size - 65_536))
        tail = handle.read().decode("utf-8", "replace").strip().splitlines()
    try:
        entry = json.loads(tail[-1])
        return entry if isinstance(entry, dict) else None
    except (ValueError, IndexError):
        return None


def _chain_position(path: Path) -> tuple[int, str]:
    """Where the next record attaches: (records so far, previous hash).

    The anchor wins over the file. If the log was cut, the next record still
    points at the missing head, so the gap stays visible for good.
    """
    last = _last_entry(path)
    last_hash = str(last.get("entry_hash", GENESIS)) if last else GENESIS
    anchor = _read_anchor(path)
    if anchor is None:  # a new log, or one written by v2.0
        count = 0
        if last:
            with path.open(encoding="utf-8") as handle:
                count = sum(1 for line in handle if line.strip())
        return count, last_hash
    count, head = anchor
    if last and last_hash != head and last.get("prev_hash") == head:
        # Interrupted between writing the record and the anchor: accept it.
        return count + 1, last_hash
    return count, head


def record(
    tool: str,
    args: dict[str, Any],
    *,
    outcome: str,
    duration_ms: int,
    flags: list[str] | None = None,
    detail: str = "",
) -> str | None:
    """Append one chained record. Returns its hash, or None if disabled."""
    if not config.AUDIT_ENABLED:
        return None

    path = config.AUDIT_PATH
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with _locked(path):
            count, previous = _chain_position(path)
            entry: dict[str, Any] = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "server": f"{config.SERVER_NAME}/{config.VERSION}",
                "tool": tool,
                "args": _redact_args(args),
                "outcome": outcome,
                "duration_ms": duration_ms,
                "flags": flags or [],
                "detail": detail[:300],
                "prev_hash": previous,
            }
            entry["entry_hash"] = _digest(previous + json.dumps(entry, sort_keys=True))
            fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry) + "\n")
            _write_anchor(path, count + 1, entry["entry_hash"])
        return entry["entry_hash"]
    except OSError as exc:
        # stderr, never stdout: on the stdio transport stdout IS the protocol,
        # and one stray line there breaks the client's JSON-RPC parser.
        print(
            f"[{config.SERVER_NAME}] WARNING: audit log unwritable at {path}: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return None


def verify_chain(path: Path | None = None) -> tuple[bool, str]:
    """Recompute the chain. Returns (intact, human-readable summary)."""
    path = path or config.AUDIT_PATH
    if not path.exists():
        if anchor_path(path).exists():
            return False, f"The log at {path} is missing, but its anchor says it had records."
        return True, f"No audit log at {path} — nothing to verify."
    with _locked(path):
        return _verify(path)


def _verify(path: Path) -> tuple[bool, str]:
    previous = GENESIS
    before_last = GENESIS
    count = 0
    with path.open(encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                return False, f"Line {lineno}: not valid JSON — log is corrupt."
            stored = entry.pop("entry_hash", None)
            if entry.get("prev_hash") != previous:
                return False, f"Line {lineno}: prev_hash mismatch — a record was altered or removed."
            expected = _digest(previous + json.dumps(entry, sort_keys=True))
            if stored != expected:
                return False, f"Line {lineno}: entry_hash mismatch — this record was modified."
            before_last, previous = previous, stored
            count += 1

    summary = f"Chain intact across {count} record(s); head = {previous[:16]}…"
    anchor = _read_anchor(path)
    if anchor is None:
        return True, summary + " (no anchor yet, so removed trailing records would not show)"
    expected_count, head = anchor
    interrupted = count == expected_count + 1 and before_last == head
    if (count, previous) == (expected_count, head) or interrupted:
        return True, summary + " and matches the anchor"
    return False, (
        f"Anchor mismatch: expected {expected_count} record(s) ending {head[:16]}…, "
        f"found {count} ending {previous[:16]}… — trailing records were removed or replaced."
    )
