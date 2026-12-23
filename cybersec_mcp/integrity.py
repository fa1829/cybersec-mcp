"""Tool-manifest integrity and audit verification.

Rationale: in MCP, a tool's *description* is an instruction that the model
reads and acts on. Changing a description silently changes agent behaviour
without changing any calling code — the "rug pull" / tool-poisoning class of
attack. Microsoft's guidance frames a description change as equivalent to a
dependency update: something to review before it ships.

This module computes a digest over every tool's name, description and input
schema. Pin it in your client config or CI and any change to what the model is
told this server can do becomes a visible diff instead of a silent one.
"""

from __future__ import annotations

import hashlib
import inspect
import json
from collections.abc import Iterable
from typing import Any


def _without_auto_titles(node: Any, expected: str) -> Any:
    """Drop the titles SDK 1.x generates from names, and keep any other title.

    SDK 2.x does not generate them, so leaving them in would change the digest
    on upgrade. A hand-written title still reaches the model, so it still counts.
    """
    if not isinstance(node, dict):
        return node
    out = {k: v for k, v in node.items() if not (k == "title" and v == expected)}
    if isinstance(out.get("properties"), dict):
        out["properties"] = {
            name: _without_auto_titles(child, name.replace("_", " ").title())
            for name, child in out["properties"].items()
        }
    return out


def tool_fingerprint(tool: Any) -> dict[str, Any]:
    """Reduce one ``tools/list`` entry to the parts that steer the model.

    ``cleandoc`` removes indentation, which Python 3.13 strips from docstrings
    and earlier versions keep. Without it the digest would depend on the
    interpreter.
    """
    schema = getattr(tool, "inputSchema", None) or getattr(tool, "input_schema", None) or {}
    return {
        "name": tool.name,
        "description": inspect.cleandoc(tool.description or ""),
        "input_schema": _without_auto_titles(schema, f"{tool.name}Arguments"),
    }


def build_manifest(tools: Iterable[Any]) -> dict[str, Any]:
    """Digest the server's own ``tools/list`` result, so nothing can be left out."""
    entries = sorted((tool_fingerprint(t) for t in tools), key=lambda e: e["name"])
    canonical = json.dumps(entries, sort_keys=True, separators=(",", ":"))
    return {
        "tool_count": len(entries),
        "digest": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        "tools": [
            {"name": e["name"], "digest": hashlib.sha256(
                json.dumps(e, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()[:16]}
            for e in entries
        ],
    }


def render_manifest(manifest: dict[str, Any], version: str) -> str:
    out = "## Tool manifest\n\n"
    out += f"**Server version:** {version}\n\n"
    out += f"**Manifest digest (SHA-256):** `{manifest['digest']}`\n\n"
    out += "| Tool | Digest |\n|---|---|\n"
    for entry in manifest["tools"]:
        out += f"| `{entry['name']}` | `{entry['digest']}` |\n"
    out += "\n"
    out += (
        "> Pin the manifest digest in your client config or CI. In MCP, a tool "
        "description is an instruction the model follows, so a changed description "
        "changes agent behaviour with no code change anywhere. If this digest moves "
        "and you did not change the tools, stop and find out why.\n"
    )
    return out
