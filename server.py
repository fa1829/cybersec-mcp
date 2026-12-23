#!/usr/bin/env python3
"""cybersec-mcp — MCP server entrypoint.

Registers the tool functions, wraps each in the audit decorator, and runs over
stdio. Run `python server.py --manifest` to print the tool-manifest digest
without starting the server; `--verify-audit` to check the audit chain.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import sys
import time
from typing import Any, Callable

from cybersec_mcp import audit, config, outcome
from cybersec_mcp.integrity import build_manifest, render_manifest
from cybersec_mcp.safety import cap, redact
from cybersec_mcp.tools import (
    analyze_hash,
    check_cve,
    decode_payload,
    generate_threat_report,
    password_strength,
    scan_headers,
    triage_alert,
    triage_indicator,
    whois_lookup,
)

# ── SDK compatibility ─────────────────────────────────────────────────────
# mcp 2.x renamed FastMCP to MCPServer. The decorator and run() signatures we
# use are unchanged, so one import shim covers both generations.
try:  # mcp >= 2.0
    from mcp.server.mcpserver import MCPServer as _ServerClass
    from mcp.server.mcpserver.exceptions import ToolError
    _SDK = "mcp>=2"
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as _ServerClass  # type: ignore[assignment]
    from mcp.server.fastmcp.exceptions import ToolError  # type: ignore[assignment]
    _SDK = "mcp<2"

mcp = _ServerClass(config.SERVER_NAME)

def audited(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Log every invocation to the hash-chained audit log.

    functools.wraps keeps __doc__ and __wrapped__, so the MCP SDK still derives
    the tool's schema and description from the original function.
    """

    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> str:
        bound = inspect.signature(fn).bind(*args, **kwargs)
        bound.apply_defaults()
        started = time.perf_counter()
        notes = outcome.begin()
        detail = ""
        try:
            result = await fn(*args, **kwargs)
            status = result.kind if isinstance(result, outcome.ToolFailure) else "ok"
        except Exception as exc:  # noqa: BLE001 — never leak a traceback to the model
            result = redact(f"⚠️ {fn.__name__} failed: {type(exc).__name__}: {exc}")
            status = outcome.ERROR
            detail = f"{type(exc).__name__}: {exc}"
        # Cached text was sanitised on an earlier call, so its marker is the
        # only trace of the hit. Checked before cap() can cut it off.
        if "possible prompt injection" in result.lower() or "[possible injection]" in result:
            notes.add("possible-injection")
        audit.record(
            fn.__name__,
            dict(bound.arguments),
            outcome=status,
            duration_ms=int((time.perf_counter() - started) * 1000),
            flags=sorted(notes),
            detail=redact(detail),
        )
        if status != "ok":
            raise ToolError(cap(result))  # the SDK turns this into isError: true
        return cap(result)

    return wrapper


async def tool_manifest() -> str:
    """Return this server's tool-manifest digest so a client can pin it.

    In MCP a tool description is an instruction the model acts on, so a changed
    description silently changes agent behaviour. Pin this digest and any change
    becomes a visible diff.
    """
    return render_manifest(await current_manifest(), config.VERSION)


async def verify_audit_log() -> str:
    """Verify the integrity of this server's hash-chained audit log."""
    intact, summary = audit.verify_chain()
    icon = "✅" if intact else "🔴"
    return (
        f"## Audit log verification\n\n{icon} {summary}\n\n"
        f"**Path:** `{config.AUDIT_PATH}`\n\n"
        "> Tamper-evident, not tamper-proof: anyone who can write both the log and "
        "its anchor can recompute them. Ship the log to append-only storage for "
        "stronger guarantees.\n"
    )


TOOLS: list[Callable[..., Any]] = [
    triage_indicator,
    triage_alert,
    analyze_hash,
    check_cve,
    scan_headers,
    whois_lookup,
    decode_payload,
    password_strength,
    generate_threat_report,
    tool_manifest,
    verify_audit_log,
]

for tool in TOOLS:
    mcp.tool()(audited(tool))


async def current_manifest() -> dict[str, Any]:
    """The manifest of what a client really receives from ``tools/list``."""
    return build_manifest(await mcp.list_tools())


def _startup_banner() -> None:
    manifest = asyncio.run(current_manifest())
    print(
        f"[{config.SERVER_NAME}] v{config.VERSION} | SDK {_SDK} | "
        f"{manifest['tool_count']} tools | manifest {manifest['digest'][:16]}… | "
        f"VT key: {'set' if config.VT_API_KEY else 'absent'} | "
        f"NVD key: {'set' if config.NVD_API_KEY else 'absent'} | "
        f"private targets: {'ALLOWED' if config.ALLOW_PRIVATE_TARGETS else 'blocked'} | "
        f"audit: {config.AUDIT_PATH if config.AUDIT_ENABLED else 'disabled'}",
        file=sys.stderr,
        flush=True,
    )


if __name__ == "__main__":
    if "--manifest" in sys.argv:
        print(render_manifest(asyncio.run(current_manifest()), config.VERSION))
    elif "--verify-audit" in sys.argv:
        intact, summary = audit.verify_chain()
        print(("✅ " if intact else "🔴 ") + summary)
        sys.exit(0 if intact else 1)
    else:
        _startup_banner()
        mcp.run(transport="stdio")
