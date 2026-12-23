"""How a tool call ended, kept separate from the text it returns.

Tools return Markdown for the model. The audit log and the MCP ``isError`` flag
need a fact, not a phrase to search for, so failures carry a ``kind``.

``ToolFailure`` is a ``str`` on purpose: the pipeline tools join the output of
other tools, and one failed lookup must not discard the ones that worked.
"""

from __future__ import annotations

from contextvars import ContextVar

BLOCKED = "blocked"          # refused by network policy
INVALID = "invalid-input"    # the arguments made no sense
ERROR = "error"              # upstream or internal failure


class ToolFailure(str):
    """Tool output that means the whole call failed."""

    kind: str

    def __new__(cls, text: str, kind: str = ERROR) -> ToolFailure:
        obj = super().__new__(cls, text)
        obj.kind = kind
        return obj


# The set is created per call by the audit wrapper. asyncio tasks copy the
# context but share the object, so notes made in a TaskGroup are not lost.
_notes: ContextVar[set[str] | None] = ContextVar("cybersec_mcp_notes", default=None)


def begin() -> set[str]:
    notes: set[str] = set()
    _notes.set(notes)
    return notes


def note(flag: str) -> None:
    """Record something worth finding later in the audit log."""
    notes = _notes.get()
    if notes is not None:
        notes.add(flag)
