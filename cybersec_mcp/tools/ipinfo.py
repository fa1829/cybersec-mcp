"""Which network announces an IP address, from Team Cymru over encrypted DNS.

Replaces ip-api, whose free tier has no HTTPS. The trade-off: this names the
network and its registration country. It does not give a city, and it cannot say
whether an address is a proxy, VPN or Tor exit.
"""

from __future__ import annotations

import ipaddress

from ..httpclient import cache_get, cache_put, describe_error, failure_kind, fetch
from ..outcome import INVALID, ToolFailure, note
from ..safety import defang, inline

_NXDOMAIN = 3


class LookupFailed(RuntimeError):
    """The resolver answered, but not with a usable result."""


async def _txt(name: str) -> list[str]:
    response, _ = await fetch(
        f"https://cloudflare-dns.com/dns-query?name={name}&type=TXT",
        headers={"Accept": "application/dns-json"},
    )
    if response.status_code != 200:
        raise LookupFailed(f"Cloudflare DNS returned HTTP {response.status_code}.")
    body = response.json()
    status = body.get("Status", 0)
    if status == _NXDOMAIN:
        return []
    if status != 0:
        raise LookupFailed(f"the DNS lookup failed with status {status}.")
    return [
        str(a.get("data", "")).replace('" "', "").strip('"')
        for a in body.get("Answer") or []
        if a.get("type") == 16
    ]


def _query_name(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    labels, _, _ = ip.reverse_pointer.rpartition(".in-addr.arpa" if ip.version == 4 else ".ip6.arpa")
    return f"{labels}.origin{'6' if ip.version == 6 else ''}.asn.cymru.com"


def _prefix_length(row: list[str]) -> int:
    try:
        return int(row[1].split("/")[1])
    except (IndexError, ValueError):
        return -1


async def describe_ip(address: str) -> str:
    """Return a Markdown section, or a ToolFailure that says what went wrong."""
    title = f"### Network for {defang(address)}\n\n"
    try:
        ip = ipaddress.ip_address(address.strip())
    except ValueError:
        return ToolFailure(title + "Not a valid IP address.\n", INVALID)
    if not ip.is_global:
        return ToolFailure(
            title + "This is a private or reserved address, so no outside lookup was made.\n", INVALID
        )

    key = f"ip:{ip}"
    if cached := cache_get(key):
        return cached

    try:
        rows = [[f.strip() for f in r.split("|")] for r in await _txt(_query_name(ip))]
        rows = [r for r in rows if len(r) >= 4 and r[0].split() and r[0].split()[0].isdigit()]
        if not rows:
            return title + "No network currently announces this address.\n\n"
        origin = max(rows, key=_prefix_length)  # the most specific route wins
        asn = origin[0].split()[0]
        names = await _txt(f"AS{asn}.asn.cymru.com")
        name = names[0].split("|")[-1].strip() if names else "N/A"
    except LookupFailed as exc:
        note("lookup-failed")
        return ToolFailure(title + f"⚠️ {exc} The network is unknown, not clean.\n")
    except Exception as exc:  # noqa: BLE001 — surfaced as text, never raised at the model
        return ToolFailure(title + describe_error(exc) + "\n", failure_kind(exc))

    out = title + "| Field | Value |\n|---|---|\n"
    out += f"| Network | AS{asn}, {inline(name, 120)} |\n"
    out += f"| Address block | `{inline(origin[1], 60)}` |\n"
    out += f"| Registered in | {inline(origin[2], 10)} ({inline(origin[3], 20)}) |\n\n"
    out += (
        "> The country is where the block is registered, not where the machine is. "
        "Source: Team Cymru. It does not identify proxies, VPNs or Tor.\n\n"
    )
    cache_put(key, out)
    return out
