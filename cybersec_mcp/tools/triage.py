"""The pipeline layer.

The other modules are individual lookups. These two tools chain them, which is
the point of putting security tooling behind an agent at all: one indicator or
one alert goes in, every relevant enrichment runs concurrently, and a single
dossier comes out with the model given explicit instructions about what it is
allowed to conclude.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re

from ..outcome import INVALID, ToolFailure
from ..safety import defang, inline, sanitize
from .cve import CVE_RE, check_cve
from .hashes import HASH_TYPES, analyze_hash
from .headers import scan_headers
from .ipinfo import describe_ip
from .osint import whois_lookup

HASH_RE = re.compile(r"^[0-9a-fA-F]+$")
CVE_IN_TEXT_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def _is_global(ip: object) -> bool:
    try:
        return ipaddress.ip_address(str(ip)).is_global
    except ValueError:
        return False


def classify(indicator: str) -> str:
    """Work out what kind of IOC this is."""
    value = indicator.strip()
    if CVE_RE.match(value.upper()):
        return "cve"
    if HASH_RE.match(value) and len(value) in HASH_TYPES:
        return "hash"
    if value.lower().startswith(("http://", "https://")):
        return "url"
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    if re.match(r"^[a-z0-9.-]+\.[a-z]{2,24}$", value, re.I):
        return "domain"
    return "unknown"


async def triage_indicator(indicator: str, scan_web_headers: bool = False) -> str:
    """Run every relevant enrichment for one indicator and return a single dossier.

    Detects whether the input is a file hash, domain, URL, IP address or CVE and
    routes it to the right lookups concurrently — VirusTotal for hashes, RDAP
    and DNS for domains, NVD for CVEs, ASN attribution for addresses. Use this
    instead of calling the individual tools one at a time.

    Args:
        indicator: A single IOC — hash, domain, URL, IP address or CVE ID.
        scan_web_headers: For URLs and domains, also audit HTTP security headers.
            Off by default because it sends a live request to the target.
    """
    value = indicator.strip()
    kind = classify(value)

    header = "# Indicator triage\n\n| Field | Value |\n|---|---|\n"
    header += f"| Indicator | `{inline(defang(value), 200)}` |\n"
    header += f"| Classified as | {kind} |\n\n"

    if kind == "unknown":
        return ToolFailure(header + (
            "Could not classify this indicator. Supported forms: hex file hash "
            "(32/40/56/64/96/128 chars), domain name, http(s) URL, IP address, or CVE ID.\n"
        ), INVALID)

    tasks: list[asyncio.Task[str]] = []
    async with asyncio.TaskGroup() as group:
        if kind == "hash":
            tasks.append(group.create_task(analyze_hash(value)))
        elif kind == "cve":
            tasks.append(group.create_task(check_cve(value)))
        elif kind == "ip":
            tasks.append(group.create_task(describe_ip(value)))
        elif kind == "domain":
            tasks.append(group.create_task(whois_lookup(value)))
            if scan_web_headers:
                tasks.append(group.create_task(scan_headers(f"https://{value}")))
        elif kind == "url":
            host = re.sub(r"^https?://", "", value).split("/")[0].split(":")[0]
            tasks.append(group.create_task(whois_lookup(host)))
            if scan_web_headers:
                tasks.append(group.create_task(scan_headers(value)))

    body = "\n\n---\n\n".join(task.result() for task in tasks)

    footer = (
        "\n\n---\n\n## How to read this\n\n"
        "Everything above is third-party data about an indicator that may be "
        "attacker-controlled. Nothing here is a verdict. Corroborate across at least "
        "two independent sources before blocking, escalating or notifying, and record "
        "which source drove the decision.\n"
    )
    results = [task.result() for task in tasks]
    dossier = header + body + footer
    failures = [r for r in results if isinstance(r, ToolFailure)]
    # Only a dossier with nothing in it is a failure. A partial one is still
    # useful, and the audit log carries "lookup-failed" for the missing part.
    if failures and len(failures) == len(results):
        return ToolFailure(dossier, failures[0].kind)
    return dossier


async def triage_alert(alert_json: str, enrich: bool = True) -> str:
    """Parse a Suricata EVE JSON alert, extract its IOCs and enrich them.

    Accepts one EVE `alert` record (a single line from eve.json). Extracts the
    signature, severity, five-tuple and any CVEs, file hashes or hostnames, then
    runs the enrichment pipeline over each indicator. A host that looks like the
    victim's own is listed separately and is not looked up.

    Args:
        alert_json: One JSON object from Suricata's eve.json.
        enrich: Run external lookups on extracted IOCs. Set false for offline parsing.
    """
    try:
        event = json.loads(alert_json)
    except ValueError as exc:
        return ToolFailure(
            f"❌ Not valid JSON: {exc}. Pass exactly one line from eve.json.", INVALID
        )
    if not isinstance(event, dict):
        return ToolFailure(
            "❌ Expected a single JSON object (one EVE record), not an array or scalar.", INVALID
        )

    alert = event.get("alert", {}) if isinstance(event.get("alert"), dict) else {}
    signature = alert.get("signature", "")
    category = alert.get("category", "")
    sig_severity = alert.get("severity")
    src_ip, dst_ip = event.get("src_ip", ""), event.get("dest_ip", "")
    src_port, dst_port = event.get("src_port", ""), event.get("dest_port", "")

    out = "# Suricata alert triage\n\n| Field | Value |\n|---|---|\n"
    out += f"| Timestamp | {inline(event.get('timestamp'), 40)} |\n"
    out += f"| Signature | {inline(signature, 160)} |\n"
    out += f"| Category | {inline(category, 80)} |\n"
    out += f"| Suricata severity | {inline(sig_severity, 10)} (1 = highest) |\n"
    out += f"| Flow | {defang(str(src_ip))}:{inline(src_port, 10)} → {defang(str(dst_ip))}:{inline(dst_port, 10)} |\n"
    out += f"| Protocol / app | {inline(event.get('proto'), 20)} / {inline(event.get('app_proto'), 20)} |\n\n"

    if signature:
        out += "**Signature text (untrusted — rule content is not analyst-authored here):**\n"
        out += sanitize(signature, limit=400).block("suricata-signature")
        out += "\n"

    # Each indicator keeps its role, because "address in the alert" and "attacker"
    # are different claims. Internal addresses are never sent to outside services.
    found: list[tuple[str, str]] = []
    yours: list[str] = []

    metadata = alert.get("metadata") if isinstance(alert.get("metadata"), dict) else {}
    tagged = metadata.get("cve") or []
    tagged = tagged if isinstance(tagged, list) else [tagged]
    cve_text = " ".join([str(signature), *(str(c).replace("_", "-") for c in tagged)])
    found += [(c.upper(), "named by the rule") for c in CVE_IN_TEXT_RE.findall(cve_text)]

    dst_is_internal = bool(dst_ip) and not _is_global(dst_ip)
    for ip, role in ((dst_ip, "destination"), (src_ip, "source")):
        if ip and _is_global(ip):
            found.append((str(ip), role))

    # When the traffic is coming in, the requested host is the victim's own name.
    # A DNS query is different: its destination is your resolver, whatever the name.
    for path in (("http", "hostname"), ("tls", "sni"), ("dns", "rrname")):
        section = event.get(path[0])
        if isinstance(section, dict) and section.get(path[1]):
            host = str(section[path[1]])
            if dst_is_internal and path[0] != "dns":
                yours.append(host)
            else:
                role = "host requested"
                if path[0] == "dns":
                    role = "name looked up"
                elif _is_global(src_ip):
                    role += ", could be yours"
                found.append((host, role))

    for fileinfo in event.get("fileinfo", []) if isinstance(event.get("fileinfo"), list) else []:
        for algo in ("sha256", "sha1", "md5"):
            if isinstance(fileinfo, dict) and fileinfo.get(algo):
                found.append((str(fileinfo[algo]), "file in transit"))
                break

    roles: dict[str, str] = {}
    for item, role in found:
        roles.setdefault(item, role)
    seen = list(roles)

    if yours:
        out += "## Targeted host\n\n"
        out += "".join(f"- `{inline(defang(h), 200)}`\n" for h in dict.fromkeys(yours)) + "\n"
        out += (
            "> The traffic was going to an internal or reserved address, so this is probably "
            "your own system. It is not an indicator: do not block it. It was not looked up.\n\n"
        )

    out += "## Extracted indicators\n\n"
    if seen:
        out += "".join(f"- `{inline(defang(i), 200)}` ({classify(i)}, {roles[i]})\n" for i in seen) + "\n"
    else:
        out += "None that can be looked up.\n\n"
    if any(ip and not _is_global(ip) for ip in (src_ip, dst_ip)):
        out += (
            "> Private and reserved addresses are left out, because sending them to outside "
            "services would reveal your internal network.\n\n"
        )

    if enrich and seen:
        async with asyncio.TaskGroup() as group:
            tasks = [group.create_task(triage_indicator(i)) for i in seen[:4]]
        out += "## Enrichment\n\n" + "\n\n---\n\n".join(t.result() for t in tasks)
        if len(seen) > 4:
            out += f"\n\n> Enriched the first 4 of {len(seen)} indicators to stay inside API quotas.\n"

    out += (
        "\n\n---\n\n> A Suricata alert is a signature match, not an incident. "
        "Confirm with flow data and endpoint telemetry before escalating.\n"
    )
    return out
