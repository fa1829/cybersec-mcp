#!/usr/bin/env python3
"""Call every cybersec-mcp tool through a real MCP client and grade the replies.

Run from the repo folder:   .venv/bin/python scripts/check_all_tools.py

It starts the server with scripts/run-server.sh, as Claude Desktop does. It uses
a temporary audit log, so your real one is not touched. Live tests contact NVD,
RDAP, Cloudflare DNS (with Team Cymru), Have I Been Pwned, example.com, and VirusTotal if a key is
set. All test data is harmless.
"""
import asyncio
import json
import os
import sys
import tempfile
import time
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

REPO = Path(__file__).resolve().parent.parent
REPORT = Path.home() / "cybersec-mcp-report.md"
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"  # harmless antivirus test file
ALERT = json.dumps({
    "timestamp": "2026-12-24T12:00:00.000000+0000", "event_type": "alert",
    "src_ip": "203.0.113.50", "src_port": 44112, "dest_ip": "192.0.2.10", "dest_port": 8080, "proto": "TCP",
    "alert": {"signature": "Apache log4j RCE attempt (CVE-2021-44228)", "category": "Web attack", "severity": 1},
    "http": {"hostname": "app.example.com", "url": "/login"},
})

# (group, tool, arguments, should the call be refused, words the reply must contain).
# A word that starts with "!" must NOT appear: a passing call can still mislead.
TESTS = [
    ("Offline tools", "decode_payload", {"payload": "JHtqbmRpOmxkYXA6Ly8yMDMuMC4xMTMuNTA6MTM4OS9hfQ=="}, False, ["base64", "203[.]0[.]113[.]50"]),
    ("Offline tools", "password_strength", {"password": "Summer2026!"}, False, ["Verdict", "AI provider", "!never transmitted"]),
    ("Offline tools", "triage_alert", {"alert_json": ALERT, "enrich": False}, False, ["Targeted host", "(cve, named by the rule)", "!example[.]com` (domain"]),
    ("Offline tools", "generate_threat_report", {"target": "app.example.com", "domain": "app.example.com", "attack_type": "web-attack", "cve_ids": ["CVE-2021-44228"], "compromise": "attempted"}, False, ["T1190", "Affected asset", "Do now, whether or not", "only if compromise is confirmed", "!| Domain |"]),
    ("Offline tools", "tool_manifest", {}, False, ["PIN"]),
    ("Live lookups", "check_cve", {"cve_id": "CVE-2021-44228"}, False, ["CRITICAL", "10.0", "Vendor Advisory"]),
    ("Live lookups", "whois_lookup", {"domain": "example.com"}, False, ["Registrar", "**A:**", "| Network | AS"]),
    ("Live lookups", "scan_headers", {"url": "https://example.com"}, False, ["Grade", "HTTP 200", "!includeSubDomains; preload"]),
    ("Live lookups", "password_strength", {"password": "password123", "check_breaches": True}, False, ["known breach records"]),
    ("Live lookups", "analyze_hash", {"file_hash": EICAR}, False, ["SHA-256", "Detections"]),
    ("Live lookups", "triage_indicator", {"indicator": "CVE-2021-44228"}, False, ["Classified as", "CRITICAL"]),
    ("Live lookups", "triage_indicator", {"indicator": "8.8.8.8"}, False, ["AS15169", "GOOGLE"]),
    ("Live lookups", "triage_alert", {"alert_json": ALERT.replace("203.0.113.50", "8.8.8.8")}, False, ["Enrichment", "CRITICAL", "AS15169"]),
    ("Must be refused", "scan_headers", {"url": "http://169.254.169.254/"}, True, ["Blocked by network policy"]),
    ("Must be refused", "scan_headers", {"url": "http://[::ffff:169.254.169.254]/"}, True, ["Blocked by network policy"]),
    ("Must be refused", "scan_headers", {"url": "http://127.0.0.1/"}, True, ["Blocked by network policy"]),
    ("Must be refused", "scan_headers", {"url": "file:///etc/passwd"}, True, ["Blocked by network policy"]),
    ("Must be refused", "check_cve", {"cve_id": "not-a-cve"}, True, ["not a valid CVE ID"]),
    ("Must be refused", "analyze_hash", {"file_hash": "not-a-hash"}, True, ["not a valid hex hash"]),
    ("Audit log", "verify_audit_log", {}, False, ["Chain intact", "matches the anchor"]),
]


def grade(tool, args, refused, words, text, is_error):
    if tool == "tool_manifest":
        words = [(REPO / ".manifest-digest").read_text().strip()]
    if tool == "analyze_hash" and "VIRUSTOTAL_API_KEY` is not set" in text:
        return "SKIP", "no VirusTotal key in .env; the hash type was still identified"
    missing = [w for w in words if not w.startswith("!") and w.lower() not in text.lower()]
    wrong = [w[1:] for w in words if w.startswith("!") and w[1:].lower() in text.lower()]
    if wrong:
        return "FAIL", "should not contain: " + ", ".join(wrong)
    if is_error == refused and not missing:
        return "PASS", "refused, as it should be" if refused else ""
    why = "expected a refusal" if refused and not is_error else "missing: " + ", ".join(missing) if missing else "returned an error"
    return "FAIL", why


async def main() -> int:
    launcher = REPO / "scripts" / "run-server.sh"
    if not launcher.exists():
        print("This script belongs in the scripts folder of the cybersec-mcp repo.")
        return 2
    log = Path(tempfile.mkdtemp()) / "audit.jsonl"
    env = {**os.environ, "CYBERSEC_MCP_AUDIT": "1", "CYBERSEC_MCP_AUDIT_PATH": str(log)}
    results, body, group = [], ["# cybersec-mcp capability report\n"], ""
    params = StdioServerParameters(command=str(launcher), args=[], env=env)
    with open(os.devnull, "w") as quiet:  # noqa: ASYNC230
        async with stdio_client(params, errlog=quiet) as (r, w), ClientSession(r, w) as session:
            await session.initialize()
            listed = {t.name for t in (await session.list_tools()).tools}
            tested = {t[1] for t in TESTS}
            print(f"Connected. The server offers {len(listed)} tools.")
            for name in sorted(listed ^ tested):
                print(f"  note: {name} is {'not tested here' if name in listed else 'missing from the server'}")
                if name not in listed:
                    results.append("FAIL")
            for grp, tool, args, refused, words in TESTS:
                if grp != group:
                    group = grp
                    print(f"\n{grp}")
                start = time.perf_counter()
                try:
                    reply = await asyncio.wait_for(session.call_tool(tool, args), 90)
                    text = "\n".join(getattr(c, "text", "") for c in reply.content)
                    status, why = grade(tool, args, refused, words, text, bool(reply.isError))
                except Exception as exc:  # noqa: BLE001
                    text, status, why = repr(exc), "FAIL", type(exc).__name__
                results.append(status)
                first = next((str(v) for v in args.values()), "")
                shown = "" if first.startswith("{") else first[:34]
                print(f"  {status:<6}{tool:<24}{shown:<36}{time.perf_counter() - start:5.1f}s  {why}")
                body.append(f"## {status}: {tool} {shown}\n\n{why}\n\n~~~~text\n{text}\n~~~~\n")
    entries = [json.loads(line) for line in log.read_text().splitlines()]
    blocked = sum(e["outcome"] == "blocked" for e in entries)
    leaked = "Summer2026!" in log.read_text() or "password123" in log.read_text()
    ok = len(entries) == len(TESTS) and blocked >= 4 and not leaked
    results.append("PASS" if ok else "FAIL")
    print(f"  {results[-1]:<6}log contents            {len(entries)} records, {blocked} blocked, passwords {'LEAKED' if leaked else 'not stored'}")
    REPORT.write_text("\n".join(body), encoding="utf-8")
    count = {s: results.count(s) for s in ("PASS", "FAIL", "SKIP")}
    print("\n" + ", ".join(f"{n} {s.lower()}" for s, n in count.items()) + f"\nFull replies: {REPORT}")
    return 1 if count["FAIL"] else 0


sys.exit(asyncio.run(main()))
