"""Tests for what the answers mean, not only for the words they contain. Offline.

Every defect fixed in v2.1.1 passed the v2.1.0 suite. They were found by reading
the output of a passing run.
"""

from __future__ import annotations

import json

import httpx
import pytest

from cybersec_mcp import httpclient
from cybersec_mcp.outcome import ToolFailure
from cybersec_mcp.tools import cve, headers, ipinfo, osint, triage
from cybersec_mcp.tools.passwords import password_strength
from cybersec_mcp.tools.report import ATTACK_PROFILES, NOW, generate_threat_report


@pytest.fixture(autouse=True)
def _fresh_cache():
    httpclient.cache_clear()


def fake_dns(answers: dict[str, list[str]], http: int = 200, status: int = 0):
    seen: list[str] = []

    async def fetch(url, headers=None):
        name = url.split("name=")[1].split("&")[0]
        seen.append(name)
        rows = [{"type": 16, "data": f'"{t}"'} for t in answers.get(name, [])]
        return httpx.Response(http, json={"Status": status, "Answer": rows}), []

    return fetch, seen


GOOGLE = {
    "8.8.8.8.origin.asn.cymru.com": ["15169 | 8.8.8.0/24 | US | arin | 2023-12-28"],
    "AS15169.asn.cymru.com": ["15169 | US | arin | 2000-03-30 | GOOGLE, US"],
}


# ── IP lookup ──────────────────────────────────────────────────────────────

async def test_ip_lookup_names_the_network(monkeypatch) -> None:
    fetch, seen = fake_dns(GOOGLE)
    monkeypatch.setattr(ipinfo, "fetch", fetch)
    out = await ipinfo.describe_ip("8.8.8.8")
    assert "AS15169, GOOGLE, US" in out and "8.8.8.0/24" in out
    assert not isinstance(out, ToolFailure)
    await ipinfo.describe_ip("8.8.8.8")
    assert len(seen) == 2  # the second call came from the cache


async def test_ipv6_uses_reversed_nibbles_and_the_v6_zone(monkeypatch) -> None:
    fetch, seen = fake_dns({})
    monkeypatch.setattr(ipinfo, "fetch", fetch)
    assert "No network currently announces" in await ipinfo.describe_ip("2001:4860:4860::8888")
    assert seen[0].startswith("8.8.8.8.0.0.0.0.") and seen[0].endswith(".1.0.0.2.origin6.asn.cymru.com")


async def test_most_specific_route_wins(monkeypatch) -> None:
    fetch, _ = fake_dns({
        "8.8.8.8.origin.asn.cymru.com": [
            "3356 | 8.0.0.0/9 | US | arin | 1992-12-01", "15169 | 8.8.8.0/24 | US | arin | 2023-12-28"],
        "AS15169.asn.cymru.com": GOOGLE["AS15169.asn.cymru.com"]})
    monkeypatch.setattr(ipinfo, "fetch", fetch)
    assert "AS15169" in await ipinfo.describe_ip("8.8.8.8")


@pytest.mark.parametrize("http,status", [(403, 0), (200, 2)])
async def test_failed_ip_lookup_is_a_failure_not_an_empty_answer(monkeypatch, http, status) -> None:
    fetch, _ = fake_dns({}, http, status)
    monkeypatch.setattr(ipinfo, "fetch", fetch)
    out = await ipinfo.describe_ip("8.8.8.8")
    assert isinstance(out, ToolFailure) and "unknown, not clean" in out


async def test_private_address_is_never_sent_out(monkeypatch) -> None:
    fetch, seen = fake_dns({})
    monkeypatch.setattr(ipinfo, "fetch", fetch)
    assert isinstance(await ipinfo.describe_ip("192.168.1.10"), ToolFailure)
    assert seen == []


async def test_domain_lookup_shows_that_the_network_lookup_failed(monkeypatch) -> None:
    async def fetch(url, headers=None):
        if "type=A&" in url + "&":
            return httpx.Response(200, json={"Answer": [{"type": 1, "data": "8.8.8.8"}]}), []
        return httpx.Response(200, json={}), []

    async def broken(url, headers=None):
        return httpx.Response(403), []

    monkeypatch.setattr(osint, "fetch", fetch)
    monkeypatch.setattr(ipinfo, "fetch", broken)
    out = await osint.whois_lookup("example.com")
    assert "Network for 8[.]8[.]8[.]8" in out and "HTTP 403" in out


# ── alert triage ───────────────────────────────────────────────────────────

def alert(**extra) -> str:
    return json.dumps({
        "event_type": "alert", "src_ip": "45.33.32.156", "dest_ip": "192.168.1.10",
        "alert": {"signature": "Apache log4j RCE attempt (CVE-2021-44228)", "severity": 1},
        "http": {"hostname": "app.example.com"}, **extra})


def indicators(out: str) -> str:
    return out.split("## Extracted indicators")[1].split("---")[0]


async def test_cve_in_the_signature_is_an_indicator() -> None:
    assert "`CVE-2021-44228` (cve, named by the rule)" in await triage.triage_alert(alert(), enrich=False)


async def test_cve_in_rule_metadata_is_an_indicator() -> None:
    body = alert(alert={"signature": "x", "metadata": {"cve": ["CVE_2021_44228"]}})
    assert "CVE-2021-44228" in indicators(await triage.triage_alert(body, enrich=False))


async def test_attacked_host_is_not_an_indicator_and_is_not_looked_up(monkeypatch) -> None:
    looked_up = []

    async def record(value, scan_web_headers=False):
        looked_up.append(value)
        return "ok"

    monkeypatch.setattr(triage, "triage_indicator", record)
    out = await triage.triage_alert(alert())
    assert "app[.]example[.]com" in out.split("## Targeted host")[1].split("## Extracted")[0]
    assert "app[.]example[.]com" not in indicators(out)
    assert looked_up == ["CVE-2021-44228", "45.33.32.156"]


async def test_outbound_host_and_dns_name_stay_indicators() -> None:
    out = await triage.triage_alert(alert(src_ip="192.168.1.10", dest_ip="45.33.32.156"), enrich=False)
    assert "app[.]example[.]com" in indicators(out)
    out = await triage.triage_alert(alert(http={}, dns={"rrname": "bad.example.net"}), enrich=False)
    assert "bad[.]example[.]net" in indicators(out)


# ── report ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("target", ["app.example.com", "https://App.Example.com/login", "app.example.com:8443"])
async def test_target_is_not_listed_as_an_indicator(target: str) -> None:
    out = await generate_threat_report(
        target, "web-attack", domain="app.example.com", ip_addresses=["203.0.113.50"], cve_ids=["CVE-2021-44228"])
    table = out.split("## Indicators of compromise")[1].split("##")[0]
    assert "app[.]example" not in table and "CVE" not in table and "203[.]0[.]113[.]50" in table
    assert "Do not block it" in out


def section(out: str, heading: str) -> str:
    return out.split(f"## {heading}\n")[1].split("## ")[0]


async def test_patching_is_never_conditional_on_a_compromise() -> None:
    for stage in ("unknown", "attempted"):
        out = await generate_threat_report("app", "web-attack", compromise=stage)
        assert "Patch the underlying vulnerability" in section(out, "Do now, whether or not it succeeded")
        late = section(out, "Only if compromise is confirmed")
        assert "Rotate every credential" in late and "Patch" not in late


async def test_suspected_ransomware_still_suggests_isolation() -> None:
    out = await generate_threat_report("host", "ransomware")
    assert "Isolate at the network layer" in section(out, "Consider while you find out")


async def test_confirmed_compromise_uses_the_three_phases() -> None:
    out = await generate_threat_report("app", "web-attack", compromise="confirmed")
    assert "Rotate every credential" in section(out, "Eradication")
    assert "Find out if it succeeded" not in out


@pytest.mark.parametrize("stage", ["unknown", "attempted", "confirmed"])
@pytest.mark.parametrize("kind", sorted(ATTACK_PROFILES))
async def test_every_action_appears_exactly_once(kind: str, stage: str) -> None:
    out = await generate_threat_report("t", kind, compromise=stage)
    for phase in ("contain", "eradicate", "recover"):
        for action in ATTACK_PROFILES[kind][phase]:
            assert out.count(action.removeprefix(NOW)) == 1
    assert NOW not in out


async def test_bad_compromise_value_falls_back_to_unknown() -> None:
    out = await generate_threat_report("app", compromise="definitely")
    assert "not a recognised compromise value" in out and "| Compromise | Not yet known |" in out


# ── wording that was wrong ─────────────────────────────────────────────────

async def test_password_tool_admits_that_the_ai_provider_has_the_password() -> None:
    out = await password_strength("Summer2026!")
    assert "AI provider" in out and "change it" in out and "never transmitted" not in out


async def test_header_advice_and_version_claims(monkeypatch) -> None:
    def respond(server):
        async def fetch(url, headers=None):
            hop = type("Hop", (), {"addresses": ("93.184.216.34",), "url": url, "host": "x"})()
            return httpx.Response(200, headers={"server": server}), [hop]
        return fetch

    monkeypatch.setattr(headers, "fetch", respond("cloudflare"))
    out = await headers.scan_headers("https://example.com")
    fix = next(line for line in out.splitlines() if "Fix: `Strict-Transport" in line)
    assert "preload" not in fix and "includeSubDomains" not in fix
    assert "shows no version" in out
    monkeypatch.setattr(headers, "fetch", respond("nginx/1.18.0"))
    assert "reveals the software and its version" in await headers.scan_headers("https://example.com")


def test_vendor_advisory_comes_before_exploit_code() -> None:
    ranked = cve.rank_references([
        {"url": "https://exploit.test", "tags": ["Exploit", "Third Party Advisory"]},
        {"url": "https://blog.test"},
        {"url": "https://patch.test", "tags": ["Patch"]},
        {"url": "https://vendor.test", "tags": ["Vendor Advisory"]},
        {"url": "https://vendor.test", "tags": ["Vendor Advisory"]}])
    assert [u for u, _ in ranked] == [
        "https://vendor.test", "https://patch.test", "https://blog.test", "https://exploit.test"]
