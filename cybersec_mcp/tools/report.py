"""Structured incident/threat report generator.

Honest framing: this is a **template filler**, not an analysis engine. It takes
findings an analyst (or the other tools here) already produced and lays them out
in a consistent shape — MITRE ATT&CK context, NIST SP 800-61 response phases,
and an explicit confidence statement. It does not decide anything. The value is
consistency and completeness, which is exactly what falls apart when incident
notes are written by hand at 2am.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from ..safety import defang, inline, sanitize

SEVERITY_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "⚪"}

# Marks an action that is right whether or not the attack succeeded, such as
# patching. Unmarked actions, such as rotating every credential, fit a real
# compromise and would mislead if printed without that condition.
NOW = "now:"

ATTACK_PROFILES: dict[str, dict[str, list[str]]] = {
    "phishing": {
        "techniques": [
            "T1566.002 — Phishing: Spearphishing Link",
            "T1204.001 — User Execution: Malicious Link",
            "T1539 — Steal Web Session Cookie",
            "T1556.006 — Modify Authentication Process: MFA",
        ],
        "contain": [
            NOW + "Block the sender domain, sending IP and any linked infrastructure at the mail gateway.",
            NOW + "Purge delivered copies from all mailboxes, not just the reported one.",
            "Revoke active sessions and refresh tokens for affected users — a password reset alone leaves stolen cookies valid.",
        ],
        "eradicate": [
            "Reset credentials and re-enrol MFA for anyone who submitted them.",
            "Hunt for inbox rules, mail-forwarding and OAuth app grants created after the click.",
        ],
        "recover": [
            "Restore mailbox rules and delegated permissions to a known-good state.",
            NOW + "Move affected users to phishing-resistant MFA (FIDO2/passkeys) — push-based MFA does not stop AiTM proxies.",
        ],
    },
    "ransomware": {
        "techniques": [
            "T1486 — Data Encrypted for Impact",
            "T1490 — Inhibit System Recovery",
            "T1567 — Exfiltration Over Web Service (double extortion)",
            "T1078 — Valid Accounts",
        ],
        "contain": [
            "Isolate at the network layer; do not power off — memory holds keys and evidence.",
            "Disable the compromised accounts and revoke their Kerberos tickets.",
            "Take backup infrastructure offline before the attacker reaches it.",
        ],
        "eradicate": [
            NOW + "Identify the initial access vector before rebuilding, or it will be reused.",
            "Rebuild from known-good images rather than cleaning in place.",
            "Rotate every credential that touched an affected host, including service accounts and Kerberos krbtgt.",
        ],
        "recover": [
            "Restore from offline, integrity-verified backups; test the restore path before committing.",
            "Assume data was exfiltrated before encryption and open the breach-notification clock accordingly.",
            "Paying does not guarantee decryption and may carry sanctions exposure — involve legal and law enforcement.",
        ],
    },
    "web-attack": {
        "techniques": [
            "T1190 — Exploit Public-Facing Application",
            "T1505.003 — Server Software Component: Web Shell",
            "T1059.004 — Command and Scripting Interpreter: Unix Shell",
        ],
        "contain": [
            NOW + "Deploy a targeted WAF rule for the observed vector as a stopgap, not as the fix.",
            "Take the affected endpoint out of the load-balancer pool.",
        ],
        "eradicate": [
            NOW + "Patch the underlying vulnerability; virtual patching alone leaves the flaw reachable by other paths.",
            "Diff the webroot against source control to find dropped web shells.",
            "Rotate every credential and API key readable from the compromised host.",
        ],
        "recover": [
            "Redeploy from CI rather than repairing the running host.",
            NOW + "Add a regression test reproducing the exploited input.",
        ],
    },
    "supply-chain": {
        "techniques": [
            "T1195.002 — Compromise Software Supply Chain",
            "T1554 — Compromise Host Software Binary",
            "T1072 — Software Deployment Tools",
        ],
        "contain": [
            NOW + "Pin or roll back the affected dependency version across every environment.",
            NOW + "Block egress from build agents to unexpected destinations.",
        ],
        "eradicate": [
            NOW + "Generate an SBOM and find every consumer of the compromised component.",
            "Rotate any secret a build agent could read — CI credentials are the usual prize.",
        ],
        "recover": [
            NOW + "Move to pinned, hash-verified dependencies with a committed lockfile.",
            NOW + "Require review for dependency updates the way you require it for code.",
        ],
    },
    "insider-threat": {
        "techniques": [
            "T1213 — Data from Information Repositories",
            "T1567.002 — Exfiltration to Cloud Storage",
            "T1078.004 — Valid Accounts: Cloud Accounts",
        ],
        "contain": [
            NOW + "Coordinate with HR and Legal **before** touching the account — premature action destroys the case.",
            NOW + "Preserve endpoint, mailbox and DLP evidence under legal hold.",
        ],
        "eradicate": [
            "Revoke access at every layer including SaaS, VPN, physical badge and personal-device enrolment.",
            "Review what the account accessed across its full tenure, not just the alert window.",
        ],
        "recover": [
            NOW + "Re-scope the permissions that made the access possible.",
            NOW + "Document the detection gap that delayed discovery.",
        ],
    },
    "apt": {
        "techniques": [
            "T1078 — Valid Accounts",
            "T1021.001 — Remote Services: RDP",
            "T1053.005 — Scheduled Task/Job",
            "T1048 — Exfiltration Over Alternative Protocol",
        ],
        "contain": [
            NOW + "Do not tip off the intruder with piecemeal remediation; plan a coordinated eviction.",
            NOW + "Stand up out-of-band communications — assume email and chat are read.",
        ],
        "eradicate": [
            "Map the full footprint before acting, then evict everything in one window.",
            "Rotate krbtgt twice and audit every persistence mechanism.",
        ],
        "recover": [
            "Rebuild identity infrastructure rather than cleaning it.",
            NOW + "Keep enhanced monitoring in place for months, not days.",
        ],
    },
    "unknown": {
        "techniques": ["Insufficient evidence to map techniques."],
        "contain": ["Isolate affected systems while preserving volatile memory."],
        "eradicate": [NOW + "Establish the initial access vector before remediating."],
        "recover": ["Restore only after the entry point is closed and verified."],
    },
}


STAGES = {
    "unknown": "Not yet known",
    "attempted": "Attempted, no evidence of success",
    "confirmed": "Confirmed",
}

VERIFY = [
    "Check whether the target is exposed to this attack at all, such as the affected version or setting.",
    "Search network and DNS logs for unexpected connections from the target, and for any indicators above.",
    "Look on the target for new processes, files, accounts or sign-ins after the first event.",
    "Record the result, then set the compromise value to attempted or confirmed.",
]


def _numbered(heading: str, actions: list[str]) -> str:
    if not actions:
        return ""
    lines = "".join(f"{i}. {a.removeprefix(NOW)}\n" for i, a in enumerate(actions, 1))
    return f"## {heading}\n\n{lines}\n"


def _host(value: str) -> str:
    """Reduce a URL or host to a comparable name."""
    value = re.sub(r"^[a-z][a-z0-9+.-]*://", "", value.strip().lower().replace("[.]", "."))
    value = value.split("/")[0]
    if value.count(":") == 1:  # host:port, but not a bare IPv6 address
        value = value.split(":")[0]
    return value.rstrip(".")


async def generate_threat_report(
    target: str,
    attack_type: str = "unknown",
    severity: str = "medium",
    confidence: str = "medium",
    domain: str = "",
    ip_addresses: list[str] | None = None,
    file_hashes: list[str] | None = None,
    cve_ids: list[str] | None = None,
    observations: str = "",
    threat_actor: str = "",
    compromise: str = "unknown",
) -> str:
    """Lay analyst findings out as a structured incident report.

    Produces an executive summary, defanged IOC table, MITRE ATT&CK context and
    containment/eradication/recovery actions structured on NIST SP 800-61. This
    formats findings you supply — it performs no analysis and makes no
    attribution of its own.

    Args:
        target: System, domain, org or asset under investigation.
        attack_type: phishing | ransomware | web-attack | supply-chain | insider-threat | apt | unknown
        severity: critical | high | medium | low | info — your assessed impact.
        confidence: high | medium | low — how well the evidence supports the assessment.
        domain: Associated domain, if any.
        ip_addresses: Observed IP addresses.
        file_hashes: Observed file hashes.
        cve_ids: CVEs believed to be involved.
        observations: Free-text analyst notes and TTPs.
        threat_actor: Suspected actor, only if you have evidence for it.
        compromise: unknown | attempted | confirmed — use confirmed only with evidence
            that the attack succeeded. It decides which actions the report recommends.
    """
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    key = attack_type.strip().lower()
    profile = ATTACK_PROFILES.get(key, ATTACK_PROFILES["unknown"])
    sev = severity.strip().lower()
    conf = confidence.strip().lower()
    stage = compromise.strip().lower()
    stage_note = ""
    if stage not in STAGES:
        stage_note = f"> ⚠️ `{inline(stage, 40)}` is not a recognised compromise value, so unknown is used.\n\n"
        stage = "unknown"

    out = f"# Incident report — {inline(target, 80)}\n\n"
    out += "| Field | Value |\n|---|---|\n"
    out += f"| Generated | {now} |\n"
    out += f"| Target | {inline(target, 120)} |\n"
    out += f"| Category | {inline(key, 40)} |\n"
    out += f"| Severity | {SEVERITY_ICON.get(sev, '⚪')} {sev.upper()} |\n"
    out += f"| Confidence | {conf.upper()} |\n"
    out += f"| Compromise | {STAGES[stage]} |\n"
    if threat_actor:
        out += f"| Suspected actor | {inline(threat_actor, 60)} |\n"
    out += "\n"

    out += stage_note
    if key not in ATTACK_PROFILES:
        out += f"> ⚠️ `{inline(key, 40)}` is not a recognised category; generic guidance is shown.\n\n"

    out += "## Executive summary\n\n"
    out += (
        f"A **{sev}** severity {key} incident affecting **{inline(target, 120)}** was assessed "
        f"at **{conf}** confidence. "
    )
    if threat_actor:
        out += (
            f"Activity is reported as consistent with **{inline(threat_actor, 60)}**. "
            "Attribution stated here is analyst-supplied and should carry its own evidence trail. "
        )
    out += f"Compromise: {STAGES[stage].lower()}.\n\n"

    affected = [v for v in (domain, *(ip_addresses or [])) if v and _host(v) == _host(target)]
    if affected:
        out += "## Affected asset\n\n"
        out += f"`{defang(inline(target, 120))}` is the target, so it is not listed as an indicator. Do not block it.\n\n"

    out += "## Indicators of compromise\n\n"
    rows = []
    if domain and domain not in affected:
        rows.append(("Domain", defang(inline(domain, 120))))
    for ip in [i for i in (ip_addresses or []) if i not in affected][:20]:
        rows.append(("IPv4/IPv6", defang(inline(ip, 60))))
    for h in (file_hashes or [])[:20]:
        rows.append(("File hash", inline(h, 140)))
    if rows:
        out += "| Type | Value (defanged) |\n|---|---|\n"
        out += "".join(f"| {t} | `{v}` |\n" for t, v in rows) + "\n"
    else:
        out += "None recorded. A report with no IOCs cannot support detection engineering — collect them.\n\n"

    if cve_ids:
        out += "## Related vulnerabilities\n\n"
        out += "".join(f"- `{inline(c, 30)}`\n" for c in cve_ids[:20]) + "\n"

    if observations:
        out += "## Analyst observations\n"
        out += sanitize(observations, limit=3000).block("analyst-notes")
        out += "\n"

    out += "## MITRE ATT&CK techniques to check for\n\n"
    out += "".join(f"- {t}\n" for t in profile["techniques"])
    out += (
        f"\n> These are the techniques *typical* of {key} incidents, not techniques observed "
        "in this one. Confirm each against your own evidence before it reaches a report "
        "anyone acts on. Full matrix: https://attack.mitre.org\n\n"
    )

    phases = ("contain", "eradicate", "recover")
    if stage == "confirmed":
        for phase, heading in zip(phases, ("Containment", "Eradication", "Recovery"), strict=True):
            out += _numbered(heading, profile[phase])
    else:
        out += _numbered("Find out if it succeeded", VERIFY)
        everything = [a for phase in phases for a in profile[phase]]
        out += _numbered("Do now, whether or not it succeeded", [a for a in everything if a.startswith(NOW)])
        later = [a for a in everything if not a.startswith(NOW)]
        if stage == "unknown":  # suspicion can justify containment, such as isolating a host
            consider = [a for a in profile["contain"] if not a.startswith(NOW)]
            out += _numbered("Consider while you find out", consider)
            later = [a for a in later if a not in consider]
        out += _numbered("Only if compromise is confirmed", later)

    out += "## References\n\n"
    out += "- NIST SP 800-61r3 — Incident Response Recommendations: https://csrc.nist.gov/pubs/sp/800/61/r3/final\n"
    out += "- MITRE ATT&CK: https://attack.mitre.org\n"
    out += "- CISA advisories: https://www.cisa.gov/news-events/cybersecurity-advisories\n"
    if cve_ids:
        out += "- CISA KEV catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog\n"
    out += "\n---\n*Template generated by cybersec-mcp. Content is analyst-supplied; this tool performs no analysis.*\n"
    return out
