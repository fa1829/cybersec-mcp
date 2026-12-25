# Upgrading to v2.1.1

v2.1.0 passed all 89 tests and a live check of every tool. Reading the replies
of that passing run still turned up answers that were wrong or misleading.

| # | What v2.1.0 did | What v2.1.1 does |
|---|---|---|
| 1 | IP lookups always failed, because ip-api has no free HTTPS | Uses Team Cymru over encrypted DNS |
| 2 | `whois_lookup` left out the network section when that lookup failed | Shows that it failed |
| 3 | `triage_alert` ignored a CVE named in the rule | Lists it and looks it up |
| 4 | `triage_alert` listed the attacked host as an indicator | Lists it separately and does not look it up |
| 5 | `generate_threat_report` could list the target as an indicator | Shows it as the affected asset |
| 6 | The report gave clean-up actions as if a compromise were proven | New `compromise` input. Separates what to do now, such as patching, from what fits only a proven compromise |
| 7 | `password_strength` said the password was never transmitted | Says that the AI provider already has it |
| 8 | `scan_headers` told every site to use HSTS preload | Gives the safe value, with a caution |
| 9 | `scan_headers` claimed that `server: cloudflare` shows a version | Says so only when a version is there |
| 10 | `check_cve` showed the first six links, even exploit code | Vendor advisories and patches come first |

## What you lose

ip-api was meant to give a city and flag proxies, VPNs and Tor. Team Cymru gives
the network, the address block and the country where the block is registered.
That country is **not** the location of the machine.

## Who sees your lookups

An IP lookup now goes to Cloudflare, which asks Team Cymru. Private and reserved
addresses are never sent.

```mermaid
flowchart LR
    A[Suricata alert] --> D{Going to an internal<br/>or reserved address?}
    D -- yes --> T[Requested host is yours:<br/>listed apart, not looked up]
    D -- no --> I[Requested host is<br/>an indicator]
    A --> C[CVE in the rule] --> L[Looked up]
    A --> P[Public addresses] --> L
    I --> L
```

## After upgrading

- The manifest digest changed, because three tool descriptions changed. Update any copy you pinned.
- Run `./scripts/wsl-check.sh`, then `.venv/bin/python scripts/check_all_tools.py`.
- Restart Claude Desktop so that it loads the new version.

## Still open

- DNS rebinding.
- When both ends of an alert are public, the tool cannot tell which side is yours. It says so.
