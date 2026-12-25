# Upgrading to v2.1

v2.1 fixes nine defects found by auditing v2.0. No tool was added, removed or
renamed, and the arguments are the same.

## What behaves differently

| Before | Now |
|---|---|
| A blocked or failed call came back as a normal result | It comes back with `isError: true`, and the text starts with `Error executing tool …` |
| Audit `outcome` was `ok` or `error` | It is `ok`, `blocked`, `invalid-input` or `error` |
| One audit file | Three: `audit.jsonl`, `audit.jsonl.anchor` and `audit.jsonl.lock` |
| `100.64.0.0/10` targets were allowed | They need `CYBERSEC_MCP_ALLOW_PRIVATE_TARGETS=1` |
| The manifest digest covered 9 tools | It covers all 11, so any pinned digest must be updated |

An existing v2.0 audit log is kept. Its first new record creates the anchor.

## How a call flows

```mermaid
sequenceDiagram
    autonumber
    participant C as MCP client (Windows)
    participant L as run-server.sh (WSL)
    participant S as server.py
    participant F as httpclient.fetch
    participant A as audit log + anchor
    C->>L: wsl.exe starts the launcher
    L->>S: load .env, then exec venv Python
    C->>S: tools/call scan_headers(url)
    S->>F: fetch(url)
    alt target refused by policy
        F-->>S: BlockedTarget
        S->>A: outcome=blocked, flag=ssrf-blocked
        S-->>C: isError: true
    else target allowed
        F-->>S: body, streamed up to 512 KB
        S->>S: normalise, scan, fence
        S->>A: outcome=ok
        S-->>C: result
    end
```

## How an address is checked

```mermaid
flowchart TD
    U[URL from the model] --> S{http or https, allowed port,<br/>no credentials?}
    S -- no --> X[Blocked]
    S -- yes --> R[Resolve every address]
    R --> W[Unwrap IPv4-mapped, 6to4, NAT64]
    W --> M{Cloud metadata?}
    M -- yes --> X
    M -- no --> P{Private targets allowed?}
    P -- yes --> G[Fetch, and re-check each redirect]
    P -- no --> Q{Globally routable?}
    Q -- no --> X
    Q -- yes --> G
```

## How truncation is caught

```mermaid
flowchart LR
    R1[record 1] --> R2[record 2] --> R3[record 3]
    R3 -. "count = 3, head = hash of record 3" .-> N[(anchor)]
    N --> V{Does the log end<br/>where the anchor says?}
    V -- yes --> OK[Intact]
    V -- no --> BAD[Trailing records removed]
```

The next record always chains from the anchor, not from the last line of the
file. After a cut, new activity therefore cannot hide the gap.

## Check it

```bash
./scripts/wsl-check.sh
```

## Still open

- DNS rebinding: the name is resolved once for the check and again to connect.
- (Fixed in v2.1.1) ip-api documents no HTTPS on its free tier, and this server calls it over
  HTTPS, so IP attribution may fail. A replacement is planned.
- The dependency is still capped at `mcp<2`. The suite also passes on 2.x.
