# Attack surface report: acme

| | |
|---|---|
| Snapshot | #7 (completed, degraded: a source failed) |
| Started | 2026-11-29 09:00 UTC |
| Duration | 4m30s |
| Scope hash | `9f2c1e0b7a6d` |
| Generated | mangwon dev, 2026-11-29 09:05 UTC |

## Summary

| Assets | In scope | Out of scope | Alive | Dead | Refused by IP policy | Web services |
|---:|---:|---:|---:|---:|---:|---:|
| 5 | 4 | 1 | 2 | 1 | 1 | 3 |

**Top technologies:** Nginx (2), Apache HTTP Server (1), PHP (1)

## Changes

Compared with snapshot #5 (2026-11-28 09:00 UTC): **1 added, 1 removed, 1 changed.**

> ℹ️ Skipped as baseline: #6. Degraded snapshots under-report because a passive source failed.

> ⚠️ Source `subfinder` failed for `example.com` (subfinder: max enumeration time reached, partial results kept). Removals it alone reported are marked below.

### Added

| Asset | In scope | State |
|---|---|---|
| `www.example.com` | yes | alive |

### Removed

| Asset | Note |
|---|---|
| `staging.example.com` | ⚠️ possibly false: every source that reported it failed or did not run: subfinder:alienvault (failed) |

### Changed

| Asset | Field | Before | After |
|---|---|---|---|
| `admin.example.com` | https://admin.example.com status | 403 | 200 |
| `admin.example.com` | https://admin.example.com title | Forbidden | Login \| &lt;script&gt;alert(1)&lt;/script&gt; \[click\](http://evil.test) \*now\* \# fake heading |
| `admin.example.com` | https://admin.example.com tech |  | Apache HTTP Server |

## Web services

| URL | Status | Title | Server | Tech |
|---|---:|---|---|---|
| `https://admin.example.com` | 200 | Login \| &lt;script&gt;alert(1)&lt;/script&gt; \[click\](http://evil.test) \*now\* \# fake heading | Apache | Apache HTTP Server |
| `https://www.example.com` | 200 | Example Home | nginx/1.25.3 | Nginx:1.25.3, PHP:8.2.0 |
| `http://www.example.com` | 301 → https://www.example.com/ |  | nginx/1.25.3 | Nginx:1.25.3 |

## Hosts in scope

| Host | State | IPs | CNAME | Sources |
|---|---|---|---|---|
| `admin.example.com` | alive | 192.0.2.20 |  | crtsh |
| `old.example.com` | dead |  |  | subfinder:anubis |
| `www.example.com` | alive | 192.0.2.10 | www.example.cdn.net | crtsh, subfinder:alienvault |

## In scope, refused by IP policy

Names inside the scope that resolve to addresses the IP gate refuses
(excluded, non-public, or outside `cidrs` with `strict_ip`). DNS was queried; no HTTP request was sent.

| Host | Resolves to | Sources |
|---|---|---|
| `internal.example.com` | 10.0.0.5 | crtsh |

## Out of scope (passive only)

Names found by passive sources but outside `scope.yaml`, so they received no requests: **1**.

| Host | Sources |
|---|---|
| `vpn.corp.example.com` | crtsh |

## Sources

| Source | Domain | Found | Time | Status |
|---|---|---:|---:|---|
| `crtsh` | `example.com` | 4 | 2.1s | ok |
| `subfinder` | `example.com` | 2 | 10m0s | ❌ subfinder: max enumeration time reached, partial results kept |

---
*Only assets inside `scope.yaml` received active requests. Out-of-scope names were recorded from passive sources only.*
