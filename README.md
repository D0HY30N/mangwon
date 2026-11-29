<p align="center">
  <img src="docs/logo.svg" alt="mangwon" width="96" height="96">
</p>

<h1 align="center">mangwon</h1>

<p align="center">
  <b>Attack surface management that never touches what it isn't allowed to.</b><br>
  Discover, verify and track your external assets, with scope enforced by the type system, the dialer and the socket.
</p>

<p align="center">
  <a href="https://github.com/D0HY30N/mangwon/actions/workflows/ci.yml"><img src="https://github.com/D0HY30N/mangwon/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/github/go-mod/go-version/D0HY30N/mangwon?logo=go&label=go" alt="Go version">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license">
  <img src="https://img.shields.io/badge/platforms-linux%20%7C%20macOS%20%7C%20windows-informational" alt="Platforms">
  <img src="https://img.shields.io/badge/cgo-free-success" alt="No cgo">
  <img src="https://img.shields.io/badge/Burp%20Suite-Montoya%20extension-orange" alt="Burp Suite extension">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="#cli-reference">CLI reference</a> ·
  <a href="#dashboard-and-api">Dashboard</a> ·
  <a href="#burp-suite-extension">Burp extension</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#security-model">Security model</a> ·
  <a href="README.ko.md">한국어</a>
</p>

<p align="center">
  <img src="docs/screenshots/scope.png" alt="mangwon dashboard: KPIs, trend, asset states, needs-attention panel and top technologies">
</p>

> [!WARNING]
> Only use mangwon against assets you own or have **written permission** to test. Unauthorized scanning may be illegal.
> A scope file must say `authorized: true` before mangwon sends a single packet, and nothing outside that scope ever receives an active request.

**mangwon** (망원, 望遠, *"looking far"*) collects hostnames from passive sources, actively checks only those inside your `scope.yaml`, stores every run as a snapshot, and tells you what changed since the last one: new services, hosts that disappeared, a login page that suddenly answers `200`, an internal hostname leaking into public DNS.

Most recon pipelines discover and then probe everything they found. mangwon separates the two: discovery is passive and records everything, while active probing has to get past two scope gates, is pinned to the IP addresses those gates approved, and is checked once more at the socket, right before `connect(2)`.

## Contents

- [Features](#features)
- [Quick start](#quick-start)
- [Screenshots](#screenshots)
- [Installation](#installation)
- [CLI reference](#cli-reference)
- [scope.yaml](#scopeyaml)
- [Dashboard and API](#dashboard-and-api)
- [Burp Suite extension](#burp-suite-extension)
- [Architecture](#architecture)
- [Security model](#security-model)
- [Testing](#testing)
- [Roadmap](#roadmap)
- [Known limitations](#known-limitations)
- [Contributing](#contributing) · [Security](#reporting-security-issues) · [License](#license)

## Features

| | |
|---|---|
| 🛡️ **Scope enforced three times** | Active stages accept only `scope.Target` / `scope.ResolvedTarget` types; HTTP requests are pinned to gate-approved IPs; `net.Dialer.Control` re-checks the socket address before connecting. Redirects are never followed and proxies are disabled. |
| 🔭 **Passive discovery** | Certificate Transparency via crt.sh, plus [subfinder](https://github.com/projectdiscovery/subfinder) embedded as a Go library (not a subprocess), with a hard time limit and streaming results. |
| 🌐 **DNS & HTTP probing** | Own DNS resolver on [miekg/dns](https://github.com/miekg/dns) (resolver rotation, TCP fallback, CNAME-chain filtering) and an HTTP prober on `net/http` with [wappalyzergo](https://github.com/projectdiscovery/wappalyzergo) fingerprints, legacy-charset titles (EUC-KR, Shift_JIS…) and TLS 1.0 support. |
| 🗂️ **Snapshots & drift** | Every run is a SQLite snapshot ([pure-Go driver](https://gitlab.com/cznic/sqlite), no cgo). Diffs report added, removed and changed assets, ignore noise (rotating IPs, content length), and flag *possibly false* removals when a source failed. |
| 📉 **Outage-aware baselines** | Snapshots in which a passive source failed are marked *degraded* and skipped as baselines, so a crt.sh outage and its recovery never page anyone. |
| 📊 **Dashboard** | `mangwon serve`: a read-only, localhost-only dashboard with KPIs, trends, an asset-state breakdown, a *Needs attention* triage panel and per-asset history, plus a JSON API. English and Korean, light and dark. |
| 🧩 **Burp Suite extension** | A Montoya extension (Community and Professional) that puts verified targets into Burp's scope, pins their hostnames to the IPs mangwon checked, and prepares Repeater tabs or, in Professional, an active audit. |
| 📝 **Reports & automation** | Markdown and JSON reports with escaped target-controlled text, and `--fail-on-change` exit codes for cron or CI. |
| 📦 **Single binary** | Pure Go; cross-compiles to Linux, macOS and Windows on amd64 and arm64. |

## Quick start

**Try the dashboard in 30 seconds** with a built-in demo dataset (fictional: `example.com` names and documentation IP ranges only, nothing is scanned):

```bash
go install github.com/D0HY30N/mangwon/cmd/mangwon@latest
mangwon demo                               # writes mangwon-demo.db
mangwon serve --db mangwon-demo.db         # open the printed URL
```

**Scan your own assets:**

```bash
curl -fsSLO https://raw.githubusercontent.com/D0HY30N/mangwon/main/scope.example.yaml
mv scope.example.yaml scope.yaml
$EDITOR scope.yaml                         # your domains; set authorized: true
mangwon scan -s scope.yaml --out reports/  # discover, probe, snapshot, report
mangwon serve                              # dashboard on http://127.0.0.1:7878
```

Run it again later, and mangwon reports what changed:

```bash
mangwon scan -s scope.yaml --fail-on-change   # exit code 3 if anything changed
mangwon diff --scope example
```

## Screenshots

| Overview | Snapshot diff with a skipped degraded baseline |
|---|---|
| <img src="docs/screenshots/overview.png" alt="Overview of all scopes"> | <img src="docs/screenshots/snapshot.png" alt="Snapshot page with changes and needs-attention panel"> |
| **Asset history** | **Dark mode** |
| <img src="docs/screenshots/asset.png" alt="Timeline of one asset across snapshots"> | <img src="docs/screenshots/scope-dark.png" alt="Scope page in dark mode"> |
| **한국어 (Korean)** | **한국어 스냅샷 비교** |
| <img src="docs/screenshots/scope-ko.png" alt="Scope page in Korean"> | <img src="docs/screenshots/snapshot-ko.png" alt="Snapshot page in Korean"> |

<p align="center"><img src="docs/screenshots/cli.png" alt="mangwon CLI: snapshots and diffs in the terminal" width="760"></p>

<sub>Screenshots show the `mangwon demo` dataset: fictional hosts under example.com with RFC 5737 documentation addresses.</sub>

## Installation

| Method | Command |
|---|---|
| Go toolchain (1.26+) | `go install github.com/D0HY30N/mangwon/cmd/mangwon@latest` |
| From source | `git clone https://github.com/D0HY30N/mangwon && cd mangwon && make build` → `./bin/mangwon` |
| Cross-compile | `make cross` → `dist/mangwon-{linux,darwin,windows}-{amd64,arm64}` |
| Burp extension (Java 17+) | `make burp` → `burp/build/libs/mangwon-burp.jar` |

CI also uploads the binaries and the extension jar as build artifacts on every push.

## CLI reference

```text
mangwon [global flags] <command> [flags]
```

| Command | What it does |
|---|---|
| [`scan`](#mangwon-scan) | Discover, probe the in-scope assets, store a snapshot, summarize changes |
| [`diff`](#mangwon-diff) | Compare a snapshot with its baseline (or any two snapshots) |
| [`report`](#mangwon-report) | Render a snapshot as Markdown or JSON |
| [`snapshots`](#mangwon-snapshots) | List stored snapshots and whether their sources were healthy |
| [`serve`](#mangwon-serve) | Read-only dashboard and JSON API on localhost |
| [`demo`](#mangwon-demo) | Create a fictional sample database to explore the dashboard |
| `version` | Print the version |

**Global flags**

| Flag | Default | Description |
|---|---|---|
| `--db` | `mangwon.db` | SQLite database file |
| `--log-level` | `info` | `debug`, `info`, `warn` or `error` |
| `--log-format` | `text` | `text` or `json`; logs go to stderr, results to stdout |

**Exit codes**: `0` success · `1` error · `3` changes found with `--fail-on-change` · `130` interrupted (the snapshot is marked failed and never becomes a baseline).

### `mangwon scan`

```bash
mangwon scan -s scope.yaml [flags]
```

| Flag | Default | Description |
|---|---|---|
| `-s, --scope` | *(required)* | Scope file |
| `--out` | | Also write `<scope>-<snapshot>.md` and `.json` (mode 0600) into this directory |
| `--fail-on-change` | `false` | Exit `3` on confirmed changes (possibly false removals don't count) |
| `--ignore-ip-changes` | `false` | Don't report A/AAAA changes (rotating CDN addresses); CNAME changes are always reported |
| `--no-crtsh` / `--no-subfinder` | `false` | Skip a passive source |
| `--provider-config` | subfinder's | subfinder API keys file |
| `--subfinder-time` | `10m` | Hard time limit per domain for subfinder |
| `--resolvers` | Cloudflare, Google, Quad9 | DNS resolvers as `IP` or `IP:port` |
| `--dns-workers` / `--dns-rate` | `50` / `100` | Concurrent lookups / lookups per second |
| `--http-workers` / `--http-rate` | `20` / `20` | Concurrent probes / hosts per second |
| `--http-ports` | `https:443,http:80` | `scheme:port` pairs probed on every host |
| `--http-timeout` | `10s` | Per-request HTTP timeout |

The summary lists discovered, in-scope and out-of-scope names, how many resolved and answered HTTP, failed sources, and the changes since the baseline.

### `mangwon diff`

```bash
mangwon diff --scope NAME            # latest snapshot vs. its baseline
mangwon diff --head 7 --base 3       # any two snapshots
mangwon diff --scope NAME --json | jq '.added[].value'
```

| Flag | Description |
|---|---|
| `--scope` | Scope name; uses its latest completed snapshot as head |
| `--head` / `--base` | Snapshot IDs; the default base is the newest earlier snapshot whose sources all succeeded |
| `--json` | Print the full diff as JSON |
| `--ignore-ip-changes` | Don't report A/AAAA changes |

What counts as a change: scope membership, probe state, DNS record sets (compared as sets), and per URL the status, `Location`, title, server header and technologies. Content length and the connected IP are deliberately ignored.

### `mangwon report`

```bash
mangwon report --scope NAME > report.md
mangwon report --snapshot 7 -f json -o report.json
```

| Flag | Description |
|---|---|
| `--scope` / `--snapshot` | Which snapshot (latest completed of the scope, or by ID) |
| `-f, --format` | `md` (default) or `json` |
| `-o, --output` | Write to a file instead of stdout |

Markdown reports escape every value a scanned host controls (titles, headers, `Location`), so a hostile page title cannot inject links, HTML or table cells. Long lists are capped; the JSON report keeps everything.

### `mangwon snapshots`

```bash
mangwon snapshots --scope NAME [--limit 20]
```

Lists snapshots with their status and a `SOURCES` column: `ok`, or `degraded` when a passive source failed.

### `mangwon serve`

```bash
mangwon serve [--listen 127.0.0.1:7878] [--token-file mangwon.db.token] [--rotate-token]
```

Starts the dashboard and API; see [Dashboard and API](#dashboard-and-api). It refuses to listen on anything but a loopback address.

### `mangwon demo`

```bash
mangwon demo [--db mangwon-demo.db]
```

Writes two weeks of fictional scans (8 snapshots) into a **new** database: staging and an exposed Jenkins appearing, a Grafana upgrade, an admin console going from `403` to `200`, internal names leaking into public DNS, and one crt.sh outage. It refuses to write into an existing file.

### Automation

```cron
# Every day at 06:00; mail the diff only when something changed (exit code 3).
0 6 * * * cd /srv/mangwon && { mangwon scan -s scope.yaml --out reports/ --fail-on-change; [ $? -eq 3 ] && mangwon diff --scope example | mail -s "attack surface changed" sec@example.com; }
```

## scope.yaml

```yaml
name: example
authorized: true          # you must set this yourself
domains: [example.com]    # every subdomain is included
cidrs: [192.0.2.0/24]     # addresses you are authorized for (private ranges too, if listed)
exclude:                  # exclusions always win
  - legacy.example.com    # exactly this name
  - "*.corp.example.com"  # everything below corp.example.com (not corp.example.com itself)
  - 192.0.2.5             # an IP or CIDR
strict_ip: false          # true: probe only if every resolved IP is inside cidrs
```

- Unknown keys are rejected, so a typo such as `exlude:` fails instead of silently widening the scan.
- Even with `strict_ip: false`, loopback, RFC 1918, link-local (including `169.254.169.254`), CGNAT and multicast addresses are refused unless listed in `cidrs`: a public name that resolves there would make mangwon probe *its own* network.
- See [`scope.example.yaml`](scope.example.yaml) for the annotated version.

**subfinder API keys.** Many subfinder sources need API keys; without them they are skipped. Put them in a subfinder [`provider-config.yaml`](https://github.com/projectdiscovery/subfinder#post-installation-instructions) and pass `--provider-config`. The file is ignored by git.

## Dashboard and API

```bash
mangwon serve
# Dashboard: http://127.0.0.1:7878/?token=…
# API token for the Burp extension is in mangwon.db.token
```

Open the printed URL once to sign the browser in. Pages: overview of all scopes, per-scope KPIs and trends with a *Needs attention* panel, snapshot diffs with a selectable baseline, and the history of every asset. The interface follows the browser's language (English or Korean) and has an **EN / 한국어** switch in the top bar; host names and page titles are never translated.

| Endpoint | Returns |
|---|---|
| `GET /api/v1/scopes` | Scopes with counts of their latest completed snapshot |
| `GET /api/v1/scopes/{name}/snapshots` | Snapshot list |
| `GET /api/v1/snapshots/{id}` | Full snapshot document (same as `report -f json`) |
| `GET /api/v1/snapshots/{id}/diff?base=` | Diff against the automatic or a given baseline |
| `GET /api/v1/scopes/{name}/burp` | Verified web targets, Burp scope rules and hostname pins |

```bash
curl -s -H "Authorization: Bearer $(cat mangwon.db.token)" http://127.0.0.1:7878/api/v1/scopes | jq
```

The dashboard holds a map of someone's attack surface, so it is built like one:

| Threat | Defense |
|---|---|
| Access from the network | Binds to loopback only; `--listen :7878` (all interfaces) is refused |
| Other local programs and web pages | 256-bit token: `Authorization: Bearer` for the API, an `HttpOnly; SameSite=Strict` cookie for browsers; constant-time comparison; the token is stripped from the URL after sign-in |
| DNS rebinding | Requests whose `Host` header isn't the loopback listener get `421` before anything else runs |
| Target-controlled text (titles, headers) | Contextual escaping by `html/template`; CSP `default-src 'none'` with no inline script or style; charts are server-rendered SVG, no third-party code |
| CSRF | Every endpoint is a read-only `GET` |
| Slow clients | Read/write/idle timeouts against slowloris |
| Token theft from disk | Token file is `0600`, written atomically; a file readable by other users is refused |

## Burp Suite extension

```bash
make burp   # burp/build/libs/mangwon-burp.jar  (Java 17+)
```

In Burp: **Extensions → Installed → Add → Java**, select the jar, then open the **mangwon** tab and enter the `mangwon serve` URL and the token from `mangwon.db.token`.

| Action | What happens | Edition |
|---|---|---|
| **Apply scope & pin hosts** | Adds the latest snapshot's verified web targets to Burp's scope and pins each hostname to the IP mangwon connected to, merged with your own DNS overrides | Community & Pro |
| **Send to Repeater** | Prepares requests; nothing is sent until you click *Send* | Community & Pro |
| **Start active audit** | Starts a Burp scan of the selected in-scope targets after an explicit confirmation | Pro only |

Safeguards: the server URL must be a loopback address and the extension bypasses all proxies, so the token never leaves the machine. Swing renders labels starting with `<html>` as HTML, so table cells disable it: a hostile page title cannot make Burp fetch remote content and reveal the tester. Hostname pins go through Burp's undocumented project-options JSON, so the extension exports the options again after importing and tells you if Burp did not keep them.

## Architecture

```mermaid
flowchart LR
    subgraph passive["Passive discovery · no traffic to targets"]
        CT[crt.sh] --> FAN((fan-in))
        SF[subfinder] --> FAN
    end
    FAN --> G1{"Host gate<br/>scope.Authorize"}
    G1 -- out of scope --> REC1["recorded only"]
    G1 -- "scope.Target" --> DNS["DNS pool<br/>miekg/dns"]
    DNS --> G2{"IP gate<br/>AuthorizeResolved"}
    G2 -- "private / excluded IP" --> REC2["DNS only"]
    G2 -- "scope.ResolvedTarget" --> WEB["HTTP pool<br/>net/http · pinned IP<br/>Dialer.Control"]
    WEB --> DB[("SQLite<br/>snapshots")]
    REC1 --> DB
    REC2 --> DB
    DB --> DIFF["diff vs. healthy baseline"]
    DIFF --> OUT["CLI · Markdown · JSON"]
    DB --> SRV["mangwon serve<br/>dashboard + API"]
    BURP["Burp extension"] -- "Bearer token · loopback" --> SRV
```

Stages are connected by channels and run concurrently: names from crt.sh are already being resolved while subfinder is still collecting. Each active stage runs on a generic worker pool with separate limits for concurrency and requests per second; stage errors cancel the whole run through `errgroup`, while a failing passive source is recorded and the scan continues.

<details>
<summary><b>How one name travels through the scope gates</b></summary>

```mermaid
sequenceDiagram
    autonumber
    participant C as Collector
    participant S as scope
    participant R as DNS resolver
    participant W as HTTP prober
    participant K as Socket (connect)
    C->>S: "api.example.com" (string)
    S-->>R: scope.Target, only if in scope
    R->>R: query A/AAAA, keep only records on the CNAME chain
    R->>S: addresses
    S-->>W: scope.ResolvedTarget, only if every address is allowed
    W->>K: dial the approved IP (Host and SNI keep the name)
    K->>S: Dialer.Control → AllowDial(socket address)
    S-->>K: allowed, or refused before any packet is sent
```

</details>

<details>
<summary><b>Data model</b></summary>

```mermaid
erDiagram
    SNAPSHOT ||--o{ OBSERVATION : contains
    ASSET ||--o{ OBSERVATION : "observed as"
    OBSERVATION ||--o{ OBSERVATION_SOURCE : "reported by"
    SOURCE ||--o{ OBSERVATION_SOURCE : ""
    SNAPSHOT ||--o{ COLLECTOR_RUN : records
    ASSET {
        string kind "host"
        string value "api.example.com"
        string first_seen
        string last_seen
    }
    SNAPSHOT {
        int id
        string scope_hash
        string status "running, completed, failed"
    }
    OBSERVATION {
        bool in_scope
        string probe_state
        json dns
        json http
    }
    COLLECTOR_RUN {
        string collector
        string domain
        int found
        string error
    }
```

An **asset** is an identity that persists across snapshots; an **observation** is what one snapshot saw. Diffs compare observations. A snapshot is *degraded* when any collector run recorded an error; this is derived in SQL rather than stored, so it cannot drift.

</details>

<details>
<summary><b>Repository layout</b></summary>

```text
cmd/mangwon/            entry point
internal/
  scope/                scope.yaml, host and IP gates, AllowDial
  collector/            Collector interface and fan-in runner
    crtsh/  subfinder/
  probe/                Resolver and HTTPProber interfaces
    resolver/           DNS on miekg/dns
    web/                HTTP on net/http (pinning, Dialer.Control)
  pool/                 generic rate-limited worker pool
  pipeline/             stage wiring (errgroup)
  store/  store/sqlite/ persistence, embedded migrations
  diff/  report/        drift detection, Markdown/JSON output
  server/               dashboard and API (templates, static, SVG charts)
  burp/                 Burp export: scope rules and hostname pins
  demo/                 fictional sample dataset
  cli/                  cobra commands
burp/                   Burp Suite extension (Java, Montoya API, Gradle)
```

</details>

<details>
<summary><b>Design decisions worth knowing</b></summary>

- **Libraries where they add value, own code where scope safety lives.** subfinder (dozens of maintained source integrations) and wappalyzergo (a fingerprint database) are used as libraries. The HTTP and DNS stages started on projectdiscovery's httpx and dnsx, but pinning requests through httpx relied on an undocumented context key of its dialer and on translating the scope into its allow/deny format, and dnsx calls could not be cancelled. Both stages were rewritten on `net/http` and `miekg/dns`, moving the final scope check down to the socket.
- **Diffs must not cry wolf.** Removals reported only by a source that failed are flagged *possibly false* and excluded from `--fail-on-change`; degraded snapshots are skipped as baselines.
- **Fail closed.** A host whose resolved addresses include a single refused IP is not probed at all; a request without pinned addresses fails; an unknown scope key is an error.

</details>

## Security model

| Layer | Mechanism | Stops |
|---|---|---|
| Types | Active stages accept only `scope.Target` / `scope.ResolvedTarget`, whose fields are unexported: the only way to get one is through the gates | Code paths that forget the scope check (compile error) |
| Host gate | Domain suffix match with exact and wildcard exclusions | Probing names outside `scope.yaml` |
| IP gate | Excluded and non-public addresses refused unless listed; `strict_ip` mode; fail closed on any bad address | Internal networks, cloud metadata (`169.254.169.254`) |
| DNS | Only records on the queried name's CNAME chain are accepted | Stray or poisoned answers becoming target addresses |
| IP pinning | HTTP dials the approved IPs directly; no DNS lookup in the HTTP stage | Re-resolution to a different address |
| Socket check | `net.Dialer.Control` runs the IP gate on the address being connected to | DNS rebinding, pinning bugs |
| HTTP client | Redirects never followed, proxies (including `HTTP(S)_PROXY`) disabled | Requests leaving scope through a redirect or a proxy |
| Output | Markdown escaping, `html/template`, `strconv.Quote` in the terminal, Swing `html.disable` in Burp | Hostile titles injecting links, HTML or terminal escape sequences |

## Testing

```bash
make test    # offline unit and integration tests
make race    # with the race detector (CI)
make live    # opt-in: real crt.sh, subfinder sources, public DNS, example.com
make burp    # Burp extension: JUnit tests and jar
```

| Technique | Example |
|---|---|
| Property test | Randomized names and DNS answers go through the real pipeline; every resolver and prober input must have passed the gates, with a guard against vacuous passes |
| Protocol-level fakes | A local DNS server over UDP and TCP (CNAME chains, stray records, NXDOMAIN, SERVFAIL, truncation); `httptest` servers for pinning, SNI, redirects and the socket check |
| Mutation checks | Disabling `Dialer.Control`, reading proxies from the environment, the CNAME filter, the Host check or Markdown escaping makes the corresponding test fail |
| Translation coverage | Every interface string in the templates and in the Go code that builds labels must have a Korean translation, with matching format verbs |
| Contract test | The Java extension parses responses captured from a real `mangwon serve` |
| Golden files | Markdown reports are compared with reviewed files in `testdata/` |
| End to end | CLI tests drive the real command tree against a fake internet, including a source outage followed by recovery |

## Roadmap

- [ ] Port scanning stage ([naabu](https://github.com/projectdiscovery/naabu)), taking `scope.ResolvedTarget`; direct scanning of `cidrs`
- [ ] Vulnerability scanning stage ([nuclei](https://github.com/projectdiscovery/nuclei))
- [ ] Subdomain takeover candidates (dangling CNAMEs)
- [ ] CDN/WAF tagging; Slack and webhook notifications
- [ ] Start scans from the dashboard (needs CSRF protection and run coordination)

## Known limitations

- The binary is about 38 MB, mostly projectdiscovery dependencies pulled in by subfinder.
- GitHub turns bare URLs into links on its own; reports prevent disguised `[label](url)` links but cannot stop a bare URL inside a title from becoming clickable.
- The Burp extension is covered by unit tests and a proxy-built fake Montoya API; loading it in the Burp GUI is not automated.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup, the test targets and the one rule that matters most: **any new active stage must take `scope.Target` or `scope.ResolvedTarget`, never a string.**

## Reporting security issues

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). mangwon builds on [subfinder](https://github.com/projectdiscovery/subfinder) and [wappalyzergo](https://github.com/projectdiscovery/wappalyzergo) by ProjectDiscovery, [miekg/dns](https://github.com/miekg/dns), [modernc.org/sqlite](https://gitlab.com/cznic/sqlite), [cobra](https://github.com/spf13/cobra) and the Burp Suite [Montoya API](https://github.com/PortSwigger/burp-extensions-montoya-api).
