<p align="center">
  <a href="README.md"><b>← 한국어 README</b></a> &nbsp;|&nbsp; <b>English</b>
</p>

<p align="center">
  <img src="docs/logo.svg" alt="mangwon" width="96" height="96">
</p>

<h1 align="center">mangwon</h1>

<p align="center">
  <b>A Go tool that collects your external attack surface, probes only what is in scope, and tracks how it changes.</b>
</p>

<p align="center">
  <a href="https://github.com/D0HY30N/mangwon/actions/workflows/ci.yml"><img src="https://github.com/D0HY30N/mangwon/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/github/go-mod/go-version/D0HY30N/mangwon?logo=go&label=go" alt="Go version">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license">
  <img src="https://img.shields.io/badge/platforms-linux%20%7C%20macOS%20%7C%20windows-informational" alt="Platforms">
  <img src="https://img.shields.io/badge/Burp%20Suite-Montoya%20extension-orange" alt="Burp Suite extension">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> &nbsp;·&nbsp;
  <a href="#screenshots">Screenshots</a> &nbsp;·&nbsp;
  <a href="#installation">Install</a> &nbsp;·&nbsp;
  <a href="#cli-reference">CLI</a> &nbsp;·&nbsp;
  <a href="#scopeyaml">scope.yaml</a> &nbsp;·&nbsp;
  <a href="#dashboard-and-api">Dashboard</a> &nbsp;·&nbsp;
  <a href="#burp-suite-extension">Burp extension</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#security-design">Security design</a>
</p>

<p align="center">
  <img src="docs/screenshots/scope.png" alt="mangwon dashboard, scope page">
</p>

## Overview

mangwon (망원, 望遠, "looking far") works in three steps.

1. **Collect**: hostnames come from Certificate Transparency logs (crt.sh) and subfinder. This step sends nothing to the targets.
2. **Probe**: only names listed in `scope.yaml` are checked over DNS and HTTP. Names outside the scope are recorded and nothing more.
3. **Compare**: each run is stored as a snapshot and compared with the previous one. This is where new services, hosts that went away, an admin page that switched from 403 to 200, or internal addresses published in public DNS show up.

The stages that send requests accept only targets that passed two scope gates. HTTP requests go only to IP addresses those gates approved, and the socket address is checked once more right before connecting.

> [!WARNING]
> Use mangwon only on assets you own or have written permission to test. Unauthorized scanning may be illegal.
> mangwon refuses to run unless `scope.yaml` contains `authorized: true`, and it sends no active requests outside the scope.

## Features

- **Scope enforcement**: code that sends requests accepts only the `scope.Target` and `scope.ResolvedTarget` types, so leaving out a scope check does not compile. HTTP requests are pinned to approved IPs, and redirects and proxies are not used.
- **Passive collection**: crt.sh and [subfinder](https://github.com/projectdiscovery/subfinder). subfinder is embedded as a Go library with a time limit per domain.
- **DNS and HTTP probing**: a resolver built on [miekg/dns](https://github.com/miekg/dns) and a prober built on `net/http`. Technologies are identified with [wappalyzergo](https://github.com/projectdiscovery/wappalyzergo); EUC-KR titles and TLS 1.0 servers are handled.
- **Snapshot diffs**: stored in SQLite (a [pure-Go driver](https://gitlab.com/cznic/sqlite), no cgo). Diffs separate added, removed and changed assets and ignore rotating IPs and body length changes.
- **Source failures kept apart**: a snapshot in which a passive source failed is marked `degraded` and skipped as a baseline, and assets missing because of it are listed as "possibly false" removals.
- **Local dashboard**: `mangwon serve` runs a read-only dashboard and JSON API. English and Korean, light and dark themes.
- **Burp Suite extension**: adds verified targets to Burp's scope and pins their hostnames to the IPs mangwon checked. Works in Community and Professional.
- **Automation**: Markdown and JSON reports, and a `--fail-on-change` exit code for cron or CI.

## Quick start

**Try the dashboard with demo data.** The dataset is fictional, built from `example.com` and documentation IP ranges, so nothing is scanned.

```bash
go install github.com/D0HY30N/mangwon/cmd/mangwon@latest

# creates mangwon-demo.db
mangwon demo

# open the printed URL in a browser
mangwon serve --db mangwon-demo.db
```

**Scan your own assets.** Write a scope file and run `scan`.

```bash
curl -fsSLO https://raw.githubusercontent.com/D0HY30N/mangwon/main/scope.example.yaml
mv scope.example.yaml scope.yaml

# add your domains and set authorized: true
$EDITOR scope.yaml

mangwon scan -s scope.yaml --out reports/
mangwon serve        # http://127.0.0.1:7878
```

**See what changed.** From the second scan on, results are compared with the previous run.

```bash
# exit code 3 if something changed
mangwon scan -s scope.yaml --fail-on-change

mangwon diff --scope example
```

## Screenshots

**Snapshot diff**: what was added, removed or changed since the last healthy scan.

<img src="docs/screenshots/snapshot.png" alt="Snapshot diff page">

**CLI**: the same diff in a terminal.

<p align="center"><img src="docs/screenshots/cli.png" alt="mangwon snapshots and diff in a terminal" width="760"></p>

<details>
<summary><b>More screens</b>: overview, asset history, dark theme</summary>
<br>

**Overview of all scopes**

<img src="docs/screenshots/overview.png" alt="Overview of all scopes">

**Asset history**

<img src="docs/screenshots/asset.png" alt="Asset history timeline">

**Dark theme**

<img src="docs/screenshots/scope-dark.png" alt="Dark theme">

</details>

<sub>All screenshots use the `mangwon demo` dataset.</sub>

## Installation

With Go 1.26 or newer:

```bash
go install github.com/D0HY30N/mangwon/cmd/mangwon@latest
```

From source:

```bash
git clone https://github.com/D0HY30N/mangwon && cd mangwon
make build      # ./bin/mangwon
make cross      # dist/mangwon-{linux,darwin,windows}-{amd64,arm64}
make burp       # burp/build/libs/mangwon-burp.jar (Java 17 or newer)
```

CI uploads the binaries and the extension jar as build artifacts on every push.

## CLI reference

```text
mangwon [global flags] <command> [flags]
```

| Command | Description |
|---|---|
| [`scan`](#mangwon-scan) | Collect, probe, store a snapshot, summarize changes |
| [`diff`](#mangwon-diff) | Compare a snapshot with its baseline or another snapshot |
| [`report`](#mangwon-report) | Print a snapshot as Markdown or JSON |
| [`snapshots`](#mangwon-snapshots) | List stored snapshots |
| [`serve`](#mangwon-serve) | Run the dashboard and API |
| [`demo`](#mangwon-demo) | Create a fictional database for trying the dashboard |
| `version` | Print the version |

| Global flag | Default | Description |
|---|---|---|
| `--db` | `mangwon.db` | SQLite database file |
| `--log-level` | `info` | `debug`, `info`, `warn` or `error` |
| `--log-format` | `text` | `text` or `json`. Logs go to stderr, results to stdout |

Exit codes: `0` success, `1` error, `3` changes found (`--fail-on-change`), `130` interrupted. An interrupted scan is stored as `failed` and never used as a baseline.

### `mangwon scan`

```bash
mangwon scan -s scope.yaml [flags]
```

When a scan finishes it prints how many names were found (in and out of scope), how many resolved or answered, which sources failed, and the changes since the baseline.

<details>
<summary><b>Flags</b></summary>
<br>

| Flag | Default | Description |
|---|---|---|
| `-s, --scope` | required | Scope file |
| `--out` | | Also write `<scope>-<snapshot>.md` and `.json` reports to this directory (mode 0600) |
| `--fail-on-change` | `false` | Exit with code 3 on confirmed changes. Possibly false removals are not counted |
| `--ignore-ip-changes` | `false` | Ignore A/AAAA changes, for example behind a CDN. CNAME changes are always reported |
| `--no-crtsh`, `--no-subfinder` | `false` | Turn off a passive source |
| `--provider-config` | subfinder default | subfinder API key file |
| `--subfinder-time` | `10m` | subfinder time limit per domain |
| `--resolvers` | Cloudflare, Google, Quad9 | DNS resolvers as `IP` or `IP:port` |
| `--dns-workers`, `--dns-rate` | `50`, `100` | Concurrent DNS lookups, lookups per second |
| `--http-workers`, `--http-rate` | `20`, `20` | Concurrent HTTP probes, hosts per second |
| `--http-ports` | `https:443,http:80` | `scheme:port` pairs probed on each host |
| `--http-timeout` | `10s` | HTTP timeout per request |

</details>

### `mangwon diff`

```bash
mangwon diff --scope NAME            # latest snapshot against its baseline
mangwon diff --head 7 --base 3       # two specific snapshots
mangwon diff --scope NAME --json | jq '.added[].value'
```

Compared fields: scope membership, probe state, DNS records, and per URL the status code, `Location`, title, Server header and technologies. Body length and the connected IP change too often to be useful and are not compared.

<details>
<summary><b>Flags</b></summary>
<br>

| Flag | Description |
|---|---|
| `--scope` | Scope name. The latest completed snapshot is compared |
| `--head`, `--base` | Snapshot IDs. Without `--base`, the previous snapshot in which every source succeeded is used |
| `--json` | Print the result as JSON |
| `--ignore-ip-changes` | Ignore A/AAAA changes |

</details>

### `mangwon report`

```bash
mangwon report --scope NAME > report.md
mangwon report --snapshot 7 -f json -o report.json
```

Values the scanned host controls, such as page titles and headers, are escaped in Markdown, so a title containing a link or HTML is shown as text. Long lists are shortened; the JSON report keeps everything.

<details>
<summary><b>Flags</b></summary>
<br>

| Flag | Description |
|---|---|
| `--scope`, `--snapshot` | Which snapshot to print (latest completed of a scope, or an ID) |
| `-f, --format` | `md` (default) or `json` |
| `-o, --output` | Write to a file |

</details>

### `mangwon snapshots`

```bash
mangwon snapshots --scope NAME [--limit 20]
```

Shows each snapshot's status and `SOURCES`, which is `degraded` if any passive source failed.

### `mangwon serve`

```bash
mangwon serve [--listen 127.0.0.1:7878] [--token-file mangwon.db.token] [--rotate-token]
```

Runs the dashboard and API. It refuses to listen on a non-loopback address. See [Dashboard and API](#dashboard-and-api).

### `mangwon demo`

```bash
mangwon demo [--db mangwon-demo.db]
```

Writes eight fictional scans covering two weeks into a new database: staging and Jenkins appear, Grafana is upgraded, an admin console goes from 403 to 200, internal names appear in public DNS, and crt.sh fails once. It does not write into an existing file.

### cron example

Scan daily at 06:00 and mail the diff only when something changed (exit code 3).

```bash
#!/bin/sh
# /srv/mangwon/daily.sh   crontab: 0 6 * * * /srv/mangwon/daily.sh
cd /srv/mangwon || exit 1
mangwon scan -s scope.yaml --out reports/ --fail-on-change
if [ $? -eq 3 ]; then
  mangwon diff --scope example | mail -s "attack surface changed" sec@example.com
fi
```

## scope.yaml

```yaml
name: example
authorized: true          # you have to set this yourself
domains: [example.com]    # all subdomains are included
cidrs: [192.0.2.0/24]     # ranges you are authorized for; private ranges are allowed if listed
exclude:                  # exclusions always take precedence
  - legacy.example.com    # this name only
  - "*.corp.example.com"  # everything under corp.example.com (corp.example.com itself stays in scope)
  - 192.0.2.5             # an IP or CIDR
strict_ip: false          # if true, probe only when every resolved IP is inside cidrs
```

- Unknown keys are an error, so a typo such as `exlude:` stops the run instead of being ignored.
- Even with `strict_ip: false`, loopback, private, link-local (including `169.254.169.254`), CGNAT and multicast addresses are not probed unless listed in `cidrs`. If a public name resolves to one of them, a request would reach the scanner's own network instead of the target.
- An annotated example is in [`scope.example.yaml`](scope.example.yaml).

Many subfinder sources only return results with an API key; sources without one are skipped. Create a subfinder [`provider-config.yaml`](https://github.com/projectdiscovery/subfinder#post-installation-instructions) and pass it with `--provider-config`. The file is listed in `.gitignore`.

## Dashboard and API

```bash
mangwon serve
# Dashboard: http://127.0.0.1:7878/?token=…
# API token for the Burp extension is in mangwon.db.token
```

Opening the printed URL once signs the browser in. The dashboard shows an overview of all scopes, per-scope metrics and trends, a list of what to look at first, snapshot diffs and the history of each asset. It follows the browser language and has an `EN | 한국어` switch at the top. Data such as hostnames and titles is not translated.

| Endpoint | Returns |
|---|---|
| `GET /api/v1/scopes` | Scopes with counts from their latest completed snapshot |
| `GET /api/v1/scopes/{name}/snapshots` | Snapshot list |
| `GET /api/v1/snapshots/{id}` | Full snapshot (same format as `report -f json`) |
| `GET /api/v1/snapshots/{id}/diff?base=` | Diff against a baseline |
| `GET /api/v1/scopes/{name}/burp` | Verified web targets, Burp scope rules, hostname pins |

```bash
curl -s -H "Authorization: Bearer $(cat mangwon.db.token)" http://127.0.0.1:7878/api/v1/scopes | jq
```

The dashboard holds information about an organization's attack surface, so it is protected as follows.

<details>
<summary><b>How the dashboard is protected</b></summary>
<br>

| Threat | Mitigation |
|---|---|
| Access from the network | Binds only to loopback. Settings such as `--listen :7878` that would open every interface are refused |
| Other local programs or web pages | A 256-bit token: `Authorization: Bearer` for the API, an `HttpOnly; SameSite=Strict` cookie for browsers. The token is compared in constant time and removed from the address bar after sign-in |
| DNS rebinding | Requests whose `Host` header is not the loopback listener get 421 |
| Text controlled by targets | Escaped by `html/template`; the CSP blocks inline scripts and styles. Charts are drawn server-side as SVG, so no external scripts are loaded |
| CSRF | All endpoints are read-only GETs |
| Slow clients | Read, write and idle timeouts |
| Token file | Stored with mode 0600; refused if other users can read it |

</details>

## Burp Suite extension

```bash
make burp   # burp/build/libs/mangwon-burp.jar (Java 17 or newer)
```

In Burp, add the jar under **Extensions → Installed → Add → Java**, then open the **mangwon** tab and enter the `mangwon serve` address and the token from `mangwon.db.token`.

| Button | What it does | Edition |
|---|---|---|
| Apply scope & pin hosts | Adds the latest snapshot's verified web targets to Burp's scope and pins each hostname to the IP mangwon connected to. Existing DNS overrides are kept | Community, Pro |
| Send to Repeater | Prepares requests in Repeater. Nothing is sent until you press Send | Community, Pro |
| Start active audit | Starts a Burp scan of the selected targets after a confirmation dialog. Targets outside Burp's scope are skipped | Pro |

- The server address must be a loopback address and no proxy is used, so the token is not sent anywhere else.
- Swing renders labels that start with `<html>` as HTML. The table turns this off, so an external image embedded in a page title is not loaded by Burp.
- Hostname pins can only be set through Burp's project-options JSON, whose format is not published. The extension reads the options back after importing them and reports pins that were not applied.

## Architecture

```mermaid
flowchart TB
    subgraph passive["Passive collection (no requests to targets)"]
        CT[crt.sh] --> FAN((fan-in))
        SF[subfinder] --> FAN
    end
    FAN --> G1{"Host gate<br/>scope.Authorize"}
    G1 -- out of scope --> REC1["recorded only"]
    G1 -- "scope.Target" --> DNS["DNS worker pool<br/>miekg/dns"]
    DNS --> G2{"IP gate<br/>AuthorizeResolved"}
    G2 -- "private or excluded IP" --> REC2["DNS result only"]
    G2 -- "scope.ResolvedTarget" --> WEB["HTTP worker pool<br/>net/http, pinned IP<br/>Dialer.Control"]
    WEB --> DB[("SQLite<br/>snapshots")]
    REC1 --> DB
    REC2 --> DB
    DB --> DIFF["diff against a healthy baseline"]
    DIFF --> OUT["CLI · Markdown · JSON"]
    DB --> SRV["mangwon serve<br/>dashboard + API"]
    BURP["Burp extension"] -- "Bearer token, loopback" --> SRV
```

The stages are connected by channels and run concurrently: names from crt.sh are already being resolved while subfinder is still collecting. The DNS and HTTP stages share a generic worker pool with separate limits for concurrency and requests per second. A stage error stops the whole run through `errgroup`; a failed passive source is recorded and the run continues.

<details>
<summary><b>How one name is processed</b></summary>

```mermaid
sequenceDiagram
    autonumber
    participant C as Collector
    participant S as scope
    participant R as DNS resolver
    participant W as HTTP prober
    participant K as Socket
    C->>S: "api.example.com" (string)
    S-->>R: scope.Target (only if in scope)
    R->>R: query A/AAAA, keep only records on the CNAME chain
    R->>S: IP addresses
    S-->>W: scope.ResolvedTarget (only if every IP is allowed)
    W->>K: connect to the approved IP (Host and SNI keep the name)
    K->>S: Dialer.Control → AllowDial(address)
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

An asset is an identifier that stays the same across snapshots; an observation is what one snapshot saw. Diffs compare observations. Whether a snapshot is `degraded` is not stored but computed in SQL from its collector runs.

</details>

<details>
<summary><b>Directory layout</b></summary>

```text
cmd/mangwon/            entry point
internal/
  scope/                scope.yaml, host and IP gates, AllowDial
  collector/            Collector interface and fan-in
    crtsh/  subfinder/
  probe/                Resolver and HTTPProber interfaces
    resolver/           DNS on miekg/dns
    web/                HTTP on net/http (IP pinning, Dialer.Control)
  pool/                 generic worker pool with rate limits
  pipeline/             stage wiring (errgroup)
  store/  store/sqlite/ storage and migrations
  diff/  report/        diffs, Markdown and JSON output
  server/               dashboard and API (templates, SVG charts, i18n)
  burp/                 Burp export (scope rules, hostname pins)
  demo/                 demo dataset
  cli/                  cobra commands
burp/                   Burp Suite extension (Java, Montoya API, Gradle)
```

</details>

<details>
<summary><b>Design decisions</b></summary>

- subfinder (integration and upkeep of many sources) and wappalyzergo (a technology fingerprint database) are used as libraries. DNS and HTTP are implemented directly. They first used ProjectDiscovery's dnsx and httpx, but pinning httpx requests to an IP depended on an undocumented context key of its dialer and required translating the scope into its allow/deny format, and dnsx calls could not be cancelled. Both stages were rewritten on `net/http` and `miekg/dns`, which also moved the last scope check down to the socket.
- Removals caused by a failed source are not counted by `--fail-on-change`, and snapshots with a failed source are not used as baselines. A tool that alerts every time crt.sh has a bad day stops being trusted.
- When unsure, refuse. A host is not probed if any of its resolved IPs is disallowed, a request without pinned IPs fails, and an unknown scope key is an error.

</details>

## Security design

| Layer | Method | Prevents |
|---|---|---|
| Types | Stages that send requests accept only `scope.Target` and `scope.ResolvedTarget`, whose fields are unexported; they can only be created by the gates | Code paths that skip the scope check (compile error) |
| Host gate | Domain suffix match with exact and wildcard exclusions | Probing names outside `scope.yaml` |
| IP gate | Excluded and non-public addresses refused unless listed, `strict_ip`, the whole host refused if one IP is refused | Internal networks, cloud metadata (`169.254.169.254`) |
| DNS | Only records on the queried name's CNAME chain are used | Unrelated answer records becoming target IPs |
| IP pinning | The HTTP stage connects to approved IPs and does not resolve names again | Re-resolution to a different IP |
| Socket check | `net.Dialer.Control` applies the IP gate to the address being connected to | DNS rebinding, pinning bugs |
| HTTP client | No redirects, no proxies (including `HTTP(S)_PROXY`) | Requests leaving the scope through a redirect or proxy |
| Output | Markdown escaping, `html/template`, `strconv.Quote` in the terminal, Swing `html.disable` in Burp | Links, HTML or terminal control characters in titles |

## Testing

```bash
make test    # tests that need no network
make race    # with the race detector (run in CI)
make live    # optional: queries real crt.sh, subfinder sources, public DNS and example.com
make burp    # Burp extension JUnit tests and jar
```

| Approach | What it covers |
|---|---|
| Property test | Random names and DNS answers are fed through the real pipeline; every input that reached the resolver or prober must have passed the gates. The test also checks that the gates were actually exercised |
| Fake servers | A local DNS server over UDP and TCP reproduces CNAME chains, unrelated records, NXDOMAIN, SERVFAIL and truncated answers; `httptest` servers cover IP pinning, SNI, redirects and the socket check |
| Removing defenses | `Dialer.Control`, the proxy setting, the CNAME filter, the Host check and Markdown escaping were each turned off to confirm the matching test fails |
| Go/Java contract | The Burp extension parses responses captured from a real `mangwon serve` |
| Golden files | Markdown reports are compared with expected files in `testdata/` |
| Translations | Every dashboard string has a Korean translation with the same format verbs |
| End to end | Real CLI commands run against a fake internet, including a source failure and recovery |

## Roadmap

- [ ] Port scanning stage ([naabu](https://github.com/projectdiscovery/naabu)) taking `scope.ResolvedTarget`, including scans of `cidrs` ranges
- [ ] Vulnerability scanning stage ([nuclei](https://github.com/projectdiscovery/nuclei))
- [ ] Subdomain takeover candidates (dangling CNAMEs)
- [ ] CDN/WAF labels, Slack and webhook notifications
- [ ] Starting scans from the dashboard (needs CSRF protection and run coordination first)

## Known limitations

- The binary is about 38 MB, mostly ProjectDiscovery dependencies pulled in by subfinder.
- GitHub turns URL text into links on its own. Reports block `[label](url)` links, but a URL written as plain text in a title still shows up as a link.
- The Burp extension is tested with unit tests and a fake Montoya API only. Loading it into Burp is not automated.

## Contributing

Issues and pull requests are welcome. Setup and test instructions are in [CONTRIBUTING.md](CONTRIBUTING.md). A new stage that sends requests must take `scope.Target` or `scope.ResolvedTarget`, not a string.

## Reporting security issues

Please report vulnerabilities privately rather than in a public issue. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). mangwon uses ProjectDiscovery's [subfinder](https://github.com/projectdiscovery/subfinder) and [wappalyzergo](https://github.com/projectdiscovery/wappalyzergo), [miekg/dns](https://github.com/miekg/dns), [modernc.org/sqlite](https://gitlab.com/cznic/sqlite), [cobra](https://github.com/spf13/cobra) and the Burp Suite [Montoya API](https://github.com/PortSwigger/burp-extensions-montoya-api).
