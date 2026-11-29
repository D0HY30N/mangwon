<p align="center">
  <img src="docs/logo.svg" alt="mangwon" width="96" height="96">
</p>

<h1 align="center">mangwon (망원)</h1>

<p align="center">
  <b>허락되지 않은 곳은 절대 건드리지 않는 공격 표면 관리 도구</b><br>
  외부 자산을 찾고, 확인하고, 변화를 추적합니다. 스코프는 타입 시스템, 다이얼러, 소켓 세 단계에서 강제됩니다.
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
  <a href="#빠른-시작">빠른 시작</a> ·
  <a href="#주요-기능">주요 기능</a> ·
  <a href="#cli-사용법">CLI 사용법</a> ·
  <a href="#대시보드와-api">대시보드</a> ·
  <a href="#burp-suite-확장">Burp 확장</a> ·
  <a href="#아키텍처">아키텍처</a> ·
  <a href="#보안-모델">보안 모델</a> ·
  <a href="README.md">English</a>
</p>

<p align="center">
  <img src="docs/screenshots/scope-ko.png" alt="mangwon 대시보드: KPI, 추이, 상태별 자산, 우선 확인 패널, 주요 기술스택">
</p>

> [!WARNING]
> 본인이 소유했거나 **서면으로 테스트 권한을 받은** 자산에만 사용하세요. 권한 없는 스캔은 불법일 수 있습니다.
> 스코프 파일에 `authorized: true`가 있어야 패킷을 하나라도 보내며, 스코프 밖에는 어떤 능동 요청도 보내지 않습니다.

**mangwon**(망원, 望遠: 멀리 바라봄)은 수동 소스에서 호스트명을 모으고, `scope.yaml` 안에 있는 것만 능동 확인한 뒤, 실행마다 스냅샷으로 저장해 **직전 스캔 대비 무엇이 바뀌었는지** 알려줍니다. 새 서비스, 사라진 호스트, 갑자기 `200`을 응답하기 시작한 관리자 페이지, 공개 DNS로 새어 나간 내부 호스트명 같은 것들입니다.

대부분의 정찰 파이프라인은 찾은 것을 전부 찌릅니다. mangwon은 둘을 분리합니다. 수집은 수동적으로 모든 것을 기록만 하고, 능동 확인은 두 개의 스코프 게이트를 통과해야 하며, 게이트가 승인한 IP로 고정되고, `connect(2)` 직전 소켓에서 한 번 더 검사받습니다.

## 목차

- [주요 기능](#주요-기능)
- [빠른 시작](#빠른-시작)
- [스크린샷](#스크린샷)
- [설치](#설치)
- [CLI 사용법](#cli-사용법)
- [scope.yaml](#scopeyaml)
- [대시보드와 API](#대시보드와-api)
- [Burp Suite 확장](#burp-suite-확장)
- [아키텍처](#아키텍처)
- [보안 모델](#보안-모델)
- [테스트](#테스트)
- [로드맵](#로드맵)
- [알려진 한계](#알려진-한계)
- [기여하기](#기여하기) · [보안 문제 제보](#보안-문제-제보) · [라이선스](#라이선스)

## 주요 기능

| | |
|---|---|
| 🛡️ **3중 스코프 강제** | 능동 단계는 `scope.Target` / `scope.ResolvedTarget` 타입만 받습니다. HTTP 요청은 게이트가 승인한 IP로 고정되고, `net.Dialer.Control`이 접속 직전 소켓 주소를 다시 검사합니다. 리다이렉트는 따라가지 않고 프록시는 쓰지 않습니다. |
| 🔭 **수동 수집** | crt.sh 인증서 투명성 로그와 [subfinder](https://github.com/projectdiscovery/subfinder)를 사용합니다. subfinder는 하위 프로세스가 아니라 Go 라이브러리로 내장했고, 하드 시간 제한과 스트리밍 결과를 지원합니다. |
| 🌐 **DNS·HTTP 확인** | [miekg/dns](https://github.com/miekg/dns)로 직접 만든 DNS 리졸버(리졸버 순환, TCP 대체, CNAME 체인 필터링)와 `net/http` 기반 HTTP 프로버를 씁니다. [wappalyzergo](https://github.com/projectdiscovery/wappalyzergo)로 기술스택을 식별하고, EUC-KR 같은 레거시 인코딩 타이틀과 TLS 1.0도 처리합니다. |
| 🗂️ **스냅샷과 변화 감지** | 모든 실행을 SQLite 스냅샷으로 저장합니다([순수 Go 드라이버](https://gitlab.com/cznic/sqlite), cgo 없음). 추가·삭제·변경을 보고하고, IP 순환이나 콘텐츠 길이 같은 노이즈는 무시하며, 소스 장애로 생긴 삭제는 *오탐 가능*으로 표시합니다. |
| 📉 **장애를 아는 기준선** | 수동 소스가 실패한 스냅샷은 *소스 장애(degraded)*로 표시되고 기준선에서 제외됩니다. 그래서 crt.sh 장애와 복구 때문에 알림이 울리지 않습니다. |
| 📊 **대시보드** | `mangwon serve`: 로컬 전용 읽기 전용 대시보드입니다. KPI, 추이, 상태별 자산, *우선 확인* 패널, 자산별 이력과 JSON API를 제공합니다. 한국어·영어, 라이트·다크 모드를 지원합니다. |
| 🧩 **Burp Suite 확장** | Montoya 확장(Community·Professional)으로 검증된 대상을 Burp 스코프에 넣고, 호스트명을 mangwon이 확인한 IP로 고정합니다. Repeater 탭을 준비하고, Professional에서는 능동 스캔도 시작합니다. |
| 📝 **리포트와 자동화** | 대상이 정한 문자열을 이스케이프한 Markdown·JSON 리포트를 만들고, cron이나 CI용 `--fail-on-change` 종료 코드를 제공합니다. |
| 📦 **단일 바이너리** | 순수 Go로 작성해서 Linux, macOS, Windows의 amd64·arm64로 크로스컴파일됩니다. |

## 빠른 시작

**30초 만에 대시보드 체험하기** (내장 데모 데이터: `example.com` 이름과 문서용 IP 대역만 쓰는 가상 데이터이고, 아무것도 스캔하지 않습니다)

```bash
go install github.com/D0HY30N/mangwon/cmd/mangwon@latest
mangwon demo                               # mangwon-demo.db 생성
mangwon serve --db mangwon-demo.db         # 출력된 URL을 브라우저로 열기
```

**내 자산 스캔하기**

```bash
curl -fsSLO https://raw.githubusercontent.com/D0HY30N/mangwon/main/scope.example.yaml
mv scope.example.yaml scope.yaml
$EDITOR scope.yaml                         # 도메인 입력 후 authorized: true
mangwon scan -s scope.yaml --out reports/  # 수집 → 확인 → 스냅샷 → 리포트
mangwon serve                              # http://127.0.0.1:7878 대시보드
```

나중에 다시 실행하면 무엇이 바뀌었는지 알려줍니다.

```bash
mangwon scan -s scope.yaml --fail-on-change   # 변화가 있으면 exit 3
mangwon diff --scope example
```

## 스크린샷

| 개요 | 스냅샷 비교 (소스 장애 기준선 제외) |
|---|---|
| <img src="docs/screenshots/overview.png" alt="전체 스코프 개요"> | <img src="docs/screenshots/snapshot-ko.png" alt="변경 사항과 우선 확인 패널이 있는 스냅샷 페이지"> |
| **자산 이력** | **다크 모드** |
| <img src="docs/screenshots/asset.png" alt="스냅샷별 자산 이력 타임라인"> | <img src="docs/screenshots/scope-dark.png" alt="다크 모드 스코프 페이지"> |

<p align="center"><img src="docs/screenshots/cli.png" alt="터미널에서 본 mangwon CLI: 스냅샷 목록과 diff" width="760"></p>

<sub>스크린샷은 `mangwon demo` 데이터입니다. example.com 아래의 가상 호스트와 RFC 5737 문서용 주소만 사용합니다.</sub>

## 설치

| 방법 | 명령 |
|---|---|
| Go 툴체인 (1.26 이상) | `go install github.com/D0HY30N/mangwon/cmd/mangwon@latest` |
| 소스에서 빌드 | `git clone https://github.com/D0HY30N/mangwon && cd mangwon && make build` → `./bin/mangwon` |
| 크로스컴파일 | `make cross` → `dist/mangwon-{linux,darwin,windows}-{amd64,arm64}` |
| Burp 확장 (Java 17 이상) | `make burp` → `burp/build/libs/mangwon-burp.jar` |

CI도 푸시할 때마다 바이너리와 확장 jar를 빌드 산출물로 올립니다.

## CLI 사용법

```text
mangwon [전역 옵션] <명령> [옵션]
```

| 명령 | 설명 |
|---|---|
| [`scan`](#mangwon-scan) | 수집하고, 스코프 안 자산을 확인하고, 스냅샷을 저장한 뒤 변화를 요약 |
| [`diff`](#mangwon-diff) | 스냅샷을 기준선(또는 임의의 두 스냅샷)과 비교 |
| [`report`](#mangwon-report) | 스냅샷을 Markdown이나 JSON으로 출력 |
| [`snapshots`](#mangwon-snapshots) | 저장된 스냅샷과 소스 정상 여부 목록 |
| [`serve`](#mangwon-serve) | 로컬 전용 읽기 전용 대시보드와 JSON API |
| [`demo`](#mangwon-demo) | 대시보드 체험용 가상 데이터베이스 생성 |
| `version` | 버전 출력 |

**전역 옵션**

| 옵션 | 기본값 | 설명 |
|---|---|---|
| `--db` | `mangwon.db` | SQLite 데이터베이스 파일 |
| `--log-level` | `info` | `debug`, `info`, `warn`, `error` |
| `--log-format` | `text` | `text` 또는 `json`. 로그는 stderr, 결과는 stdout으로 나갑니다 |

**종료 코드**: `0` 성공 · `1` 오류 · `3` `--fail-on-change`에서 변화 감지 · `130` 중단(해당 스냅샷은 failed로 기록되고 기준선이 되지 않음)

### `mangwon scan`

```bash
mangwon scan -s scope.yaml [옵션]
```

| 옵션 | 기본값 | 설명 |
|---|---|---|
| `-s, --scope` | *(필수)* | 스코프 파일 |
| `--out` | | `<scope>-<snapshot>.md`와 `.json`을 이 디렉터리에도 저장 (권한 0600) |
| `--fail-on-change` | `false` | 확정된 변화가 있으면 exit `3` (오탐 가능 삭제는 제외) |
| `--ignore-ip-changes` | `false` | A/AAAA 변화 무시 (CDN IP 순환). CNAME 변화는 항상 보고 |
| `--no-crtsh` / `--no-subfinder` | `false` | 해당 수동 소스 건너뛰기 |
| `--provider-config` | subfinder 기본 위치 | subfinder API 키 파일 |
| `--subfinder-time` | `10m` | 도메인당 subfinder 하드 시간 제한 |
| `--resolvers` | Cloudflare, Google, Quad9 | DNS 리졸버 (`IP` 또는 `IP:port`) |
| `--dns-workers` / `--dns-rate` | `50` / `100` | 동시 조회 수 / 초당 조회 수 |
| `--http-workers` / `--http-rate` | `20` / `20` | 동시 확인 수 / 초당 호스트 수 |
| `--http-ports` | `https:443,http:80` | 모든 호스트에서 확인할 `scheme:port` 목록 |
| `--http-timeout` | `10s` | 요청당 HTTP 타임아웃 |

스캔이 끝나면 발견한 이름 수(스코프 안·밖), 해석·HTTP 응답 수, 실패한 소스, 기준선 대비 변화를 요약해서 보여줍니다.

### `mangwon diff`

```bash
mangwon diff --scope NAME            # 최신 스냅샷 vs 기준선
mangwon diff --head 7 --base 3       # 임의의 두 스냅샷
mangwon diff --scope NAME --json | jq '.added[].value'
```

| 옵션 | 설명 |
|---|---|
| `--scope` | 스코프 이름. 최신 완료 스냅샷을 head로 씁니다 |
| `--head` / `--base` | 스냅샷 ID. base 기본값은 모든 소스가 성공한 직전 스냅샷 |
| `--json` | 전체 diff를 JSON으로 출력 |
| `--ignore-ip-changes` | A/AAAA 변화 무시 |

변화로 보는 것: 스코프 포함 여부, 확인 상태, DNS 레코드(집합으로 비교), URL별 상태코드·`Location`·타이틀·서버 헤더·기술스택. 콘텐츠 길이와 실제 접속 IP는 일부러 무시합니다.

### `mangwon report`

```bash
mangwon report --scope NAME > report.md
mangwon report --snapshot 7 -f json -o report.json
```

| 옵션 | 설명 |
|---|---|
| `--scope` / `--snapshot` | 대상 스냅샷 (스코프의 최신 완료 스냅샷, 또는 ID) |
| `-f, --format` | `md`(기본) 또는 `json` |
| `-o, --output` | stdout 대신 파일로 저장 |

Markdown 리포트는 스캔 대상이 정한 값(타이틀, 헤더, `Location`)을 모두 이스케이프합니다. 그래서 악의적인 페이지 타이틀이 링크, HTML, 표 셀을 끼워 넣을 수 없습니다. 긴 목록은 잘라서 보여주고, JSON 리포트에는 전부 남습니다.

### `mangwon snapshots`

```bash
mangwon snapshots --scope NAME [--limit 20]
```

스냅샷의 상태와 `SOURCES` 열을 보여줍니다. `ok`이거나, 수동 소스가 실패했으면 `degraded`입니다.

### `mangwon serve`

```bash
mangwon serve [--listen 127.0.0.1:7878] [--token-file mangwon.db.token] [--rotate-token]
```

대시보드와 API를 시작합니다. [대시보드와 API](#대시보드와-api)를 참고하세요. 루프백 주소가 아니면 실행을 거부합니다.

### `mangwon demo`

```bash
mangwon demo [--db mangwon-demo.db]
```

**새** 데이터베이스에 2주간의 가상 스캔(스냅샷 8개)을 기록합니다. staging과 노출된 Jenkins의 등장, Grafana 버전 업그레이드, 403에서 200으로 바뀐 관리자 콘솔, 공개 DNS로 새어 나간 내부 이름, crt.sh 장애 한 번이 담겨 있습니다. 기존 파일에는 쓰지 않습니다.

### 자동화

```cron
# 매일 06:00. 변화가 있을 때(exit 3)만 diff를 메일로 보냅니다.
0 6 * * * cd /srv/mangwon && { mangwon scan -s scope.yaml --out reports/ --fail-on-change; [ $? -eq 3 ] && mangwon diff --scope example | mail -s "attack surface changed" sec@example.com; }
```

## scope.yaml

```yaml
name: example
authorized: true          # 직접 true로 바꿔야 실행됩니다
domains: [example.com]    # 모든 하위 도메인 포함
cidrs: [192.0.2.0/24]     # 권한이 있는 대역 (명시하면 사설 대역도 허용)
exclude:                  # 제외가 항상 우선
  - legacy.example.com    # 정확히 이 이름
  - "*.corp.example.com"  # corp.example.com 아래 전부 (corp.example.com 자신은 제외 안 됨)
  - 192.0.2.5             # IP 또는 CIDR
strict_ip: false          # true면 해석된 IP가 모두 cidrs 안일 때만 확인
```

- 모르는 키는 거부합니다. `exlude:` 같은 오타가 조용히 스캔 범위를 넓히는 대신 오류를 냅니다.
- `strict_ip: false`여도 루프백, RFC 1918, 링크로컬(`169.254.169.254` 포함), CGNAT, 멀티캐스트 주소는 `cidrs`에 명시하지 않으면 거부합니다. 공개 이름이 그런 주소로 해석되면 mangwon이 *자기 쪽* 네트워크를 찌르게 되기 때문입니다.
- 주석이 달린 전체 예시는 [`scope.example.yaml`](scope.example.yaml)에 있습니다.

**subfinder API 키.** subfinder 소스 중 상당수는 API 키가 있어야 결과를 줍니다. 키가 없으면 그 소스는 건너뜁니다. subfinder 형식의 [`provider-config.yaml`](https://github.com/projectdiscovery/subfinder#post-installation-instructions)에 키를 넣고 `--provider-config`로 지정하세요. 이 파일은 git에서 무시됩니다.

## 대시보드와 API

```bash
mangwon serve
# Dashboard: http://127.0.0.1:7878/?token=…
# API token for the Burp extension is in mangwon.db.token
```

출력된 URL을 한 번 열면 브라우저가 로그인됩니다. 화면은 전체 스코프 개요, 스코프별 KPI·추이·*우선 확인* 패널, 기준선을 고를 수 있는 스냅샷 비교, 자산별 이력으로 구성됩니다. 브라우저 언어에 맞춰 한국어나 영어로 보이고, 상단바의 **EN / 한국어** 버튼으로 바꿀 수 있습니다. 호스트명이나 페이지 타이틀 같은 데이터는 번역하지 않습니다.

| 엔드포인트 | 반환 |
|---|---|
| `GET /api/v1/scopes` | 스코프 목록과 최신 완료 스냅샷 수치 |
| `GET /api/v1/scopes/{name}/snapshots` | 스냅샷 목록 |
| `GET /api/v1/snapshots/{id}` | 스냅샷 전체 문서 (`report -f json`과 같음) |
| `GET /api/v1/snapshots/{id}/diff?base=` | 자동 또는 지정한 기준선과의 diff |
| `GET /api/v1/scopes/{name}/burp` | 검증된 웹 대상, Burp 스코프 규칙, 호스트명 고정 |

```bash
curl -s -H "Authorization: Bearer $(cat mangwon.db.token)" http://127.0.0.1:7878/api/v1/scopes | jq
```

대시보드에는 누군가의 공격 표면 지도가 담깁니다. 그래서 그에 맞게 설계했습니다.

| 위협 | 대응 |
|---|---|
| 네트워크에서 접속 | 루프백에만 바인딩. `--listen :7878`(모든 인터페이스)은 거부 |
| 같은 PC의 다른 프로그램이나 웹페이지 | 256비트 토큰. API는 `Authorization: Bearer`, 브라우저는 `HttpOnly; SameSite=Strict` 쿠키. 상수 시간 비교, 로그인 후 주소창에서 토큰 제거 |
| DNS rebinding | `Host` 헤더가 루프백 리스너가 아니면 다른 처리 전에 `421` |
| 대상이 정한 문자열(타이틀, 헤더) | `html/template`의 문맥별 이스케이프. CSP `default-src 'none'`으로 인라인 스크립트·스타일 금지. 차트도 서버에서 SVG로 그려 외부 코드 없음 |
| CSRF | 모든 엔드포인트가 읽기 전용 `GET` |
| 느린 클라이언트 | 읽기·쓰기·유휴 타임아웃으로 slowloris 차단 |
| 디스크의 토큰 탈취 | 토큰 파일은 `0600`, 원자적으로 기록. 다른 사용자가 읽을 수 있으면 실행 거부 |

## Burp Suite 확장

```bash
make burp   # burp/build/libs/mangwon-burp.jar  (Java 17 이상)
```

Burp에서 **Extensions → Installed → Add → Java**로 jar를 추가하고, **mangwon** 탭에서 `mangwon serve` 주소와 `mangwon.db.token`의 토큰을 입력하세요.

| 버튼 | 동작 | 에디션 |
|---|---|---|
| **Apply scope & pin hosts** | 최신 스냅샷의 검증된 웹 대상을 Burp 스코프에 넣고, 호스트명을 mangwon이 실제로 접속한 IP로 고정합니다. 사용자가 원래 갖고 있던 DNS 재정의는 유지하고 병합합니다 | Community·Pro |
| **Send to Repeater** | 요청을 준비만 합니다. *Send*를 누르기 전에는 아무것도 보내지 않습니다 | Community·Pro |
| **Start active audit** | 명시적 확인 후, 선택한 스코프 안 대상에 Burp 스캔을 시작합니다 | Pro 전용 |

안전장치도 있습니다.
- 서버 주소는 루프백만 허용하고 모든 프록시를 우회해서, 토큰이 이 PC를 벗어나지 않습니다.
- Swing은 `<html>`로 시작하는 라벨을 HTML로 렌더링합니다. 그래서 표 셀에서 이 기능을 꺼서, 악의적인 페이지 타이틀이 Burp로 외부 콘텐츠를 불러와 테스터를 노출시키지 못하게 했습니다.
- 호스트명 고정은 문서화되지 않은 Burp 프로젝트 설정 JSON으로만 할 수 있어서, 가져온 뒤 다시 내보내 실제로 적용됐는지 확인하고, 적용되지 않았으면 알려줍니다.

## 아키텍처

```mermaid
flowchart TB
    subgraph passive["수동 수집 · 대상에 요청 없음"]
        CT[crt.sh] --> FAN((fan-in))
        SF[subfinder] --> FAN
    end
    FAN --> G1{"호스트 게이트<br/>scope.Authorize"}
    G1 -- 범위 밖 --> REC1["기록만"]
    G1 -- "scope.Target" --> DNS["DNS 풀<br/>miekg/dns"]
    DNS --> G2{"IP 게이트<br/>AuthorizeResolved"}
    G2 -- "사설·제외 IP" --> REC2["DNS만"]
    G2 -- "scope.ResolvedTarget" --> WEB["HTTP 풀<br/>net/http · IP 고정<br/>Dialer.Control"]
    WEB --> DB[("SQLite<br/>스냅샷")]
    REC1 --> DB
    REC2 --> DB
    DB --> DIFF["정상 기준선과 diff"]
    DIFF --> OUT["CLI · Markdown · JSON"]
    DB --> SRV["mangwon serve<br/>대시보드 + API"]
    BURP["Burp 확장"] -- "Bearer 토큰 · 루프백" --> SRV
```

단계들은 채널로 연결되어 동시에 돌아갑니다. subfinder가 아직 수집 중일 때도 crt.sh에서 나온 이름은 이미 DNS 조회를 시작합니다. 능동 단계마다 제네릭 워커 풀에서 동시성과 초당 요청 수를 따로 제한합니다. 단계 오류는 `errgroup`으로 전체 실행을 취소하고, 수동 소스 실패는 기록만 하고 계속 진행합니다.

<details>
<summary><b>이름 하나가 스코프 게이트를 지나는 과정</b></summary>

```mermaid
sequenceDiagram
    autonumber
    participant C as 수집기
    participant S as scope
    participant R as DNS 리졸버
    participant W as HTTP 프로버
    participant K as 소켓 (connect)
    C->>S: "api.example.com" (문자열)
    S-->>R: scope.Target (스코프 안일 때만)
    R->>R: A/AAAA 조회, CNAME 체인 위 레코드만 채택
    R->>S: 주소
    S-->>W: scope.ResolvedTarget (모든 주소가 허용될 때만)
    W->>K: 승인된 IP로 접속 (Host와 SNI는 원래 이름)
    K->>S: Dialer.Control → AllowDial(소켓 주소)
    S-->>K: 허용, 또는 패킷이 나가기 전에 거부
```

</details>

<details>
<summary><b>데이터 모델</b></summary>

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

**자산(asset)**은 스냅샷이 바뀌어도 유지되는 정체성이고, **관찰(observation)**은 특정 스냅샷이 본 상태입니다. diff는 관찰끼리 비교합니다. 수집기 실행 중 하나라도 오류를 기록하면 그 스냅샷은 *소스 장애(degraded)*입니다. 이 값은 저장하지 않고 SQL로 계산하므로 실제 기록과 어긋날 수 없습니다.

</details>

<details>
<summary><b>저장소 구조</b></summary>

```text
cmd/mangwon/            진입점
internal/
  scope/                scope.yaml, 호스트·IP 게이트, AllowDial
  collector/            Collector 인터페이스와 fan-in 실행기
    crtsh/  subfinder/
  probe/                Resolver·HTTPProber 인터페이스
    resolver/           miekg/dns 기반 DNS
    web/                net/http 기반 HTTP (IP 고정, Dialer.Control)
  pool/                 제네릭 속도 제한 워커 풀
  pipeline/             단계 연결 (errgroup)
  store/  store/sqlite/ 저장소, 내장 마이그레이션
  diff/  report/        변화 감지, Markdown·JSON 출력
  server/               대시보드와 API (템플릿, 정적 파일, SVG 차트, 다국어)
  burp/                 Burp 내보내기: 스코프 규칙과 호스트명 고정
  demo/                 가상 예제 데이터
  cli/                  cobra 명령
burp/                   Burp Suite 확장 (Java, Montoya API, Gradle)
```

</details>

<details>
<summary><b>알아둘 만한 설계 결정</b></summary>

- **가치가 있는 곳은 라이브러리, 스코프 안전이 걸린 곳은 직접 구현.** subfinder(수십 개 소스 연동과 유지보수)와 wappalyzergo(지문 데이터베이스)는 라이브러리로 씁니다. HTTP와 DNS 단계는 처음에 projectdiscovery의 httpx·dnsx로 만들었습니다. 하지만 httpx로 요청을 IP에 고정하려면 내부 다이얼러의 문서화되지 않은 context 키에 의존해야 했고, 스코프를 그 라이브러리의 allow/deny 형식으로 변환해야 했습니다. dnsx 호출은 취소할 수도 없었습니다. 그래서 두 단계를 `net/http`와 `miekg/dns`로 다시 작성했고, 마지막 스코프 검사를 소켓 수준까지 내렸습니다.
- **diff는 거짓 경보를 내면 안 됩니다.** 실패한 소스만 보고했던 삭제는 *오탐 가능*으로 표시하고 `--fail-on-change`에서 제외합니다. 소스 장애 스냅샷은 기준선에서 건너뜁니다.
- **실패하면 막습니다(fail closed).** 해석된 주소 중 하나라도 거부 대상이면 그 호스트는 아예 확인하지 않습니다. 고정 주소가 없는 요청은 실패하고, 모르는 스코프 키는 오류입니다.

</details>

## 보안 모델

| 계층 | 방식 | 막는 것 |
|---|---|---|
| 타입 | 능동 단계는 필드가 비공개인 `scope.Target` / `scope.ResolvedTarget`만 받아서, 게이트를 거치지 않고는 만들 수 없음 | 스코프 검사를 빠뜨린 코드 경로 (컴파일 오류) |
| 호스트 게이트 | 도메인 접미사 일치와 정확·와일드카드 제외 | `scope.yaml` 밖 이름 확인 |
| IP 게이트 | 제외·비공개 주소는 명시하지 않으면 거부, `strict_ip` 모드, 거부 주소가 하나라도 있으면 차단 | 내부망, 클라우드 메타데이터(`169.254.169.254`) |
| DNS | 질의한 이름의 CNAME 체인에 속한 레코드만 채택 | 엉뚱하거나 오염된 응답이 대상 주소가 되는 것 |
| IP 고정 | HTTP는 승인된 IP로 직접 접속, HTTP 단계에서 DNS 조회 없음 | 다른 주소로의 재해석 |
| 소켓 검사 | `net.Dialer.Control`이 접속할 주소에 IP 게이트 적용 | DNS rebinding, IP 고정 버그 |
| HTTP 클라이언트 | 리다이렉트 미추적, 프록시(`HTTP(S)_PROXY` 포함) 비활성화 | 리다이렉트나 프록시를 통한 스코프 이탈 |
| 출력 | Markdown 이스케이프, `html/template`, 터미널의 `strconv.Quote`, Burp의 Swing `html.disable` | 악의적 타이틀의 링크·HTML·터미널 이스케이프 주입 |

## 테스트

```bash
make test    # 오프라인 단위·통합 테스트
make race    # race detector 포함 (CI)
make live    # 선택: 실제 crt.sh, subfinder 소스, 공개 DNS, example.com
make burp    # Burp 확장: JUnit 테스트와 jar
```

| 방식 | 예 |
|---|---|
| 속성 테스트 | 무작위 이름과 DNS 응답을 실제 파이프라인에 넣고, 리졸버와 프로버가 받은 모든 입력이 게이트를 통과한 것인지 확인. 검사가 실제로 수행되는지 확인하는 가드 포함 |
| 프로토콜 수준 가짜 서버 | UDP·TCP 로컬 DNS 서버(CNAME 체인, 엉뚱한 레코드, NXDOMAIN, SERVFAIL, 잘린 응답), IP 고정·SNI·리다이렉트·소켓 검사용 `httptest` 서버 |
| 뮤테이션 확인 | `Dialer.Control`, 환경 변수 프록시, CNAME 필터, Host 검사, Markdown 이스케이프를 각각 끄면 해당 테스트가 실제로 실패 |
| 계약 테스트 | Java 확장이 실제 `mangwon serve` 응답을 저장한 픽스처를 파싱 |
| Golden 파일 | Markdown 리포트를 `testdata/`의 검토된 파일과 비교 |
| 번역 누락 검사 | 템플릿과 라벨을 만드는 Go 코드의 모든 화면 문구에 한국어 번역이 있고, 서식 지정자가 맞는지 확인 |
| 종단 간 | CLI 테스트가 가짜 인터넷 위에서 실제 명령을 실행. 소스 장애 후 복구 시나리오 포함 |

## 로드맵

- [ ] 포트 스캔 단계([naabu](https://github.com/projectdiscovery/naabu)): `scope.ResolvedTarget`을 받는 단계로 추가, `cidrs` 대역 직접 스캔
- [ ] 취약점 스캔 단계([nuclei](https://github.com/projectdiscovery/nuclei))
- [ ] 서브도메인 탈취 후보 탐지 (dangling CNAME)
- [ ] CDN/WAF 태깅, Slack·웹훅 알림
- [ ] 대시보드에서 스캔 실행 (CSRF 방어와 실행 조율 필요)

## 알려진 한계

- 바이너리 크기가 약 38MB입니다. 대부분 subfinder가 가져오는 projectdiscovery 의존성입니다.
- GitHub은 맨 URL 텍스트를 자동으로 링크로 만듭니다. 리포트는 `[라벨](url)` 형태의 위장 링크는 막지만, 타이틀 안의 맨 URL이 클릭 가능해지는 것까지는 막지 못합니다.
- Burp 확장은 단위 테스트와 동적 프록시로 만든 가짜 Montoya API로 검증했습니다. Burp GUI에 실제로 로드하는 테스트는 자동화하지 못했습니다.

## 기여하기

이슈와 PR을 환영합니다. 개발 환경, 테스트 방법, 그리고 가장 중요한 규칙은 [CONTRIBUTING.md](CONTRIBUTING.md)에 있습니다. **새 능동 단계는 반드시 문자열이 아니라 `scope.Target`이나 `scope.ResolvedTarget`을 받아야 합니다.**

## 보안 문제 제보

취약점은 공개 이슈가 아니라 비공개로 제보해 주세요. [SECURITY.md](SECURITY.md)를 참고하세요.

## 라이선스

[MIT](LICENSE). mangwon은 ProjectDiscovery의 [subfinder](https://github.com/projectdiscovery/subfinder)와 [wappalyzergo](https://github.com/projectdiscovery/wappalyzergo), [miekg/dns](https://github.com/miekg/dns), [modernc.org/sqlite](https://gitlab.com/cznic/sqlite), [cobra](https://github.com/spf13/cobra), Burp Suite [Montoya API](https://github.com/PortSwigger/burp-extensions-montoya-api)를 사용합니다.
