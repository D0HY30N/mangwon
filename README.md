<p align="center">
  <b>한국어</b> &nbsp;|&nbsp; <a href="README.en.md"><b>English README →</b></a>
</p>

<p align="center">
  <img src="docs/logo.svg" alt="mangwon" width="96" height="96">
</p>

<h1 align="center">mangwon (망원)</h1>

<p align="center">
  <b>외부 공격 표면을 수집하고, 스코프 안에서만 확인하고, 변화를 추적하는 Go 도구</b>
</p>

<p align="center">
  <a href="https://github.com/D0HY30N/mangwon/actions/workflows/ci.yml"><img src="https://github.com/D0HY30N/mangwon/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/github/go-mod/go-version/D0HY30N/mangwon?logo=go&label=go" alt="Go version">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license">
  <img src="https://img.shields.io/badge/platforms-linux%20%7C%20macOS%20%7C%20windows-informational" alt="Platforms">
  <img src="https://img.shields.io/badge/Burp%20Suite-Montoya%20extension-orange" alt="Burp Suite extension">
</p>

<p align="center">
  <a href="#빠른-시작">빠른 시작</a> &nbsp;·&nbsp;
  <a href="#스크린샷">스크린샷</a> &nbsp;·&nbsp;
  <a href="#설치">설치</a> &nbsp;·&nbsp;
  <a href="#cli-사용법">CLI</a> &nbsp;·&nbsp;
  <a href="#scopeyaml">scope.yaml</a> &nbsp;·&nbsp;
  <a href="#대시보드와-api">대시보드</a> &nbsp;·&nbsp;
  <a href="#burp-suite-확장">Burp 확장</a> &nbsp;·&nbsp;
  <a href="#구조">구조</a> &nbsp;·&nbsp;
  <a href="#보안-설계">보안 설계</a>
</p>

<p align="center">
  <img src="docs/screenshots/scope-ko.png" alt="mangwon 대시보드 스코프 화면">
</p>

## 소개

mangwon(망원, 望遠)은 세 단계로 동작합니다.

1. **수집**: 인증서 투명성 로그(crt.sh)와 subfinder에서 호스트명을 모읍니다. 이 단계는 대상 서버에 요청을 보내지 않습니다.
2. **확인**: `scope.yaml`에 들어 있는 이름만 DNS와 HTTP로 확인합니다. 스코프 밖 이름은 기록만 합니다.
3. **비교**: 결과를 스냅샷으로 저장하고 직전 스캔과 비교합니다. 새로 생긴 서비스, 사라진 호스트, 403에서 200으로 바뀐 관리자 페이지, 공개 DNS에 등록된 내부 주소 같은 변화가 여기서 드러납니다.

요청을 보내는 단계는 스코프 게이트 두 개를 통과한 대상만 받습니다. HTTP 요청은 게이트가 승인한 IP로만 나가고, 접속 직전에 소켓 주소를 한 번 더 검사합니다.

> [!WARNING]
> 본인 소유이거나 서면으로 테스트 허가를 받은 자산에만 사용하세요. 허가 없는 스캔은 불법일 수 있습니다.
> mangwon은 `scope.yaml`에 `authorized: true`가 없으면 실행되지 않고, 스코프 밖으로는 능동 요청을 보내지 않습니다.

## 기능

- **스코프 강제**: 요청을 보내는 코드는 `scope.Target`, `scope.ResolvedTarget` 타입만 받기 때문에 스코프 검사를 빠뜨리면 컴파일되지 않습니다. HTTP 요청은 승인된 IP로 고정하고, 리다이렉트와 프록시는 쓰지 않습니다.
- **수동 수집**: crt.sh와 [subfinder](https://github.com/projectdiscovery/subfinder)를 씁니다. subfinder는 Go 라이브러리로 내장했고 도메인당 시간 제한을 둡니다.
- **DNS·HTTP 확인**: [miekg/dns](https://github.com/miekg/dns) 기반 리졸버와 `net/http` 기반 프로버를 직접 구현했습니다. 기술스택은 [wappalyzergo](https://github.com/projectdiscovery/wappalyzergo)로 식별하고, EUC-KR 타이틀과 TLS 1.0 서버도 처리합니다.
- **스냅샷 비교**: SQLite에 저장하고([순수 Go 드라이버](https://gitlab.com/cznic/sqlite)라 cgo가 필요 없습니다) 추가·삭제·변경을 구분합니다. IP 순환이나 본문 길이 변화는 무시합니다.
- **소스 장애 구분**: 수동 소스가 실패한 스냅샷은 `degraded`로 표시해 기준선에서 빼고, 그 때문에 사라진 자산은 "오탐 가능"으로 따로 보여줍니다.
- **로컬 대시보드**: `mangwon serve`로 읽기 전용 대시보드와 JSON API를 띄웁니다. 한국어·영어, 라이트·다크 모드를 지원합니다.
- **Burp Suite 확장**: 검증된 대상을 Burp 스코프에 넣고 호스트명을 mangwon이 확인한 IP로 고정합니다. Community와 Professional 모두에서 동작합니다.
- **자동화**: Markdown·JSON 리포트를 만들고, `--fail-on-change` 종료 코드로 cron이나 CI에 연결할 수 있습니다.

## 빠른 시작

**데모 데이터로 대시보드 보기.** `example.com`과 문서용 IP 대역으로 만든 가상 데이터라 실제로는 아무것도 스캔하지 않습니다.

```bash
go install github.com/D0HY30N/mangwon/cmd/mangwon@latest

# mangwon-demo.db 생성
mangwon demo

# 출력된 URL을 브라우저로 엽니다
mangwon serve --db mangwon-demo.db
```

**내 자산 스캔하기.** 스코프 파일을 만들고 `scan`을 실행합니다.

```bash
curl -fsSLO https://raw.githubusercontent.com/D0HY30N/mangwon/main/scope.example.yaml
mv scope.example.yaml scope.yaml

# 도메인을 적고 authorized: true로 바꿉니다
$EDITOR scope.yaml

mangwon scan -s scope.yaml --out reports/
mangwon serve        # http://127.0.0.1:7878
```

**변화 확인하기.** 다음 스캔부터는 직전 결과와 비교합니다.

```bash
# 변화가 있으면 종료 코드 3
mangwon scan -s scope.yaml --fail-on-change

mangwon diff --scope example
```

## 스크린샷

**스냅샷 비교**: 직전 정상 스캔과 비교해서 추가·삭제·변경된 자산을 보여줍니다.

<img src="docs/screenshots/snapshot-ko.png" alt="스냅샷 비교 화면">

**CLI**: 같은 비교 결과를 터미널에서도 볼 수 있습니다.

<p align="center"><img src="docs/screenshots/cli.png" alt="터미널에서 실행한 mangwon snapshots, diff" width="760"></p>

<details>
<summary><b>화면 더 보기</b>: 전체 개요, 자산 이력, 다크 모드</summary>
<br>

**전체 스코프 개요**

<img src="docs/screenshots/overview.png" alt="전체 스코프 개요">

**자산 이력**

<img src="docs/screenshots/asset.png" alt="자산 이력 타임라인">

**다크 모드**

<img src="docs/screenshots/scope-dark.png" alt="다크 모드">

</details>

<sub>스크린샷은 모두 `mangwon demo` 데이터입니다.</sub>

## 설치

Go 1.26 이상이 있으면 바로 설치할 수 있습니다.

```bash
go install github.com/D0HY30N/mangwon/cmd/mangwon@latest
```

소스에서 빌드할 때:

```bash
git clone https://github.com/D0HY30N/mangwon && cd mangwon
make build      # ./bin/mangwon
make cross      # dist/mangwon-{linux,darwin,windows}-{amd64,arm64}
make burp       # burp/build/libs/mangwon-burp.jar (Java 17 이상)
```

푸시할 때마다 CI가 바이너리와 확장 jar를 빌드 산출물로 올립니다.

## CLI 사용법

```text
mangwon [전역 옵션] <명령> [옵션]
```

| 명령 | 하는 일 |
|---|---|
| [`scan`](#mangwon-scan) | 수집, 확인, 스냅샷 저장, 변화 요약 |
| [`diff`](#mangwon-diff) | 스냅샷을 기준선이나 다른 스냅샷과 비교 |
| [`report`](#mangwon-report) | 스냅샷을 Markdown이나 JSON으로 출력 |
| [`snapshots`](#mangwon-snapshots) | 저장된 스냅샷 목록 |
| [`serve`](#mangwon-serve) | 대시보드와 API 실행 |
| [`demo`](#mangwon-demo) | 체험용 가상 데이터베이스 생성 |
| `version` | 버전 출력 |

| 전역 옵션 | 기본값 | 설명 |
|---|---|---|
| `--db` | `mangwon.db` | SQLite 데이터베이스 파일 |
| `--log-level` | `info` | `debug`, `info`, `warn`, `error` |
| `--log-format` | `text` | `text` 또는 `json`. 로그는 stderr, 결과는 stdout으로 나갑니다 |

종료 코드는 `0` 성공, `1` 오류, `3` 변화 있음(`--fail-on-change`), `130` 중단입니다. 중단된 스캔은 `failed`로 남고 기준선으로 쓰이지 않습니다.

### `mangwon scan`

```bash
mangwon scan -s scope.yaml [옵션]
```

스캔이 끝나면 찾은 이름 수(스코프 안·밖), 해석되거나 응답한 수, 실패한 소스, 기준선 대비 변화를 출력합니다.

<details>
<summary><b>옵션</b></summary>
<br>

| 옵션 | 기본값 | 설명 |
|---|---|---|
| `-s, --scope` | 필수 | 스코프 파일 |
| `--out` | | `<scope>-<snapshot>.md`, `.json` 리포트를 이 디렉터리에도 저장 (권한 0600) |
| `--fail-on-change` | `false` | 확정된 변화가 있으면 종료 코드 3. 오탐 가능 삭제는 세지 않습니다 |
| `--ignore-ip-changes` | `false` | A/AAAA 변화를 무시 (CDN처럼 IP가 자주 바뀌는 경우). CNAME 변화는 항상 보고합니다 |
| `--no-crtsh`, `--no-subfinder` | `false` | 해당 수동 소스를 끔 |
| `--provider-config` | subfinder 기본값 | subfinder API 키 파일 |
| `--subfinder-time` | `10m` | 도메인당 subfinder 시간 제한 |
| `--resolvers` | Cloudflare, Google, Quad9 | DNS 리졸버 (`IP` 또는 `IP:port`) |
| `--dns-workers`, `--dns-rate` | `50`, `100` | DNS 동시 조회 수, 초당 조회 수 |
| `--http-workers`, `--http-rate` | `20`, `20` | HTTP 동시 요청 수, 초당 호스트 수 |
| `--http-ports` | `https:443,http:80` | 호스트마다 확인할 `scheme:port` |
| `--http-timeout` | `10s` | 요청당 HTTP 타임아웃 |

</details>

### `mangwon diff`

```bash
mangwon diff --scope NAME            # 최신 스냅샷과 기준선 비교
mangwon diff --head 7 --base 3       # 두 스냅샷을 직접 지정
mangwon diff --scope NAME --json | jq '.added[].value'
```

비교하는 항목은 스코프 포함 여부, 확인 상태, DNS 레코드, URL별 상태 코드·`Location`·타이틀·Server 헤더·기술스택입니다. 본문 길이와 실제 접속 IP는 자주 바뀌어서 비교하지 않습니다.

<details>
<summary><b>옵션</b></summary>
<br>

| 옵션 | 설명 |
|---|---|
| `--scope` | 스코프 이름. 가장 최근에 완료된 스냅샷을 비교 대상으로 씁니다 |
| `--head`, `--base` | 스냅샷 ID. `--base`를 생략하면 모든 소스가 정상이었던 직전 스냅샷을 씁니다 |
| `--json` | 결과를 JSON으로 출력 |
| `--ignore-ip-changes` | A/AAAA 변화 무시 |

</details>

### `mangwon report`

```bash
mangwon report --scope NAME > report.md
mangwon report --snapshot 7 -f json -o report.json
```

페이지 타이틀이나 헤더처럼 스캔 대상이 정하는 값은 Markdown에서 이스케이프합니다. 타이틀에 링크나 HTML을 넣어도 리포트에 그대로 반영되지 않습니다. 긴 목록은 잘라서 보여주고 JSON에는 모두 남깁니다.

<details>
<summary><b>옵션</b></summary>
<br>

| 옵션 | 설명 |
|---|---|
| `--scope`, `--snapshot` | 출력할 스냅샷 (스코프의 최신 완료 스냅샷 또는 ID) |
| `-f, --format` | `md`(기본) 또는 `json` |
| `-o, --output` | 파일로 저장 |

</details>

### `mangwon snapshots`

```bash
mangwon snapshots --scope NAME [--limit 20]
```

스냅샷마다 상태와 `SOURCES`를 보여줍니다. 수동 소스가 하나라도 실패했으면 `degraded`입니다.

### `mangwon serve`

```bash
mangwon serve [--listen 127.0.0.1:7878] [--token-file mangwon.db.token] [--rotate-token]
```

대시보드와 API를 띄웁니다. 루프백 주소가 아니면 실행하지 않습니다. 자세한 내용은 [대시보드와 API](#대시보드와-api)에 있습니다.

### `mangwon demo`

```bash
mangwon demo [--db mangwon-demo.db]
```

새 데이터베이스에 2주 동안의 가상 스캔 8회를 기록합니다. staging과 Jenkins가 새로 나타나고, Grafana 버전이 올라가고, 관리자 콘솔이 403에서 200으로 바뀌고, 내부 이름이 공개 DNS에 등록되고, crt.sh가 한 번 실패하는 흐름입니다. 이미 있는 파일에는 쓰지 않습니다.

### cron 예시

매일 06:00에 스캔하고, 변화가 있을 때(종료 코드 3)만 diff를 메일로 보냅니다.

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
authorized: true          # 직접 true로 바꿔야 실행됩니다
domains: [example.com]    # 하위 도메인을 모두 포함합니다
cidrs: [192.0.2.0/24]     # 허가받은 대역. 사설 대역도 여기 적으면 허용됩니다
exclude:                  # 제외 규칙이 항상 우선입니다
  - legacy.example.com    # 이 이름만 제외
  - "*.corp.example.com"  # corp.example.com 아래 전부 제외 (corp.example.com 자체는 포함)
  - 192.0.2.5             # IP나 CIDR
strict_ip: false          # true면 해석된 IP가 모두 cidrs 안에 있을 때만 확인
```

- 정의되지 않은 키는 오류로 처리합니다. `exlude:` 같은 오타가 있으면 조용히 넘어가지 않고 멈춥니다.
- `strict_ip: false`여도 루프백, 사설 대역, 링크로컬(`169.254.169.254` 포함), CGNAT, 멀티캐스트 주소는 `cidrs`에 적지 않으면 확인하지 않습니다. 공개 도메인이 이런 주소로 해석될 때 요청을 보내면 스캐너가 자기 쪽 내부망에 접속하게 되기 때문입니다.
- 주석이 달린 예시는 [`scope.example.yaml`](scope.example.yaml)에 있습니다.

subfinder 소스 중 상당수는 API 키가 있어야 결과를 줍니다. 키가 없는 소스는 건너뜁니다. subfinder 형식의 [`provider-config.yaml`](https://github.com/projectdiscovery/subfinder#post-installation-instructions)을 만들어 `--provider-config`로 넘기면 됩니다. 이 파일은 `.gitignore`에 들어 있습니다.

## 대시보드와 API

```bash
mangwon serve
# Dashboard: http://127.0.0.1:7878/?token=…
# API token for the Burp extension is in mangwon.db.token
```

출력된 URL을 한 번 열면 브라우저 로그인이 끝납니다. 전체 스코프 개요, 스코프별 지표와 추이, 우선 확인 목록, 스냅샷 비교, 자산별 이력을 볼 수 있습니다. 언어는 브라우저 설정을 따르고, 상단의 `EN | 한국어`로 바꿀 수 있습니다. 호스트명이나 타이틀 같은 데이터는 번역하지 않습니다.

| 엔드포인트 | 반환 |
|---|---|
| `GET /api/v1/scopes` | 스코프 목록과 최신 완료 스냅샷 수치 |
| `GET /api/v1/scopes/{name}/snapshots` | 스냅샷 목록 |
| `GET /api/v1/snapshots/{id}` | 스냅샷 전체 (`report -f json`과 같은 형식) |
| `GET /api/v1/snapshots/{id}/diff?base=` | 기준선과의 비교 결과 |
| `GET /api/v1/scopes/{name}/burp` | 검증된 웹 대상, Burp 스코프 규칙, 호스트명 고정 정보 |

```bash
curl -s -H "Authorization: Bearer $(cat mangwon.db.token)" http://127.0.0.1:7878/api/v1/scopes | jq
```

대시보드에는 특정 조직의 공격 표면 정보가 모여 있어서, 다음과 같이 보호합니다.

<details>
<summary><b>대시보드 보호 방식</b></summary>
<br>

| 위협 | 대응 |
|---|---|
| 네트워크에서 접속 | 루프백 주소에만 바인딩합니다. `--listen :7878`처럼 모든 인터페이스를 여는 설정은 거부합니다 |
| 같은 PC의 다른 프로그램, 웹페이지 | 256비트 토큰으로 인증합니다. API는 `Authorization: Bearer`, 브라우저는 `HttpOnly; SameSite=Strict` 쿠키를 씁니다. 토큰은 상수 시간으로 비교하고, 로그인 뒤 주소창에서 지웁니다 |
| DNS rebinding | `Host` 헤더가 루프백 리스너 주소가 아니면 421로 거절합니다 |
| 대상이 정한 문자열 | `html/template`으로 이스케이프하고, CSP로 인라인 스크립트와 스타일을 막습니다. 차트는 서버에서 SVG로 그려서 외부 스크립트를 쓰지 않습니다 |
| CSRF | 모든 엔드포인트가 읽기 전용 GET입니다 |
| 느린 클라이언트 | 읽기·쓰기·유휴 타임아웃을 둡니다 |
| 토큰 파일 | 권한 0600으로 저장하고, 다른 사용자가 읽을 수 있으면 실행하지 않습니다 |

</details>

## Burp Suite 확장

```bash
make burp   # burp/build/libs/mangwon-burp.jar (Java 17 이상)
```

Burp의 **Extensions → Installed → Add → Java**에서 jar를 추가한 뒤, **mangwon** 탭에 `mangwon serve` 주소와 `mangwon.db.token` 파일의 토큰을 입력합니다.

| 버튼 | 동작 | 에디션 |
|---|---|---|
| Apply scope & pin hosts | 최신 스냅샷의 검증된 웹 대상을 Burp 스코프에 추가하고, 호스트명을 mangwon이 접속했던 IP로 고정합니다. 기존 DNS 재정의 설정은 유지합니다 | Community, Pro |
| Send to Repeater | Repeater에 요청을 준비만 합니다. Send를 누르기 전에는 아무것도 보내지 않습니다 | Community, Pro |
| Start active audit | 확인 창을 거친 뒤 선택한 대상에 Burp 스캔을 시작합니다. Burp 스코프 밖 대상은 건너뜁니다 | Pro |

- 서버 주소는 루프백만 받고 프록시를 거치지 않아서 토큰이 다른 곳으로 나가지 않습니다.
- Swing 라벨은 `<html>`로 시작하는 문자열을 HTML로 그립니다. 표에서는 이 기능을 꺼서, 페이지 타이틀에 넣은 외부 이미지 같은 것이 Burp에서 불려 오지 않게 했습니다.
- 호스트명 고정은 Burp 프로젝트 설정 JSON으로만 할 수 있는데 형식이 공개되어 있지 않습니다. 그래서 설정을 넣은 뒤 다시 읽어서 적용 여부를 확인하고, 실패하면 알려줍니다.

## 구조

```mermaid
flowchart TB
    subgraph passive["수동 수집 (대상에 요청 없음)"]
        CT[crt.sh] --> FAN((fan-in))
        SF[subfinder] --> FAN
    end
    FAN --> G1{"호스트 게이트<br/>scope.Authorize"}
    G1 -- 스코프 밖 --> REC1["기록만"]
    G1 -- "scope.Target" --> DNS["DNS 워커 풀<br/>miekg/dns"]
    DNS --> G2{"IP 게이트<br/>AuthorizeResolved"}
    G2 -- "사설·제외 IP" --> REC2["DNS 결과만 기록"]
    G2 -- "scope.ResolvedTarget" --> WEB["HTTP 워커 풀<br/>net/http, IP 고정<br/>Dialer.Control"]
    WEB --> DB[("SQLite<br/>스냅샷")]
    REC1 --> DB
    REC2 --> DB
    DB --> DIFF["정상 기준선과 비교"]
    DIFF --> OUT["CLI · Markdown · JSON"]
    DB --> SRV["mangwon serve<br/>대시보드 + API"]
    BURP["Burp 확장"] -- "Bearer 토큰, 루프백" --> SRV
```

각 단계는 채널로 연결되어 동시에 돌아갑니다. subfinder가 수집하는 동안에도 crt.sh에서 먼저 나온 이름은 DNS 조회를 시작합니다. DNS와 HTTP 단계는 같은 제네릭 워커 풀을 쓰고, 동시 요청 수와 초당 요청 수를 따로 제한합니다. 단계에서 오류가 나면 `errgroup`으로 전체를 멈추고, 수동 소스 하나가 실패한 경우에는 기록만 하고 계속 진행합니다.

<details>
<summary><b>이름 하나가 처리되는 순서</b></summary>

```mermaid
sequenceDiagram
    autonumber
    participant C as 수집기
    participant S as scope
    participant R as DNS 리졸버
    participant W as HTTP 프로버
    participant K as 소켓
    C->>S: "api.example.com" (문자열)
    S-->>R: scope.Target (스코프 안일 때만)
    R->>R: A/AAAA 조회, CNAME 체인에 속한 레코드만 사용
    R->>S: IP 목록
    S-->>W: scope.ResolvedTarget (모든 IP가 허용될 때만)
    W->>K: 승인된 IP로 접속 (Host, SNI는 원래 이름)
    K->>S: Dialer.Control → AllowDial(접속할 주소)
    S-->>K: 허용하거나, 패킷이 나가기 전에 거부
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

자산(asset)은 스냅샷이 바뀌어도 그대로 유지되는 식별자이고, 관찰(observation)은 특정 스냅샷에서 본 상태입니다. 비교는 관찰끼리 합니다. 스냅샷의 `degraded` 여부는 따로 저장하지 않고 수집기 실행 기록에서 SQL로 계산합니다.

</details>

<details>
<summary><b>디렉터리 구조</b></summary>

```text
cmd/mangwon/            진입점
internal/
  scope/                scope.yaml, 호스트·IP 게이트, AllowDial
  collector/            Collector 인터페이스와 fan-in
    crtsh/  subfinder/
  probe/                Resolver, HTTPProber 인터페이스
    resolver/           miekg/dns 기반 DNS
    web/                net/http 기반 HTTP (IP 고정, Dialer.Control)
  pool/                 제네릭 워커 풀과 속도 제한
  pipeline/             단계 연결 (errgroup)
  store/  store/sqlite/ 저장소와 마이그레이션
  diff/  report/        변화 비교, Markdown·JSON 출력
  server/               대시보드와 API (템플릿, SVG 차트, 다국어)
  burp/                 Burp 내보내기 (스코프 규칙, 호스트명 고정)
  demo/                 데모 데이터
  cli/                  cobra 명령
burp/                   Burp Suite 확장 (Java, Montoya API, Gradle)
```

</details>

<details>
<summary><b>설계하면서 내린 결정</b></summary>

- subfinder(여러 수집 소스의 연동과 유지보수)와 wappalyzergo(기술 식별 데이터베이스)는 라이브러리로 씁니다. 반면 DNS와 HTTP는 직접 구현했습니다. 처음에는 projectdiscovery의 dnsx와 httpx를 썼는데, httpx에서 요청을 특정 IP로 고정하려면 내부 다이얼러의 문서화되지 않은 context 키에 기대야 했고, 스코프 규칙을 그 라이브러리의 allow/deny 형식으로 바꿔야 했습니다. dnsx는 호출을 취소할 수 없었습니다. 그래서 두 단계를 `net/http`와 `miekg/dns`로 다시 만들고, 마지막 스코프 검사를 소켓 단계까지 내렸습니다.
- 소스 장애 때문에 생긴 삭제는 `--fail-on-change`에서 세지 않고, 장애가 있었던 스냅샷은 기준선으로 쓰지 않습니다. crt.sh가 한 번 실패했다고 알림이 오면 도구를 믿기 어려워지기 때문입니다.
- 애매하면 막습니다. 해석된 IP 중 하나라도 허용되지 않으면 그 호스트는 확인하지 않고, 고정 IP가 없는 요청은 실패시키고, 모르는 스코프 키는 오류로 처리합니다.

</details>

## 보안 설계

| 단계 | 방법 | 막는 것 |
|---|---|---|
| 타입 | 요청을 보내는 단계는 필드가 비공개인 `scope.Target`, `scope.ResolvedTarget`만 받습니다. 게이트를 거치지 않으면 만들 수 없습니다 | 스코프 검사를 빠뜨린 코드 (컴파일 오류) |
| 호스트 게이트 | 도메인 접미사 비교, 정확한 이름과 와일드카드 제외 | `scope.yaml` 밖 이름 확인 |
| IP 게이트 | 제외·비공개 주소는 명시하지 않으면 거부, `strict_ip`, 하나라도 거부되면 호스트 전체 제외 | 내부망, 클라우드 메타데이터(`169.254.169.254`) |
| DNS | 질의한 이름의 CNAME 체인에 속한 레코드만 사용 | 관련 없는 응답 레코드가 대상 IP로 섞이는 것 |
| IP 고정 | HTTP 단계는 승인된 IP로 바로 접속하고 DNS를 다시 조회하지 않음 | 다른 IP로 재해석 |
| 소켓 검사 | `net.Dialer.Control`에서 접속할 주소에 IP 게이트를 다시 적용 | DNS rebinding, IP 고정 버그 |
| HTTP 클라이언트 | 리다이렉트를 따라가지 않고 프록시(`HTTP(S)_PROXY` 포함)를 쓰지 않음 | 리다이렉트나 프록시로 스코프를 벗어나는 요청 |
| 출력 | Markdown 이스케이프, `html/template`, 터미널의 `strconv.Quote`, Burp의 Swing `html.disable` | 타이틀에 넣은 링크·HTML·터미널 제어 문자 |

## 테스트

```bash
make test    # 네트워크 없이 도는 테스트
make race    # race detector 포함 (CI에서 실행)
make live    # 실제 crt.sh, subfinder 소스, 공개 DNS, example.com에 질의 (선택)
make burp    # Burp 확장 JUnit 테스트와 jar 빌드
```

| 방식 | 내용 |
|---|---|
| 속성 테스트 | 무작위 이름과 DNS 응답을 실제 파이프라인에 넣고, 리졸버와 프로버가 받은 입력이 모두 게이트를 통과한 것인지 확인합니다. 검사가 실제로 일어났는지도 함께 확인합니다 |
| 가짜 서버 | UDP·TCP 로컬 DNS 서버로 CNAME 체인, 관련 없는 레코드, NXDOMAIN, SERVFAIL, 잘린 응답을 재현하고, `httptest` 서버로 IP 고정, SNI, 리다이렉트, 소켓 검사를 확인합니다 |
| 방어 코드 제거 확인 | `Dialer.Control`, 프록시 설정, CNAME 필터, Host 검사, Markdown 이스케이프를 하나씩 꺼서 해당 테스트가 실패하는지 확인했습니다 |
| Go·Java 계약 테스트 | Burp 확장이 실제 `mangwon serve` 응답을 저장한 파일을 파싱합니다 |
| Golden 파일 | Markdown 리포트를 `testdata/`의 기대 결과와 비교합니다 |
| 번역 누락 검사 | 대시보드 문구마다 한국어 번역이 있는지, 서식 지정자 개수가 같은지 확인합니다 |
| 전체 흐름 | 실제 CLI 명령을 가짜 인터넷 위에서 실행합니다. 소스 장애와 복구 시나리오도 포함합니다 |

## 로드맵

- [ ] 포트 스캔 단계 ([naabu](https://github.com/projectdiscovery/naabu)). `scope.ResolvedTarget`을 받고, `cidrs` 대역 스캔도 이 단계에서 지원
- [ ] 취약점 스캔 단계 ([nuclei](https://github.com/projectdiscovery/nuclei))
- [ ] 서브도메인 탈취 후보 탐지 (dangling CNAME)
- [ ] CDN/WAF 표시, Slack·웹훅 알림
- [ ] 대시보드에서 스캔 실행 (CSRF 방어와 동시 실행 제어가 먼저 필요)

## 알려진 한계

- 바이너리가 약 38MB입니다. 대부분 subfinder가 가져오는 projectdiscovery 의존성입니다.
- GitHub은 본문의 URL 텍스트를 자동으로 링크로 만듭니다. 리포트에서 `[라벨](url)` 형태의 링크는 막지만, 타이틀에 들어 있는 URL 텍스트가 링크로 보이는 것은 막지 못합니다.
- Burp 확장은 단위 테스트와 가짜 Montoya API로만 검증했습니다. Burp에 실제로 올려 보는 테스트는 자동화하지 못했습니다.

## 기여

이슈와 PR 모두 환영합니다. 개발 환경과 테스트 방법은 [CONTRIBUTING.md](CONTRIBUTING.md)에 있습니다. 새로 요청을 보내는 단계를 추가할 때는 문자열이 아니라 `scope.Target`이나 `scope.ResolvedTarget`을 받아야 합니다.

## 보안 문제 제보

취약점은 공개 이슈 대신 비공개로 알려 주세요. 방법은 [SECURITY.md](SECURITY.md)에 있습니다.

## 라이선스

[MIT](LICENSE). ProjectDiscovery의 [subfinder](https://github.com/projectdiscovery/subfinder)와 [wappalyzergo](https://github.com/projectdiscovery/wappalyzergo), [miekg/dns](https://github.com/miekg/dns), [modernc.org/sqlite](https://gitlab.com/cznic/sqlite), [cobra](https://github.com/spf13/cobra), Burp Suite [Montoya API](https://github.com/PortSwigger/burp-extensions-montoya-api)를 사용합니다.
