# mangwon (망원) — Attack Surface Management in Go

[![CI](https://github.com/D0HY30N/mangwon/actions/workflows/ci.yml/badge.svg)](https://github.com/D0HY30N/mangwon/actions/workflows/ci.yml)

> A Go CLI that discovers an organization's external hosts from passive sources, probes **only what is in scope**, stores every run as a SQLite snapshot, and reports what changed.

**망원(望遠)**: "멀리 바라본다". 조직의 외부 경계를 멀리서 관찰하고, 무엇이 바뀌었는지 알려준다는 뜻으로 지었습니다.

외부에 노출된 서브도메인과 웹 서비스를 수동 소스(인증서 투명성 로그, subfinder)로 수집하고, `scope.yaml`에 허용된 자산만 능동 확인(DNS, HTTP)한 뒤, 실행마다 스냅샷으로 저장해 **직전 스캔 대비 무엇이 새로 생기고, 사라지고, 바뀌었는지** 알려주는 도구입니다.

> [!WARNING]
> 본인이 소유했거나 **서면으로 테스트 권한을 받은 자산에만** 사용하세요. 권한 없는 스캔은 불법일 수 있습니다.
> `scope.yaml`에 `authorized: true`를 직접 적어야 실행되며, 범위 밖 자산에는 어떤 능동 요청도 보내지 않도록 코드 수준에서 강제합니다.

## 특징

- **스코프 강제 3중 구조**: 타입 시스템 → IP 고정(pinning) → 접속 직전 소켓 주소 검사(`net.Dialer.Control`). [아래 설명](#스코프-강제-3중-구조)
- **수집**: crt.sh 인증서 투명성 로그 + [subfinder](https://github.com/projectdiscovery/subfinder) (바이너리 호출이 아닌 Go 라이브러리로 연동)
- **생존 확인**: [miekg/dns](https://github.com/miekg/dns)로 직접 구현한 DNS 리졸버(A/AAAA/CNAME 체인, 재시도, TCP 대체), 표준 라이브러리 `net/http`로 직접 구현한 HTTP 프로버 + [wappalyzergo](https://github.com/projectdiscovery/wappalyzergo)로 상태코드·타이틀·서버·기술스택 (EUC-KR 등 레거시 인코딩 자동 변환)
- **스냅샷 저장**: 순수 Go SQLite 드라이버([modernc.org/sqlite](https://gitlab.com/cznic/sqlite)), cgo 없이 모든 OS로 크로스컴파일
- **변화 감지**: 신규/삭제/변경 자산, CDN IP 순환 같은 노이즈 제거, 소스 장애로 인한 **거짓 삭제 표시**, 소스가 실패한 스냅샷은 기준선에서 제외
- **출력**: Markdown(사람용), JSON(도구 연동용), `--fail-on-change` 종료 코드(cron·CI용)
- **대시보드**: `mangwon serve`로 띄우는 읽기 전용 로컬 웹 대시보드와 JSON API. [아래 설명](#대시보드-mangwon-serve)
- **Burp Suite 확장**: 검증된 대상을 Burp 스코프에 넣고, 호스트명을 mangwon이 확인한 IP로 고정합니다. Community와 Professional 모두 지원해요. [아래 설명](#burp-suite-확장)

## 동작 방식

```mermaid
flowchart LR
    subgraph passive["수동 수집 (대상에 요청 없음)"]
        C1[crt.sh] --> F((fan-in))
        C2[subfinder] --> F
    end
    F --> G1{호스트 게이트<br/>scope.Authorize}
    G1 -- 범위 밖 --> R1[기록만<br/>skipped_out_of_scope]
    G1 -- scope.Target --> D[DNS pool<br/>miekg/dns · workers + rate limit]
    D --> G2{IP 게이트<br/>AuthorizeResolved}
    G2 -- 금지 IP --> R2[DNS만 기록<br/>skipped_ip_policy]
    G2 -- scope.ResolvedTarget --> H[HTTP pool<br/>net/http · IP pinning + Dialer.Control]
    H --> S[(SQLite<br/>snapshot)]
    R1 --> S
    R2 --> S
    S --> X[diff vs 직전 완료 스냅샷] --> O[Markdown / JSON]
```

모든 단계는 channel로 연결되어 동시에 실행됩니다. crt.sh가 첫 결과를 내놓는 순간부터 DNS 조회가 시작되고, 그동안 subfinder는 계속 수집합니다.

### 스코프 강제 3중 구조

| 단계 | 방법 | 막는 것 |
|---|---|---|
| 1. 타입 | 능동 단계는 `string`이 아니라 `scope.Target` / `scope.ResolvedTarget`만 받음. 필드가 unexported라 `Authorize()`를 거쳐야만 생성 가능 | 범위 검사를 빠뜨린 코드 경로 (컴파일 에러) |
| 2. IP pinning | 직접 만든 `DialContext`가 URL의 호스트명을 무시하고 게이트가 승인한 IP로만 접속. HTTP 단계에서는 DNS 조회 자체가 없음 (Host·SNI는 원래 호스트명) | DNS 재조회로 다른 IP에 접속 |
| 3. 소켓 주소 검사 | `net.Dialer.Control`이 OS가 `connect(2)` 하기 직전의 주소로 `scope.AllowDial()` 실행. 게이트와 **같은 함수** | DNS rebinding, pinning 버그, 사설·메타데이터 IP(169.254.169.254) 접속 |

추가로 리다이렉트는 따라가지 않고(`Location`만 기록), 프록시는 `HTTP(S)_PROXY` 환경 변수까지 포함해 비활성화합니다. 프록시가 대신 이름을 해석하고 접속하면 위 장치가 모두 우회되기 때문입니다.

#### 설계 변경: projectdiscovery httpx·dnsx → 직접 구현

처음에는 HTTP 단계에 projectdiscovery httpx 라이브러리를 썼습니다. 하지만 httpx는 이름을 스스로 다시 해석하기 때문에 IP 고정을 내부 dialer(fastdialer)의 **문서화되지 않은 context 키**에 의존해야 했고, 스코프 규칙을 그 라이브러리의 allow/deny 목록 형식으로 변환(CIDR 빼기 알고리즘 + 두 구현이 일치하는지 확인하는 차등 테스트)해야 했습니다. 실제로 쓰던 기능은 GET 한 번, 타이틀, 헤더뿐이었으므로 표준 라이브러리로 직접 구현했고, 그 결과 변환 계층이 사라지고 검사 지점이 OS 소켓 직전으로 내려갔습니다.

DNS 단계도 같은 이유로 dnsx 대신 miekg/dns로 리졸버에 직접 질의합니다. dnsx 호출은 context를 받지 않아 goroutine으로 감싸 취소를 흉내 내야 했지만, 이제는 `ExchangeContext`로 바로 취소됩니다. 또한 응답 코드를 직접 보므로 NXDOMAIN이면 AAAA 질의를 생략하고, 응답 레코드 중 **질의한 이름에서 시작하는 CNAME 체인에 속한 것만** 받아들여 엉뚱한 이름의 레코드가 대상 IP로 섞여 들어오는 것을 막습니다.

### 데이터 모델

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
```

- **Asset**은 스냅샷이 바뀌어도 유지되는 정체성, **Observation**은 특정 스냅샷에서 본 상태입니다. diff는 Observation끼리 비교합니다.
- **완료된 스냅샷만** diff 기준선이 됩니다. 중단된 스캔이 기준이 되면 도달하지 못한 자산이 전부 "삭제됨"으로 보이기 때문입니다.
- 그중에서도 **모든 수동 소스가 성공한(healthy) 스냅샷**을 우선합니다. 소스가 실패한 스냅샷(degraded)은 결과가 덜 나오므로, 이를 기준으로 삼으면 소스 복구 후 돌아온 자산이 전부 "추가됨"으로 보입니다. degraded 여부는 저장하지 않고 수집기 실행 기록(`collector_runs`)에서 계산합니다.

## 설치

Go 1.26 이상이 필요합니다.

```bash
go install github.com/D0HY30N/mangwon/cmd/mangwon@latest
```

또는 소스에서 빌드합니다.

```bash
git clone https://github.com/D0HY30N/mangwon && cd mangwon && make build   # ./bin/mangwon
```

## 빠른 시작

```bash
cp scope.example.yaml scope.yaml   # scope.yaml은 .gitignore 대상
$EDITOR scope.yaml                 # 도메인·대역 입력 후 authorized: true
mangwon scan -s scope.yaml --out reports/
```

```text
Snapshot #1 (demo) completed in 21s
  discovered 25528: 1 in scope, 25527 out of scope (recorded only)
  resolved 1, web 1, dead 0, refused by IP policy 0
First scan of this scope: no baseline to compare with yet.
Reports: reports/demo-1.md, reports/demo-1.json
```

위 결과는 `example.com`(IANA 예제 도메인)에 `exclude: ["*.example.com"]`을 걸고 실제로 돌린 것입니다. 수동 소스가 찾은 2만 5천여 개의 서브도메인은 **기록만 되고 요청을 하나도 받지 않았으며**, 루트 도메인 하나만 DNS·HTTP 확인을 거쳤습니다.

다음 스캔부터는 변화가 보고됩니다. 아래는 출력 형식을 보여주는 예시입니다.

```bash
mangwon scan -s scope.yaml --fail-on-change   # 변화가 있으면 exit 3
mangwon diff --scope demo
```

```text
Snapshot #1 -> #2 (demo): 1 added, 1 removed, 1 changed
! source crtsh failed for example.com: "crtsh: unexpected HTTP status 502"
+ api.example.com (alive)
- old.example.com  [possibly false: every source that reported it failed or did not run: crtsh (failed)]
~ admin.example.com
    https://admin.example.com status: "403" -> "200"
```

리포트 예시는 [testdata/report.golden.md](internal/report/testdata/report.golden.md)에서 볼 수 있습니다.

## scope.yaml

```yaml
name: example
authorized: true          # 직접 true로 바꿔야 실행됨
domains: [example.com]    # 하위 도메인 전체 포함
cidrs: [192.0.2.0/24]     # 허용 IP 대역 (사설 대역도 명시하면 허용)
exclude:                  # 제외가 항상 우선
  - legacy.example.com    # 정확히 이 이름
  - "*.corp.example.com"  # 하위 전체 (corp.example.com 자신은 제외 안 됨)
  - 192.0.2.5             # IP / CIDR
strict_ip: false          # true면 해석된 IP가 모두 cidrs 안에 있어야 확인
```

- 알 수 없는 키(예: 오타 `exlude:`)는 에러로 거부합니다.
- `strict_ip: false`일 때도 `cidrs`에 없는 루프백·사설·링크로컬·CGNAT 주소는 거부합니다. 공개 도메인이 내부 IP로 해석되면 대상이 아니라 스캐너 쪽 네트워크를 찌르게 되기 때문입니다.

전체 설명은 [scope.example.yaml](scope.example.yaml)에 있습니다.

## 명령어

| 명령 | 설명 |
|---|---|
| `mangwon scan -s scope.yaml` | 수집 → 확인 → 스냅샷 저장 → 변화 요약 |
| `mangwon diff --scope NAME` | 최신 스냅샷과 기준선 비교 (`--base`, `--head`, `--json`) |
| `mangwon report --scope NAME` | Markdown/JSON 리포트 (`-f json`, `-o file`) |
| `mangwon snapshots --scope NAME` | 저장된 스냅샷 목록 (소스 실패 여부 포함) |
| `mangwon serve` | 읽기 전용 대시보드와 API (`--listen 127.0.0.1:7878`) |
| `mangwon version` | 버전 |

자주 쓰는 옵션은 다음과 같습니다.

- `--db mangwon.db`: 데이터베이스 경로
- `--http-ports https:443,http:80,https:8443`: 확인할 웹 포트
- `--dns-rate`, `--http-rate`: 초당 요청 수
- `--ignore-ip-changes`: CDN IP 순환 무시
- `--provider-config`: subfinder API 키 파일
- `--log-format json`: 로그를 JSON으로 출력

종료 코드는 `0` 성공, `1` 오류, `3` 변화 감지(`--fail-on-change`), `130` 중단(Ctrl+C, 해당 스냅샷은 failed로 기록)입니다.

### subfinder API 키

subfinder의 소스 중 상당수는 API 키가 있어야 결과를 줍니다. 키가 없는 소스는 건너뜁니다. subfinder의 [provider-config.yaml](https://github.com/projectdiscovery/subfinder#post-installation-instructions) 형식으로 파일을 만들고 `--provider-config`로 지정하세요.

## 대시보드 (`mangwon serve`)

```bash
mangwon serve            # Dashboard: http://127.0.0.1:7878/?token=...
```

출력된 URL을 한 번 열면 브라우저에 로그인돼요. 스코프별 추이 차트, 직전 기준선 대비 변경, 웹 서비스와 호스트 검색, 스냅샷 간 비교, 자산 하나의 이력(언제 보였고 언제 사라졌는지)을 볼 수 있어요.

![mangwon dashboard](docs/dashboard.png)

대시보드에 담기는 건 어떤 조직의 공격 표면 지도예요. 그래서 다음과 같이 설계했어요.

| 위협 | 대응 |
|---|---|
| 네트워크에서 접속 | 루프백 주소에만 바인딩해요. `--listen :7878`처럼 실수로 모든 인터페이스를 여는 설정은 거부해요 |
| 같은 PC의 다른 프로그램이나 웹페이지 | 256비트 토큰으로 인증해요. API는 `Authorization: Bearer`, 브라우저는 `HttpOnly; SameSite=Strict` 쿠키를 써요. 토큰은 상수 시간으로 비교하고, 로그인 후에는 주소창에서 지워요 |
| **DNS rebinding** | `Host` 헤더가 루프백 리스너 주소가 아니면 421로 거부해요. 스캐너에서 막았던 공격이 이번엔 대시보드를 노리는 경우예요 |
| 대상이 정한 문자열(타이틀 등) | `html/template`의 문맥별 자동 이스케이프에 더해, CSP로 인라인 스크립트와 인라인 스타일을 금지해요. 차트도 서버에서 SVG로 그려서 외부 스크립트를 쓰지 않아요 |
| 상태 변경, CSRF | 모든 엔드포인트가 GET이고 읽기 전용이에요 |
| 느린 클라이언트 | `ReadHeaderTimeout` 등 서버 타임아웃을 걸어 slowloris를 막아요 |
| 토큰 파일 | `<db>.token`(0600)에 저장해서 재시작해도 유지돼요. 다른 사용자가 읽을 수 있으면 실행을 거부해요 |

API 목록은 `/api/v1/scopes`, `/api/v1/scopes/{name}/snapshots`, `/api/v1/snapshots/{id}`, `/api/v1/snapshots/{id}/diff?base=`, `/api/v1/scopes/{name}/burp`예요.

## Burp Suite 확장

`burp/`에 있는 Montoya API 확장이에요. Java 17 이상이 필요해요.

```bash
make burp    # burp/build/libs/mangwon-burp.jar
```

Burp에서 **Extensions → Installed → Add → Java**로 jar를 추가하고, `mangwon` 탭에서 `mangwon serve`의 주소와 토큰(`<db>.token` 파일 내용)을 입력하세요.

| 버튼 | 동작 | 에디션 |
|---|---|---|
| Apply scope & pin hosts | 최신 스냅샷에서 검증된 웹 대상을 Burp 스코프에 넣어요. 그리고 호스트명을 mangwon이 실제로 접속했던 IP로 고정해서, Burp 안에서도 IP pinning이 유지돼요. 사용자가 원래 갖고 있던 DNS 재정의 설정은 그대로 두고 병합해요 | 둘 다 |
| Send to Repeater | 선택한 대상의 요청을 Repeater에 준비만 해요. 사용자가 Send를 누르기 전에는 아무 요청도 나가지 않아요 | 둘 다 |
| Start active audit | 확인 대화상자를 거친 뒤, Burp 스코프 안에 있는 대상만 능동 스캔해요 | Professional만 |

확장에도 보안 장치를 넣었어요.
- **토큰 유출 방지**: 서버 주소는 루프백만 허용하고, 모든 프록시를 우회해요. 토큰이 이 PC를 벗어나지 않아요.
- **Swing HTML 렌더링 차단**: Swing 라벨은 `<html>`로 시작하는 텍스트를 HTML로 렌더링해요. 대상이 정한 페이지 타이틀이 Burp 화면에서 외부 이미지를 불러와 테스터를 노출시킬 수 있어서, 표와 상태 표시줄에서 `html.disable`을 켰어요. 일반 Swing은 실제로 HTML로 렌더링한다는 대조 테스트도 함께 넣었어요.
- **설정 형식 검증**: 호스트명 고정은 Burp 프로젝트 설정 JSON으로만 할 수 있는데, PortSwigger가 이 형식의 스키마를 공개하지 않아요. 그래서 가져온 뒤 다시 내보내서 **실제로 적용됐는지 확인**하고, 적용되지 않았으면 사용자에게 알려요.

## 테스트

```bash
make test    # 오프라인 단위·통합 테스트
make race    # race detector 포함 (CI에서 실행)
make live    # 실제 crt.sh, subfinder 소스, 공개 DNS, example.com 질의 (opt-in)
```

| 검증 방식 | 예 |
|---|---|
| 속성 테스트 | 무작위 이름·DNS 응답을 실제 파이프라인에 넣고, 리졸버·프로버가 받은 모든 입력이 게이트를 통과한 것인지 확인. 검사가 실제로 실행되는지 확인하는 가드 포함 |
| 로컬 서버 | 로컬 DNS 서버(UDP·TCP)로 CNAME 체인, 체인 밖 레코드 무시, NXDOMAIN, SERVFAIL 시 다른 리졸버 재시도, 잘린 응답의 TCP 재질의를 실제 프로토콜로 재현. `httptest`로 IP pinning, 다음 승인 IP로의 대체 접속, SNI, 리다이렉트 미추적, 소켓 주소 검사 차단, EUC-KR 타이틀을 네트워크 없이 재현 |
| 뮤테이션 확인 | `Dialer.Control`을 끄거나, 프록시를 환경 변수에서 읽게 바꾸거나, CNAME 체인 필터를 끄거나, Markdown 이스케이프를 끄면 해당 테스트가 실제로 실패하는지 확인 |
| Golden file | 리포트 출력을 `testdata/`에 저장하고 비교 (`go test ./internal/report/ -update`) |
| 대시보드 | Host 헤더 검사(뮤테이션 확인 포함), 인증 경로별 응답, 쿠키 속성, 보안 헤더, 적대적 타이틀의 HTML 이스케이프, API 응답 형식 |
| Burp 확장 (JUnit) | 실제 `mangwon serve` 응답을 저장한 픽스처로 Go와 Java 사이의 JSON 계약 확인, 루프백 URL 검증, DNS 재정의 병합과 검증, Swing HTML 차단(일반 Swing 대조군 포함), 동적 프록시로 만든 가짜 Montoya API로 초기화 스모크 테스트 |

## 프로젝트 구조

```text
cmd/mangwon/              진입점
internal/
  scope/              scope.yaml, 호스트/IP 게이트
  collector/          Collector interface, fan-in runner
    crtsh/ subfinder/
  probe/              Resolver / HTTPProber interface
    resolver/ web/
  pool/               제네릭 worker pool + rate limit
  pipeline/           단계 조립 (errgroup)
  store/              Store interface
    sqlite/           구현 + embed 마이그레이션
  diff/  report/  cli/  model/  version/
  burp/               Burp 내보내기 (스코프 규칙 + 호스트명 고정)
  server/             대시보드와 API (templates/, static/ 포함)
burp/                 Burp Suite 확장 (Java, Montoya API, Gradle)
```

## 로드맵

현재 MVP 범위는 수집, 생존 확인, 저장, diff, 리포트입니다. 다음은 확장 지점만 남겨 두었습니다.

- [ ] 포트 스캔 ([naabu](https://github.com/projectdiscovery/naabu)): `scope.ResolvedTarget`을 받는 단계로 추가. `cidrs` 대역 직접 스캔도 이 단계에서 지원
- [ ] 취약점 스캔 ([nuclei](https://github.com/projectdiscovery/nuclei))
- [ ] 서브도메인 탈취 후보 탐지 (CNAME + NXDOMAIN)
- [ ] CDN/WAF 태깅, 결과 알림(Slack/웹훅)
- [ ] 대시보드에서 스캔 실행 (쓰기 기능이라 CSRF 방어와 동시 실행 제어가 필요해요)

## 알려진 한계

- 바이너리 크기가 약 38MB입니다. 대부분 subfinder가 끌어오는 projectdiscovery 의존성입니다.
- Burp 확장은 단위 테스트와 가짜 Montoya API로만 검증했어요. 실제 Burp GUI에 로드해서 확인하는 테스트는 자동화하지 못했어요.
- GitHub은 Markdown 안의 맨 URL 텍스트를 자동으로 링크로 만듭니다. 리포트는 `[라벨](url)` 형태의 위장 링크를 막지만, 페이지 타이틀에 들어 있는 맨 URL이 클릭 가능해지는 것까지는 막지 못합니다.

## License

[MIT](LICENSE)
