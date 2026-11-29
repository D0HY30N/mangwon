# asm — Attack Surface Management in Go

[![CI](https://github.com/D0HY30N/asm/actions/workflows/ci.yml/badge.svg)](https://github.com/D0HY30N/asm/actions/workflows/ci.yml)

> A Go CLI that discovers an organization's external hosts from passive sources, probes **only what is in scope**, stores every run as a SQLite snapshot, and reports what changed.

외부에 노출된 서브도메인과 웹 서비스를 수동 소스(인증서 투명성 로그, subfinder)로 수집하고, `scope.yaml`에 허용된 자산만 능동 확인(DNS, HTTP)한 뒤, 실행마다 스냅샷으로 저장해 **직전 스캔 대비 무엇이 새로 생기고, 사라지고, 바뀌었는지** 알려주는 도구입니다.

> [!WARNING]
> 본인이 소유했거나 **서면으로 테스트 권한을 받은 자산에만** 사용하세요. 권한 없는 스캔은 불법일 수 있습니다.
> `scope.yaml`에 `authorized: true`를 직접 적어야 실행되며, 범위 밖 자산에는 어떤 능동 요청도 보내지 않도록 코드 수준에서 강제합니다.

## 특징

- **스코프 강제 3중 구조**: 타입 시스템 → IP 고정(pinning) → 접속 시점(dial) 정책. [아래 설명](#스코프-강제-3중-구조)
- **수집**: crt.sh 인증서 투명성 로그 + [subfinder](https://github.com/projectdiscovery/subfinder) (바이너리 호출이 아닌 Go 라이브러리로 연동)
- **생존 확인**: [dnsx](https://github.com/projectdiscovery/dnsx)로 A/AAAA/CNAME, [httpx](https://github.com/projectdiscovery/httpx) + [wappalyzergo](https://github.com/projectdiscovery/wappalyzergo)로 상태코드·타이틀·서버·기술스택
- **스냅샷 저장**: 순수 Go SQLite 드라이버([modernc.org/sqlite](https://gitlab.com/cznic/sqlite)), cgo 없이 모든 OS로 크로스컴파일
- **변화 감지**: 신규/삭제/변경 자산, CDN IP 순환 같은 노이즈 제거, 소스 장애로 인한 **거짓 삭제 표시**
- **출력**: Markdown(사람용), JSON(도구 연동용), `--fail-on-change` 종료 코드(cron·CI용)

## 동작 방식

```mermaid
flowchart LR
    subgraph passive["수동 수집 (대상에 요청 없음)"]
        C1[crt.sh] --> F((fan-in))
        C2[subfinder] --> F
    end
    F --> G1{호스트 게이트<br/>scope.Authorize}
    G1 -- 범위 밖 --> R1[기록만<br/>skipped_out_of_scope]
    G1 -- scope.Target --> D[DNS pool<br/>dnsx · workers + rate limit]
    D --> G2{IP 게이트<br/>AuthorizeResolved}
    G2 -- 금지 IP --> R2[DNS만 기록<br/>skipped_ip_policy]
    G2 -- scope.ResolvedTarget --> H[HTTP pool<br/>httpx · IP pinning + dial policy]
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
| 2. IP pinning | HTTP 요청을 게이트가 승인한 IP로 고정 (Host·SNI는 원래 호스트명) | DNS 재조회로 다른 IP에 접속 |
| 3. Dial policy | HTTP 클라이언트의 dialer가 스코프 규칙으로 접속 직전 IP 검사 | DNS rebinding, 사설·메타데이터 IP(169.254.169.254) 접속 |

추가로 리다이렉트는 따라가지 않고(`Location`만 기록), 프록시는 dial 정책을 우회하므로 비활성화합니다.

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

## 설치

Go 1.26 이상이 필요합니다.

```bash
go install github.com/D0HY30N/asm/cmd/asm@latest
```

또는 소스에서 빌드합니다.

```bash
git clone https://github.com/D0HY30N/asm && cd asm && make build   # ./bin/asm
```

## 빠른 시작

```bash
cp scope.example.yaml scope.yaml   # scope.yaml은 .gitignore 대상
$EDITOR scope.yaml                 # 도메인·대역 입력 후 authorized: true
asm scan -s scope.yaml --out reports/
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
asm scan -s scope.yaml --fail-on-change   # 변화가 있으면 exit 3
asm diff --scope demo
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
| `asm scan -s scope.yaml` | 수집 → 확인 → 스냅샷 저장 → 변화 요약 |
| `asm diff --scope NAME` | 최신 스냅샷과 기준선 비교 (`--base`, `--head`, `--json`) |
| `asm report --scope NAME` | Markdown/JSON 리포트 (`-f json`, `-o file`) |
| `asm snapshots --scope NAME` | 저장된 스냅샷 목록 |
| `asm version` | 버전 |

자주 쓰는 옵션은 다음과 같습니다.

- `--db asm.db`: 데이터베이스 경로
- `--http-ports https:443,http:80,https:8443`: 확인할 웹 포트
- `--dns-rate`, `--http-rate`: 초당 요청 수
- `--ignore-ip-changes`: CDN IP 순환 무시
- `--provider-config`: subfinder API 키 파일
- `--log-format json`: 로그를 JSON으로 출력

종료 코드는 `0` 성공, `1` 오류, `3` 변화 감지(`--fail-on-change`), `130` 중단(Ctrl+C, 해당 스냅샷은 failed로 기록)입니다.

### subfinder API 키

subfinder의 소스 중 상당수는 API 키가 있어야 결과를 줍니다. 키가 없는 소스는 건너뜁니다. subfinder의 [provider-config.yaml](https://github.com/projectdiscovery/subfinder#post-installation-instructions) 형식으로 파일을 만들고 `--provider-config`로 지정하세요.

## 테스트

```bash
make test    # 오프라인 단위·통합 테스트
make race    # race detector 포함 (CI에서 실행)
make live    # 실제 crt.sh, subfinder 소스, 공개 DNS, example.com 질의 (opt-in)
```

| 검증 방식 | 예 |
|---|---|
| 속성 테스트 | 무작위 이름·DNS 응답을 실제 파이프라인에 넣고, 리졸버·프로버가 받은 모든 입력이 게이트를 통과한 것인지 확인. 검사가 실제로 실행되는지 확인하는 가드 포함 |
| 차등 테스트 | 스코프 게이트와 dial 정책(서로 다른 구현)이 무작위 주소 4만 개와 모든 대역 경계에서 같은 판정을 내리는지 비교 |
| 로컬 서버 | `httptest`로 IP pinning, SNI, 리다이렉트 미추적, dial 정책 차단을 네트워크 없이 재현 |
| 뮤테이션 확인 | Markdown 이스케이프를 끄면 주입 테스트가 실제로 실패하는지 확인 |
| Golden file | 리포트 출력을 `testdata/`에 저장하고 비교 (`go test ./internal/report/ -update`) |

## 프로젝트 구조

```text
cmd/asm/              진입점
internal/
  scope/              scope.yaml, 호스트/IP 게이트, dial 정책
  collector/          Collector interface, fan-in runner
    crtsh/ subfinder/
  probe/              Resolver / HTTPProber interface
    dnsx/ httpx/
  pool/               제네릭 worker pool + rate limit
  pipeline/           단계 조립 (errgroup)
  store/              Store interface
    sqlite/           구현 + embed 마이그레이션
  diff/  report/  cli/  model/  version/
```

## 로드맵

현재 MVP 범위는 수집, 생존 확인, 저장, diff, 리포트입니다. 다음은 확장 지점만 남겨 두었습니다.

- [ ] 포트 스캔 ([naabu](https://github.com/projectdiscovery/naabu)): `scope.ResolvedTarget`을 받는 단계로 추가. `cidrs` 대역 직접 스캔도 이 단계에서 지원
- [ ] 취약점 스캔 ([nuclei](https://github.com/projectdiscovery/nuclei))
- [ ] 서브도메인 탈취 후보 탐지 (CNAME + NXDOMAIN)
- [ ] CDN/WAF 태깅, 결과 알림(Slack/웹훅)

## 알려진 한계

- 바이너리 크기가 약 40MB입니다(projectdiscovery 라이브러리 포함).
- HTTP 요청은 승인된 IP 중 첫 번째에 고정됩니다. 여러 IP 중 일부만 응답하는 호스트는 놓칠 수 있습니다.
- GitHub은 Markdown 안의 맨 URL 텍스트를 자동으로 링크로 만듭니다. 리포트는 `[라벨](url)` 형태의 위장 링크를 막지만, 페이지 타이틀에 들어 있는 맨 URL이 클릭 가능해지는 것까지는 막지 못합니다.

## License

[MIT](LICENSE)
