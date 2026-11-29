package server

import (
	"net/http"
	"net/url"
	"strings"
)

// The dashboard speaks English and Korean. Interface text is looked up by
// its English wording; anything without a translation (host names, page
// titles, error details) is shown as is. Data is never translated.
//
// The language comes from, in order: the mangwon_lang cookie (set by the
// EN / 한국어 switch), then the browser's Accept-Language, then English.

const langCookie = "mangwon_lang"

var languages = []string{"en", "ko"}

type translator func(string) string

func translatorFor(lang string) translator {
	m := messages[lang]
	return func(s string) string {
		if v, ok := m[s]; ok {
			return v
		}
		return s
	}
}

// english is the identity translator, used by tests and the API.
var english = translatorFor("en")

func langOf(r *http.Request) string {
	if c, err := r.Cookie(langCookie); err == nil && validLang(c.Value) {
		return c.Value
	}
	// The first (highest-priority) entry of Accept-Language decides.
	first, _, _ := strings.Cut(r.Header.Get("Accept-Language"), ",")
	first, _, _ = strings.Cut(strings.TrimSpace(first), ";")
	if strings.HasPrefix(strings.ToLower(first), "ko") {
		return "ko"
	}
	return "en"
}

func validLang(s string) bool { return s == "en" || s == "ko" }

// langSwitch handles ?lang=en|ko on pages: it remembers the choice in a
// cookie and redirects to the same page without the parameter. It only
// stores a display preference, so a GET is acceptable here.
func langSwitch(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		lang := q.Get("lang")
		if lang == "" || isAPI(r) || r.Method != http.MethodGet {
			next.ServeHTTP(w, r)
			return
		}
		if validLang(lang) {
			http.SetCookie(w, &http.Cookie{
				Name: langCookie, Value: lang, Path: "/", MaxAge: 365 * 24 * 3600,
				HttpOnly: true, SameSite: http.SameSiteStrictMode,
			})
		}
		q.Del("lang")
		dest := url.URL{Path: r.URL.Path, RawQuery: q.Encode()}
		http.Redirect(w, r, dest.String(), http.StatusSeeOther)
	})
}

// messages maps English interface text to its translations. Format strings
// may reorder their arguments with %[n]s, as Korean word order differs.
var messages = map[string]map[string]string{
	"ko": {
		// layout
		"Overview":              "개요",
		"Scopes":                "스코프",
		"No scans yet":          "스캔 기록 없음",
		"read-only · localhost": "읽기 전용 · 로컬",
		"scope-enforced":        "스코프 강제",
		"Only assets inside scope.yaml ever received active requests":                                                         "scope.yaml 안의 자산에만 능동 요청을 보냈습니다",
		"Only assets inside scope.yaml received active requests. Out-of-scope names were recorded from passive sources only.": "scope.yaml 안의 자산에만 능동 요청을 보냈습니다. 범위 밖 이름은 수동 소스에서 기록만 했습니다.",
		"Language": "언어",

		// states and badges
		"alive": "활성", "dead": "응답 없음", "internal ip": "내부 IP", "out of scope": "범위 밖",
		"completed": "완료", "running": "진행 중", "failed": "실패", "degraded": "소스 장애", "healthy": "정상", "ok": "정상",
		"high": "높음", "medium": "중간", "low": "낮음", "info": "정보",
		"added": "추가", "removed": "삭제", "changed": "변경", "possibly false": "오탐 가능",

		// needs attention
		"Needs attention": "우선 확인",
		"%d items":        "%d건",
		"Nothing new to look at. Exposures, newly reachable services and internal leaks show up here.": "새로 확인할 항목이 없습니다. 노출, 새로 열린 서비스, 내부 주소 유출이 여기에 표시됩니다.",
		"New web service":            "새 웹 서비스",
		"Newly reachable":            "새로 접근 가능",
		"%s now answers %s (was %s)": "%[1]s 응답 %[3]s → %[2]s",
		"Stack changed":              "기술스택 변경",
		"CNAME changed":              "CNAME 변경",
		"%s → %s (check for takeover if the target is unclaimed)": "%s → %s (대상이 비어 있다면 서브도메인 탈취 가능성 확인)",
		"Internal address in public DNS":                          "공개 DNS의 내부 주소",
		"resolves to %s; refused by the IP gate":                  "%s(으)로 해석됨 · IP 게이트에서 차단",
		"Source failed":                                           "소스 실패",
		"%s for %s: %s":                                           "%[2]s · %[1]s: %[3]s",

		// changes
		"Changes":       "변경 사항",
		"Compared with": "비교 기준",
		"First scan of this scope: there is no baseline to compare with yet.": "이 스코프의 첫 스캔이라 비교할 기준선이 아직 없습니다.",
		"Skipped as baseline:": "기준선에서 제외:",
		"Degraded snapshots under-report because a passive source failed.":                                                                       "소스 장애 스냅샷은 수동 소스가 실패해 결과가 덜 수집되었습니다.",
		"Baseline #%d is itself degraded (no snapshot with all sources healthy yet), so some additions may be assets returning after an outage.": "기준선 #%d도 소스 장애 스냅샷입니다(모든 소스가 정상인 스냅샷이 아직 없음). 일부 추가 항목은 장애 뒤 다시 잡힌 자산일 수 있습니다.",
		"scope.yaml changed between these snapshots; some differences may come from the scope, not the internet.":                                "두 스냅샷 사이에 scope.yaml이 바뀌었습니다. 일부 차이는 실제 변화가 아니라 스코프 변경 때문일 수 있습니다.",
		"Source %s failed for %s: %s": "%[2]s 도메인에서 %[1]s 소스 실패: %[3]s",
		"Change":                      "구분",
		"Asset":                       "자산",
		"Details":                     "상세",
		"Long lists are cut at 200 rows each (%d more); the JSON API has everything.": "목록은 항목별로 200행까지만 보여줍니다(%d개 생략). 전체 목록은 JSON API에 있습니다.",
		"No confirmed changes.": "확정된 변경이 없습니다.",
		"%d possibly false removals: every source that reported them failed or did not run in this snapshot": "오탐 가능한 삭제 %d건: 이 자산을 보고했던 소스가 모두 이번 스냅샷에서 실패했거나 실행되지 않았습니다",
		"…and %d more (see the JSON API).": "…외 %d개 (JSON API 참고)",

		// web services and hosts
		"Web services": "웹 서비스",
		"%d endpoints": "엔드포인트 %d개",
		"Filter by host, title, server, technology…": "호스트, 타이틀, 서버, 기술스택으로 검색…",
		"Status": "상태", "Title": "타이틀", "Server": "서버", "Technologies": "기술스택",
		"→ redirect":                       "→ 리다이렉트",
		"No web services found.":           "웹 서비스가 없습니다.",
		"Hosts in scope":                   "스코프 내 호스트",
		"%d hosts":                         "호스트 %d개",
		"Filter hosts…":                    "호스트 검색…",
		"Host":                             "호스트",
		"State":                            "상태",
		"Addresses":                        "주소",
		"Sources":                          "소스",
		"None.":                            "없음",
		"Internal addresses in public DNS": "공개 DNS의 내부 주소",
		"In-scope names resolving to excluded, non-public or (with strict_ip) unlisted addresses. DNS was queried; no HTTP request was sent.": "제외되었거나 사설인 주소, 또는 strict_ip일 때 허용 목록 밖 주소로 해석되는 스코프 내 이름입니다. DNS만 조회했고 HTTP 요청은 보내지 않았습니다.",
		"Resolves to":                 "해석 결과",
		"Out of scope (passive only)": "범위 밖 (수동 수집만)",
		"%d names were found by passive sources but are outside scope.yaml, so they received no requests.": "수동 소스에서 이름 %d개를 찾았지만 scope.yaml 밖이라 요청을 보내지 않았습니다.",

		// overview
		"Attack surface overview":                                 "공격 표면 개요",
		"%d scopes monitored · latest completed snapshot of each": "스코프 %d개 모니터링 · 스코프별 최신 완료 스냅샷 기준",
		"In-scope assets":                                         "스코프 내 자산",
		"across all scopes":                                       "전체 스코프 합계",
		"endpoints that answered":                                 "응답한 엔드포인트",
		"Internal leaks":                                          "내부 주소 유출",
		"names on private IPs":                                    "사설 IP로 해석되는 이름",
		"Recent changes":                                          "최근 변경",
		"vs each baseline":                                        "각 기준선 대비",
		"no completed snapshot yet":                               "완료된 스냅샷 없음",
		"in scope":                                                "스코프 내",
		"web":                                                     "웹",
		"internal":                                                "내부",
		"Run a scan, or try the dashboard with sample data:": "스캔을 실행하거나, 예제 데이터로 대시보드를 체험해 보세요:",

		// scope page and KPIs
		"Latest completed snapshot": "최신 완료 스냅샷",
		"took":                      "소요",
		"JSON report":               "JSON 리포트",
		"Burp export":               "Burp 내보내기",
		"Trend":                     "추이",
		"In scope":                  "스코프 내",
		"Alive":                     "활성",
		"Dead":                      "응답 없음",
		"Internal (IP policy)":      "내부 (IP 정책)",
		"Out of scope":              "범위 밖",
		"assets":                    "자산",
		"Assets by state":           "상태별 자산",
		"Asset counts per snapshot": "스냅샷별 자산 수",
		"Top technologies":          "주요 기술스택",
		"Most common technologies":  "주요 기술스택",
		"No fingerprints yet.":      "아직 식별된 기술이 없습니다.",
		"No completed snapshot yet": "완료된 스냅샷이 아직 없습니다",
		"Scans that were interrupted or are still running are listed below.": "중단되었거나 진행 중인 스캔은 아래에 표시됩니다.",
		"Snapshots":                     "스냅샷 목록",
		"Started":                       "시작",
		"Duration":                      "소요 시간",
		"Scope hash":                    "스코프 해시",
		"names inside scope.yaml":       "scope.yaml에 포함된 이름",
		"resolving or answering":        "해석 또는 응답됨",
		"endpoints that answered HTTP":  "HTTP에 응답한 엔드포인트",
		"in-scope names on private IPs": "사설 IP로 해석되는 스코프 내 이름",
		"recorded, never probed":        "기록만, 요청 안 함",

		// snapshot page
		"Snapshot":                "스냅샷",
		"Scope":                   "스코프",
		"Compare with":            "비교 대상",
		"automatic":               "자동",
		"Source":                  "소스",
		"Domain":                  "도메인",
		"Found":                   "발견",
		"Time":                    "시간",
		"No passive sources ran.": "실행된 수동 소스가 없습니다.",

		// asset page
		"first seen in": "최초 발견",
		"last seen in":  "마지막 발견",
		"Web endpoints": "웹 엔드포인트",
		"History":       "이력",
		"every completed snapshot since first seen": "최초 발견 이후 모든 완료 스냅샷",
		"Web":                       "웹",
		"not seen in this snapshot": "이 스냅샷에서는 발견되지 않음",

		// errors
		"Back to overview": "개요로 돌아가기",
		"Not signed in":    "로그인이 필요합니다",
		"Open the URL that `mangwon serve` printed when it started (it contains the access token).": "`mangwon serve`가 시작할 때 출력한 URL을 열어 주세요(접근 토큰이 들어 있습니다).",
		"Not found": "찾을 수 없음",
		"There is no such scope, snapshot or asset.": "해당 스코프, 스냅샷 또는 자산이 없습니다.",
		"Snapshot not completed":                     "완료되지 않은 스냅샷",
		"Something went wrong":                       "오류가 발생했습니다",
		"See the server log.":                        "서버 로그를 확인해 주세요.",
		"Bad request":                                "잘못된 요청",
		"Invalid snapshot ID.":                       "올바르지 않은 스냅샷 ID입니다.",
	},
}
