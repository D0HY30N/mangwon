# Contributing to mangwon

Thanks for helping. This page covers the setup, the checks a change must pass, and the rules that keep mangwon safe to run.

## The rule that matters most

mangwon's promise is that nothing outside `scope.yaml` ever receives an active request. Every change has to keep it:

- **A new active stage (port scan, vulnerability scan, anything that sends packets to a target) must take `scope.Target` or `scope.ResolvedTarget`, never a string or an IP.** Those types can only be produced by the scope gates.
- Network clients for active stages must not resolve names themselves, follow redirects, or use proxies; dial approved IPs and keep a `net.Dialer.Control` check (see `internal/probe/web`).
- Passive collectors may only talk to third-party data sources, never to the target.
- Text chosen by a scanned host (titles, headers, banners) is untrusted wherever it is shown: Markdown, HTML, the terminal, Burp's UI.

Pull requests that weaken any of these will not be merged, however useful the feature.

## Development setup

- Go 1.26 or newer
- Java 17 or newer, only for the Burp extension in `burp/`

```bash
git clone https://github.com/D0HY30N/mangwon && cd mangwon
make build      # ./bin/mangwon
./bin/mangwon demo && ./bin/mangwon serve --db mangwon-demo.db   # try the dashboard with sample data
```

## Checks

| Command | What it runs |
|---|---|
| `make lint` | `gofmt` and `go vet` |
| `make test` | All offline tests |
| `make race` | Tests with the race detector (CI runs this) |
| `make live` | Opt-in tests against real crt.sh, subfinder sources, public DNS and example.com |
| `make burp` | JUnit tests and the extension jar |
| `make cross` | Builds for every supported platform |

Tests never touch the internet unless `ASM_LIVE=1` is set; use `httptest`, the local DNS server in `internal/probe/resolver`, or fakes behind the interfaces.

When you add a safety check, prove the test can fail: disable the check, see the test fail, restore it. Several tests in the repository were written this way.

## Dashboard text

Interface strings in templates go through `{{t "..."}}` or `{{tf "..." args}}`, and labels built in Go through a `translator`. Add the Korean translation to `internal/server/i18n.go`; `TestEveryInterfaceStringIsTranslated` fails otherwise. Host names, titles and other data are never translated.

## Commits and pull requests

- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/): `feat(scope): ...`, `fix(diff): ...`, `docs: ...`. Mark breaking changes with `!` and a `BREAKING CHANGE:` footer.
- Explain *why* in the body, not only what.
- Keep pull requests focused; include tests and update the README when behavior visible to users changes.
- Schema changes go into a new file in `internal/store/sqlite/migrations/`; never edit a released migration.
