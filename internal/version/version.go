// Package version holds build metadata.
package version

// Version is overwritten at build time:
//
//	go build -ldflags "-X github.com/D0HY30N/mangwon/internal/version.Version=v0.1.0"
var Version = "dev"

// UserAgent identifies mangwon in outgoing requests so target owners can
// recognize (and contact) the scanner in their logs.
func UserAgent() string {
	return "mangwon/" + Version + " (+https://github.com/D0HY30N/mangwon)"
}
