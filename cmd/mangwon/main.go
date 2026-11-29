// Command mangwon is a lightweight attack surface management tool.
package main

import (
	"os"

	"github.com/D0HY30N/mangwon/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
