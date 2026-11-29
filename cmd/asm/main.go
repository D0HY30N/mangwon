// Command asm is a lightweight attack surface management tool.
package main

import (
	"os"

	"github.com/D0HY30N/asm/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
