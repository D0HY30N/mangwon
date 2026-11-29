package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/spf13/cobra"

	"github.com/D0HY30N/mangwon/internal/demo"
)

const demoDB = "mangwon-demo.db"

func (a *app) demoCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "demo",
		Short: "Create a sample database to explore the dashboard without scanning",
		Long: `demo writes two weeks of fictional scans of example.com into a new database
(mangwon-demo.db unless --db is given). All names are under example.com and
all addresses come from documentation or private ranges: nothing is real
and nothing is scanned.`,
		Example: `  mangwon demo
  mangwon serve --db mangwon-demo.db`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path := a.dbPath
			if !cmd.Flag("db").Changed {
				path = demoDB
			}
			// Never add fictional data to an existing (possibly real) database.
			if _, err := os.Stat(path); err == nil {
				return fmt.Errorf("%s already exists; remove it or pick another file with --db", path)
			} else if !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			a.dbPath = path
			st, err := a.openStore(cmd.Context())
			if err != nil {
				return err
			}
			defer st.Close()
			if err := demo.Seed(cmd.Context(), st, a.deps.now()); err != nil {
				return err
			}
			fmt.Fprintf(a.stdout, "Wrote %d demo snapshots of scope %q to %s.\n", demo.Snapshots, demo.ScopeName, path)
			fmt.Fprintf(a.stdout, "Next: mangwon serve --db %s\n", path)
			return nil
		},
	}
}
