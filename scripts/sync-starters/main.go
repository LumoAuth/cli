// sync-starters copies the starters that have their source in the examples
// repository into the templates of `lumo init`.
//
// Run it from the root of the CLI repository after a starter changed:
//
//	go run ./scripts/sync-starters
//
// It reads ../examples/starters (or the folder in LUMO_EXAMPLES_PATH, or the
// one after --examples) and replaces cmd/templates/init/<template> for each
// starter in starters.Synced. Name templates after the command to sync only
// those:
//
//	go run ./scripts/sync-starters mcp-ts mcp-python
//
// With --check it writes nothing and exits with status 1 when a copy differs
// from its source. The same comparison runs in `go test ./cmd`
// (TestSyncedStartersMatchTheExamplesRepository).
package main

import (
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/lumoauth/cli/internal/starters"
)

func main() {
	examples := flag.String("examples", os.Getenv("LUMO_EXAMPLES_PATH"), "Root of the examples repository (default: ../examples)")
	check := flag.Bool("check", false, "Write nothing; exit with status 1 when a copy differs from its source")
	flag.Parse()

	if _, err := os.Stat(filepath.Join("cmd", "templates", "init")); err != nil {
		fail("run this from the root of the CLI repository: cmd/templates/init was not found")
	}
	root := *examples
	if root == "" {
		root = filepath.Join("..", "examples")
	}
	if _, err := os.Stat(filepath.Join(root, "starters")); err != nil {
		fail("the examples repository was not found at %s: check it out next to the CLI, or pass --examples", root)
	}

	wanted := map[string]bool{}
	for _, name := range flag.Args() {
		wanted[name] = true
	}
	for name := range wanted {
		known := false
		for _, s := range starters.Synced {
			known = known || s.Template == name
		}
		if !known {
			fail("%q is no synced template (see starters.Synced)", name)
		}
	}

	differs := false
	for _, s := range starters.Synced {
		if len(wanted) > 0 && !wanted[s.Template] {
			continue
		}
		files, err := starters.Build(filepath.Join(root, "starters", s.Source), s.Source)
		if err != nil {
			fail("%s: %v", s.Source, err)
		}
		templateDir := filepath.Join("cmd", "templates", "init", s.Template)
		diffs := starters.Diff(files, readTree(templateDir))
		if *check {
			for _, d := range diffs {
				fmt.Printf("%s: %s\n", s.Template, d)
			}
			differs = differs || len(diffs) > 0
			continue
		}
		if err := starters.Write(templateDir, files); err != nil {
			fail("%s: %v", s.Template, err)
		}
		fmt.Printf("%-11s %d files from starters/%s, %d changed\n", s.Template, len(files), s.Source, len(diffs))
	}
	if differs {
		fmt.Println("Run: go run ./scripts/sync-starters")
		os.Exit(1)
	}
}

// readTree reads the files of a template folder; a missing folder is empty.
func readTree(dir string) map[string][]byte {
	files := map[string][]byte{}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		if data, err := os.ReadFile(p); err == nil {
			files[filepath.ToSlash(rel)] = data
		}
		return nil
	})
	return files
}

func fail(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "sync-starters: "+format+"\n", args...)
	os.Exit(1)
}
