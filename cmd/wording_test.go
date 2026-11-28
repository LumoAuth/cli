package cmd

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// CLI-14: the product term is "organization". No string that the CLI shows
// (help, output, errors) says "tenant". Allowed: the settings area alias
// "tenant" (an argument people type, kept so that scripts keep working) and
// the name of the `tenant` field of the webhook envelope.
func TestNoTenantInUserVisibleText(t *testing.T) {
	allowed := func(s string) bool {
		return s == "tenant" || strings.Contains(s, "{event, timestamp, tenant,")
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			if strings.Contains(strings.ToLower(s), "tenant") && !allowed(s) {
				t.Errorf("%s: user-visible text says \"tenant\" (use \"organization\"): %q", fset.Position(lit.Pos()), s)
			}
			return true
		})
	}
}
