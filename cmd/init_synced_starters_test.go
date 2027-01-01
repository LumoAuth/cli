package cmd

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lumoauth/cli/internal/starters"
)

// The templates next-agent, mcp-ts and mcp-python have ONE source: the
// starters of the examples repository. This test fails when the embedded
// copy and the source differ. It is skipped when the examples repository is
// not next to the CLI (set LUMO_EXAMPLES_PATH to point to it elsewhere).
//
// The examples repository is outside this module, so `go test` does not see
// a change there and can answer from its cache. `go test -count=1` and
// `go run ./scripts/sync-starters --check` always read the files.
func TestSyncedStartersMatchTheExamplesRepository(t *testing.T) {
	root := os.Getenv("LUMO_EXAMPLES_PATH")
	if root == "" {
		// cmd/ -> cli/ -> workspace root -> examples/
		root = filepath.Join("..", "..", "examples")
	}
	if _, err := os.Stat(filepath.Join(root, "starters")); err != nil {
		t.Skipf("the examples repository was not found at %s (check it out next to cli/, or set LUMO_EXAMPLES_PATH)", root)
	}
	for _, s := range starters.Synced {
		t.Run(s.Template, func(t *testing.T) {
			want, err := starters.Build(filepath.Join(root, "starters", s.Source), s.Source)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range starters.Diff(want, embeddedTemplate(t, s.Template)) {
				t.Errorf("%s: %s", s.Template, d)
			}
			if t.Failed() {
				t.Errorf("the template %s is not the copy of examples/starters/%s. From the root of the CLI repository, run: go run ./scripts/sync-starters", s.Template, s.Source)
			}
		})
	}
}

// embeddedTemplate reads one template from the binary's embedded tree.
func embeddedTemplate(t *testing.T, name string) map[string][]byte {
	t.Helper()
	root := "templates/init/" + name
	files := map[string][]byte{}
	err := fs.WalkDir(initTemplates, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := initTemplates.ReadFile(p)
		if err != nil {
			return err
		}
		files[strings.TrimPrefix(p, root+"/")] = data
		return nil
	})
	if err != nil {
		t.Fatalf("the template %s is not embedded: %v", name, err)
	}
	return files
}

// Every synced starter is a starter of `lumo init`, and the embedded copy
// holds what a project needs and nothing of the examples catalog.
func TestSyncedStartersAreEmbedded(t *testing.T) {
	for _, s := range starters.Synced {
		if !syncedStarters[s.Template] || supportedFrameworks[s.Template] == "" {
			t.Errorf("%s is synced from the examples repository, and `lumo init` does not offer it", s.Template)
		}
		files := embeddedTemplate(t, s.Template)
		for _, want := range []string{"README.md", ".env.example", "gitignore.tmpl"} {
			if _, ok := files[want]; !ok {
				t.Errorf("%s lacks %s", s.Template, want)
			}
		}
		for _, never := range []string{"starter.json", "package-lock.json", ".gitignore"} {
			if _, ok := files[never]; ok {
				t.Errorf("%s must not hold %s", s.Template, never)
			}
		}
		for name, data := range files {
			if strings.Contains(string(data), "cd starters/") {
				t.Errorf("%s/%s still tells the reader to enter the examples repository", s.Template, name)
			}
		}
		env := string(files[".env.example"])
		if !strings.Contains(env, "=__LUMO_ORG_ID__\n") || !strings.Contains(env, "=__LUMO_BASE_URL__\n") {
			t.Errorf("%s/.env.example lacks the placeholders for the organization and the address:\n%s", s.Template, env)
		}
	}
	if len(syncedStarters) != len(starters.Synced) {
		t.Errorf("syncedStarters (%d) and starters.Synced (%d) must name the same templates", len(syncedStarters), len(starters.Synced))
	}
}

// The list and the help show the starters for agents and MCP servers first,
// and the Next.js agent is the answer of a person who presses Enter.
func TestInitOffersAgentAndMcpStartersFirst(t *testing.T) {
	if got := strings.Join(starterOrder[:4], " "); got != "next-agent mcp-ts mcp-python agent" {
		t.Errorf("the first starters are %q", got)
	}
	if len(starterOrder) != len(supportedFrameworks) {
		t.Errorf("starterOrder has %d names, supportedFrameworks %d", len(starterOrder), len(supportedFrameworks))
	}
	last := -1
	for _, name := range starterOrder {
		if supportedFrameworks[name] == "" {
			t.Errorf("starterOrder names %q, which is no starter", name)
		}
		if _, err := fs.Stat(initTemplates, "templates/init/"+name+"/README.md"); err != nil {
			t.Errorf("the starter %q has no template with a README.md", name)
		}
		at := strings.Index(initCmd.Long, "\n  "+name+" ")
		if at < 0 {
			t.Errorf("the help does not describe %q", name)
		}
		if at < last {
			t.Errorf("the help lists %q out of order", name)
		}
		last = at
	}
	for answer, want := range map[string]string{"": "next-agent", "  ": "next-agent", "1": "next-agent", "2": "mcp-ts", "3": "mcp-python", "mcp-python": "mcp-python", "8": "go", "9": "9"} {
		if got := pickStarter(answer); got != want {
			t.Errorf("pickStarter(%q) = %q, want %q", answer, got, want)
		}
	}
	if usage := initCmd.Flags().Lookup("framework").Usage; !strings.Contains(usage, "next-agent | mcp-ts | mcp-python | agent | next") {
		t.Errorf("--framework: %q", usage)
	}

	// Without a terminal and without --framework, the refusal lists them in order.
	res := fakeRun{}.run(t, "init", "--dir", t.TempDir())
	if res.err == nil || !strings.Contains(res.err.Error(), "--framework is required") {
		t.Fatalf("expected the refusal, got %v", res.err)
	}
	if a, b := strings.Index(res.stderr, "  next-agent "), strings.Index(res.stderr, "  express "); a < 0 || b < a {
		t.Errorf("the refusal must list next-agent before express:\n%s", res.stderr)
	}
	if res := (fakeRun{}).run(t, "init", "--framework", "nextjs", "--dir", t.TempDir()); res.err == nil || !strings.Contains(res.err.Error(), "next-agent, mcp-ts, mcp-python") {
		t.Errorf("an unknown name must list the starters: %v", res.err)
	}
}

// `lumo init` for a synced starter fills the organization and the address in
// the environment example and in the file that the starter reads, looks up
// no OAuth client, and leaves no placeholder behind.
func TestInitSyncedStartersFillTheEnvironment(t *testing.T) {
	for name, envFile := range map[string]string{"mcp-ts": ".env", "mcp-python": ".env", "next-agent": starterEnvFile("next-agent")} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			res := fakeRun{}.run(t, "init", "--framework", name, "--dir", dir, "--org", "northwind", "--base-url", "https://eu.app.lumoauth.dev")
			res.ok(t)
			if len(res.reqs) != 0 {
				t.Errorf("the starter needs no OAuth client, so no request is sent: %+v", res.reqs)
			}
			for _, file := range []string{".env.example", envFile} {
				raw, err := os.ReadFile(filepath.Join(dir, file))
				if err != nil {
					t.Fatalf("%s was not written: %v", file, err)
				}
				if env := string(raw); !strings.Contains(env, "=northwind\n") || !strings.Contains(env, "=https://eu.app.lumoauth.dev\n") {
					t.Errorf("%s lacks the organization or the address:\n%s", file, env)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, ".gitignore")); err != nil {
				t.Error(".gitignore was not written")
			}
			_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					raw, _ := os.ReadFile(p)
					if strings.Contains(string(raw), "__LUMO_") {
						t.Errorf("%s still holds a placeholder", p)
					}
				}
				return nil
			})
			if strings.Contains(res.stderr, "OAuth client ID") {
				t.Errorf("the next steps must not ask for an OAuth client ID:\n%s", res.stderr)
			}
			if !strings.Contains(res.stderr, "README.md") || !strings.Contains(res.stderr, "cd "+dir) {
				t.Errorf("the next steps must name the README and the folder:\n%s", res.stderr)
			}
		})
	}
}

// A starter whose setup step is `npx lumoauth init` gets an environment file
// with no empty entry. That step never changes an entry that the file holds,
// also an empty one, so an empty client ID or secret would stay empty.
func TestInitLeavesTheOtherEntriesToTheSetupStep(t *testing.T) {
	for _, s := range starters.Synced {
		files := embeddedTemplate(t, s.Template)
		if !strings.Contains(string(files["README.md"]), "npx lumoauth init") {
			continue
		}
		t.Run(s.Template, func(t *testing.T) {
			dir := t.TempDir()
			res := fakeRun{}.run(t, "init", "--framework", s.Template, "--dir", dir, "--org", "northwind")
			res.ok(t)
			envFile := starterEnvFile(s.Template)
			raw, err := os.ReadFile(filepath.Join(dir, envFile))
			if err != nil {
				t.Fatalf("%s was not written: %v", envFile, err)
			}
			for _, line := range strings.Split(string(raw), "\n") {
				if strings.HasSuffix(line, "=") && !strings.HasPrefix(line, "#") {
					t.Errorf("%s holds the empty entry %q, which the setup step would never fill in", envFile, line)
				}
			}
			if !strings.Contains(string(raw), "LUMOAUTH_ORG_ID=northwind\n") {
				t.Errorf("%s lacks the organization:\n%s", envFile, raw)
			}
			if !strings.Contains(res.stderr, "npx lumoauth init") {
				t.Errorf("the next steps must name the setup step:\n%s", res.stderr)
			}
		})
	}
}

// The MCP starters name the command that registers the server, with the
// resource address and the scopes of the starter itself.
func TestInitMcpStartersNameTheRegistration(t *testing.T) {
	for name, wants := range map[string][]string{
		"mcp-ts":     {"--resource-uri http://localhost:3000/mcp", "--scopes invoices:read", "--issue-server-key", "lumo mcp doctor http://localhost:3000/mcp", "npm run dev"},
		"mcp-python": {"--resource-uri http://localhost:8000/mcp", "--scopes mcp:read,invoices:refund", "--issue-server-key", "lumo mcp doctor http://localhost:8000/mcp", "invoices_server.py"},
	} {
		res := fakeRun{}.run(t, "init", "--framework", name, "--dir", t.TempDir())
		res.ok(t)
		for _, want := range wants {
			if !strings.Contains(res.stderr, want) {
				t.Errorf("%s: the next steps lack %q:\n%s", name, want, res.stderr)
			}
		}
		files := embeddedTemplate(t, name)
		for _, want := range wants[:2] {
			// The address and the scopes come from the starter: its README and
			// its code must name the same ones.
			value := strings.SplitN(want, " ", 2)[1]
			found := false
			for _, part := range strings.Split(value, ",") {
				found = false
				for _, data := range files {
					if strings.Contains(string(data), part) {
						found = true
					}
				}
				if !found {
					t.Errorf("%s: the starter does not name %q any more; update the next steps in init.go", name, part)
				}
			}
		}
	}
}
