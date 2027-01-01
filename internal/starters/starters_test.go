package starters

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestBuildTurnsAStarterIntoATemplate(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"README.md": "# Demo\n\nFrom the root of the examples repository:\n\n```bash\ncd starters/demo\ncp .env.example .env.local\nnpm install\n```\n\n" +
			"See [the recipe](../../recipes/mcp-servers/register/), [a sibling](../other/), [the code](src/server.ts), [a site](https://example.com/x) and [below](#files).\n",
		".env.example":            "# Copy this file to .env.local and fill in the values from your LumoAuth organization.\nNEXT_PUBLIC_LUMOAUTH_DOMAIN=https://app.lumoauth.dev\nNEXT_PUBLIC_LUMOAUTH_ORG_ID=acme-corp\nLUMOAUTH_URL=https://app.lumoauth.dev\nLUMOAUTH_ORG_ID=acme-corp\nNEXT_PUBLIC_LUMOAUTH_CLIENT_ID=\nLUMOAUTH_MCP_SERVER_KEY=lmsk_your_server_key\nPORT=3000\n",
		".gitignore":              ".env\nnode_modules/\n",
		"starter.json":            `{"run": "cd starters/demo && cp .env.example .env.local && npm install"}`,
		"package.json":            `{"name": "demo"}`,
		"package-lock.json":       "{}",
		"src/server.ts":           "export {};\n",
		".env":                    "LUMOAUTH_MCP_SERVER_KEY=lmsk_a_real_key\n",
		".env.local":              "SECRET=1\n",
		"node_modules/x/index.js": "x",
		".next/cache":             "x",
		"npm-debug.log":           "x",
	})
	files, err := Build(dir, "demo")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(Paths(files), " "); got != ".env.example .env.local README.md gitignore.tmpl package.json src/server.ts" {
		t.Fatalf("files = %s", got)
	}

	example := string(files[".env.example"])
	for _, want := range []string{
		"NEXT_PUBLIC_LUMOAUTH_DOMAIN=__LUMO_BASE_URL__\n", "NEXT_PUBLIC_LUMOAUTH_ORG_ID=__LUMO_ORG_ID__\n",
		"LUMOAUTH_URL=__LUMO_BASE_URL__\n", "LUMOAUTH_ORG_ID=__LUMO_ORG_ID__\n",
		// Every other variable keeps the value of the source.
		"NEXT_PUBLIC_LUMOAUTH_CLIENT_ID=\n", "LUMOAUTH_MCP_SERVER_KEY=lmsk_your_server_key\n", "PORT=3000\n",
		"# Copy this file to .env.local",
	} {
		if !strings.Contains(example, want) {
			t.Errorf(".env.example lacks %q:\n%s", want, example)
		}
	}
	// The file that the starter reads is the example without the line that
	// says to copy it, and never the person's own file with its secrets.
	local := string(files[".env.local"])
	if strings.Contains(local, "Copy this file") || strings.Contains(local, "SECRET=1") || !strings.Contains(local, "LUMOAUTH_ORG_ID=__LUMO_ORG_ID__\n") {
		t.Errorf(".env.local:\n%s", local)
	}
	for name, data := range files {
		if strings.Contains(string(data), "lmsk_a_real_key") {
			t.Errorf("%s holds the key of the person's own .env", name)
		}
	}

	readme := string(files["README.md"])
	for _, want := range []string{
		"In the folder of the project:",
		"](https://examples.lumoauth.dev/recipes/mcp-servers/register/)",
		"](https://examples.lumoauth.dev/starters/other/)",
		"](src/server.ts)", "](https://example.com/x)", "](#files)",
		"cp .env.example .env.local\nnpm install",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md lacks %q:\n%s", want, readme)
		}
	}
	if strings.Contains(readme, "cd starters/") || strings.Contains(readme, "examples repository") {
		t.Errorf("README.md still speaks about the examples repository:\n%s", readme)
	}
	if string(files["gitignore.tmpl"]) != ".env\nnode_modules/\n" {
		t.Errorf("gitignore.tmpl = %q", files["gitignore.tmpl"])
	}
}

func TestBuildWritesOnlyTheExampleWhenNoCopyIsNamed(t *testing.T) {
	dir := writeTree(t, map[string]string{"README.md": "# Demo\n", ".env.example": "LUMOAUTH_ORG_ID=acme-corp\n"})
	files, err := Build(dir, "demo")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(Paths(files), " "); got != ".env.example README.md" {
		t.Errorf("files = %s", got)
	}
}

// A starter with a setup step of its own (`npx lumoauth init`) gets the
// organization and the address only. The step never changes an entry that
// the file holds, also an empty one, so a copy of the whole example would
// leave the client ID and the secret empty for good.
func TestBuildLeavesTheOtherEntriesToTheSetupStep(t *testing.T) {
	example := "# `npx lumoauth init` writes every LumoAuth line of this file to .env.local.\n" +
		"LUMOAUTH_URL=https://app.lumoauth.dev\nLUMOAUTH_ORG_ID=\nLUMOAUTH_HOME=.lumoauth\n" +
		"NEXT_PUBLIC_LUMOAUTH_URL=https://app.lumoauth.dev\nNEXT_PUBLIC_LUMOAUTH_ORG_ID=\n" +
		"NEXT_PUBLIC_LUMOAUTH_CLIENT_ID=\nLUMOAUTH_SECRET=\n# AI_GATEWAY_API_KEY=\n"
	for _, tc := range []struct{ name, packageJSON, target string }{
		{"next", `{"dependencies": {"next": "^16.0.0"}}`, ".env.local"},
		{"node", `{"dependencies": {"express": "^5.0.0"}}`, ".env"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{
				"README.md":    "# Demo\n\n```bash\nnpx lumoauth init\nnpm run dev\n```\n",
				".env.example": example,
				"package.json": tc.packageJSON,
				// An old instruction to copy the example does not bring the whole example back.
				"starter.json": `{"run": "cp .env.example .env.local && npm run dev"}`,
			})
			files, err := Build(dir, "demo")
			if err != nil {
				t.Fatal(err)
			}
			want := setupHint + "LUMOAUTH_URL=__LUMO_BASE_URL__\nLUMOAUTH_ORG_ID=__LUMO_ORG_ID__\n" +
				"NEXT_PUBLIC_LUMOAUTH_URL=__LUMO_BASE_URL__\nNEXT_PUBLIC_LUMOAUTH_ORG_ID=__LUMO_ORG_ID__\n"
			if got := string(files[tc.target]); got != want {
				t.Errorf("%s =\n%s\nwant\n%s", tc.target, got, want)
			}
			for _, other := range []string{".env", ".env.local"} {
				if _, ok := files[other]; ok && other != tc.target {
					t.Errorf("%s must not be written", other)
				}
			}
			// The example keeps every name, for a deployment.
			if !strings.Contains(string(files[".env.example"]), "LUMOAUTH_SECRET=\n") {
				t.Errorf(".env.example lost an entry:\n%s", files[".env.example"])
			}
		})
	}
}

// A README that starts with the command that creates the project: in a
// project of `lumo init` the first step is the install.
func TestBuildRewritesTheCreateCommand(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"README.md": "# Demo\n\n```bash\nnpx create-lumo-agent my-agent\ncd my-agent\nnpx lumoauth init\nnpm run dev\n```\n\n" +
			"In a checkout of the examples repository, the first two lines are `cd starters/demo` and `npm install`.\n",
	})
	files, err := Build(dir, "demo")
	if err != nil {
		t.Fatal(err)
	}
	want := "# Demo\n\n```bash\nnpm install\nnpx lumoauth init\nnpm run dev\n```\n\nRun the commands in the folder of the project.\n"
	if got := string(files["README.md"]); got != want {
		t.Errorf("README.md =\n%s\nwant\n%s", got, want)
	}
}

func TestBuildRefusesNamesThatItCannotEmbed(t *testing.T) {
	for _, name := range []string{"main.go", "go.mod", "sub/.gitignore", "page.tmpl", "gitignore"} {
		dir := writeTree(t, map[string]string{"README.md": "# Demo\n", name: "x"})
		if _, err := Build(dir, "demo"); err == nil {
			t.Errorf("a starter with %s must be refused", name)
		}
	}
	if _, err := Build(filepath.Join(t.TempDir(), "missing"), "demo"); err == nil {
		t.Error("a missing folder must be refused")
	}
	if _, err := Build(t.TempDir(), "demo"); err == nil {
		t.Error("an empty folder must be refused")
	}
}

func TestDiffNamesEachDifference(t *testing.T) {
	want := map[string][]byte{"a": []byte("1"), "b": []byte("2"), "c": []byte("3")}
	got := map[string][]byte{"a": []byte("1"), "b": []byte("changed"), "d": []byte("4")}
	diffs := strings.Join(Diff(want, got), "\n")
	for _, line := range []string{"differs from the source: b", "missing in the copy: c", "not in the source any more: d"} {
		if !strings.Contains(diffs, line) {
			t.Errorf("Diff lacks %q:\n%s", line, diffs)
		}
	}
	if strings.Contains(diffs, ": a") {
		t.Errorf("an equal file is no difference:\n%s", diffs)
	}
	if len(Diff(want, want)) != 0 {
		t.Error("equal templates have no difference")
	}
}

func TestWriteReplacesTheTemplateFolder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mcp-ts")
	if err := Write(dir, map[string][]byte{"old.txt": []byte("old")}); err != nil {
		t.Fatal(err)
	}
	if err := Write(dir, map[string][]byte{"src/new.ts": []byte("new")}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "old.txt")); err == nil {
		t.Error("a file that left the source must leave the copy")
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "src", "new.ts")); err != nil || string(raw) != "new" {
		t.Errorf("new file: %q %v", raw, err)
	}
}
