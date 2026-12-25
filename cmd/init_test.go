package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestLocalSDKRewrite(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		data, err := initTemplates.ReadFile("templates/init/" + path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	cases := []struct {
		name string
		sdk  *localSDK
		tmpl string
		rel  string
		want string
		gone string
	}{
		{
			name: "next",
			sdk: &localSDK{framework: "next", root: "/src/lumo", npmDeps: [][2]string{
				{"@lumoauth/nextjs", "file:./vendor/lumoauth-nextjs-1.0.0.tgz"},
				{"@lumoauth/shared", "file:./vendor/lumoauth-shared-1.0.0.tgz"},
			}},
			tmpl: "next/package.json", rel: "package.json",
			want: `"@lumoauth/shared": "file:./vendor/lumoauth-shared-1.0.0.tgz",`,
			gone: `"@lumoauth/nextjs": "^1.8.1"`,
		},
		{
			name: "express",
			sdk: &localSDK{framework: "express", root: "/src/lumo", npmDeps: [][2]string{
				{"@lumoauth/express", "file:./vendor/lumoauth-express-1.0.0.tgz"},
			}},
			tmpl: "express/package.json", rel: "package.json",
			want: `"@lumoauth/express": "file:./vendor/lumoauth-express-1.0.0.tgz"`,
			gone: `"@lumoauth/express": "^1.8.1"`,
		},
		{
			name: "fastapi",
			sdk:  &localSDK{framework: "fastapi", root: "/src/lumo"},
			tmpl: "fastapi/requirements.txt", rel: "requirements.txt",
			want: "lumoauth[fastapi] @ file:///src/lumo/sdk-python",
			gone: "lumoauth[fastapi]>=",
		},
		{
			name: "go",
			sdk:  &localSDK{framework: "go", root: "/src/lumo"},
			tmpl: "go/go.mod.tmpl", rel: "go.mod",
			want: "replace github.com/lumoauth/lumo-auth-go/v2 => /src/lumo/sdk-go",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.sdk.rewrite(tc.rel, read(tc.tmpl))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(got, tc.want) {
				t.Errorf("missing %q in:\n%s", tc.want, got)
			}
			if tc.gone != "" && strings.Contains(got, tc.gone) {
				t.Errorf("registry dependency %q survived in:\n%s", tc.gone, got)
			}
		})
	}
}

// Sign-out of every starter ends the LumoAuth session and returns to the app:
// the SDK releases that the starters pin do that themselves, with the app's
// address as the post-logout redirect URI.
func TestTemplatesEndTheLumoAuthSession(t *testing.T) {
	for path, wants := range map[string][]string{
		"express/server.js":        {"postLogoutRedirect: `${appUrl.origin}/`", `<a href="/auth/logout">`},
		"express/package.json":     {`"@lumoauth/express": "^1.8.1"`},
		"fastapi/main.py":          {`post_logout_redirect=f"{APP_URL}/"`, `<a href="/auth/logout">`},
		"fastapi/requirements.txt": {"lumoauth[fastapi]>=1.8.0"},
		"go/main.go.tmpl":          {`PostLogoutRedirect:   appURL + "/"`, `r.Get("/signout", auth.LogoutHandler())`, `r.Post("/signout", auth.LogoutHandler())`},
		"go/go.mod.tmpl":           {"github.com/lumoauth/lumo-auth-go/v2 v2.0.0"},
		"go/go.sum":                {"github.com/lumoauth/lumo-auth-go/v2 v2.0.0 h1:", "github.com/lumoauth/lumo-auth-go/v2 v2.0.0/go.mod h1:"},
		"next/package.json":        {`"@lumoauth/nextjs": "^1.8.1"`, `"next": "^16.`},
		"next/app/page.tsx":        {"/register`", "<SignIn signUpUrl={signUpUrl} />"},
	} {
		src := mustTemplate(t, path)
		for _, want := range wants {
			if !strings.Contains(src, want) {
				t.Errorf("%s lacks %q", path, want)
			}
		}
	}
	for _, d := range []string{"express", "fastapi", "go"} {
		if env := mustTemplate(t, d+"/.env"); !strings.Contains(env, "APP_URL=http://localhost:3000") {
			t.Errorf("%s/.env lacks APP_URL", d)
		}
	}
	for _, d := range []string{"express", "fastapi", "go", "next"} {
		if readme := mustTemplate(t, d+"/README.md"); !strings.Contains(readme, "Post-logout redirect URIs") {
			t.Errorf("%s/README.md must say how to register the post-logout address", d)
		}
	}
}

// The Go starter builds against the version that it pins: the import path,
// the requirement, the checksums and the path that --sdk-path replaces all
// name the same module (with the major version that Go asks for from v2
// on). It reads the names that this version of the SDK reads.
func TestGoStarterNamesOneModuleAndTheNamesOfItsVersion(t *testing.T) {
	mod := mustTemplate(t, "go/go.mod.tmpl")
	required := regexp.MustCompile(`(github\.com/lumoauth/lumo-auth-go(?:/v\d+)?) (v\d+\.\d+\.\d+)`).FindStringSubmatch(mod)
	if required == nil {
		t.Fatalf("go.mod.tmpl requires no lumo-auth-go:\n%s", mod)
	}
	module, version := required[1], required[2]
	if major := strings.SplitN(version, ".", 2)[0]; major != "v0" && major != "v1" && !strings.HasSuffix(module, "/"+major) {
		t.Errorf("version %s needs the module path to end in /%s, got %s", version, major, module)
	}
	main := mustTemplate(t, "go/main.go.tmpl")
	if !strings.Contains(main, `lumoauth "`+module+`"`) {
		t.Errorf("main.go.tmpl must import %s", module)
	}
	sum := mustTemplate(t, "go/go.sum")
	if !strings.Contains(sum, module+" "+version+" h1:") || !strings.Contains(sum, module+" "+version+"/go.mod h1:") {
		t.Errorf("go.sum lacks the checksums of %s %s", module, version)
	}
	replaced, err := (&localSDK{framework: "go", root: "/src/lumo"}).rewrite("go.mod", mod)
	if err != nil || !strings.Contains(replaced, "replace "+module+" => /src/lumo/sdk-go") {
		t.Errorf("--sdk-path must replace %s: %v\n%s", module, err, replaced)
	}
	for _, name := range []string{"LUMOAUTH_URL", "LUMOAUTH_ORG_ID", "LUMOAUTH_CLIENT_ID", "LUMOAUTH_CLIENT_SECRET"} {
		if strings.Count(main, `"`+name+`"`) != 1 {
			t.Errorf("main.go.tmpl must read %s once, found %d", name, strings.Count(main, `"`+name+`"`))
		}
		if !strings.Contains(mustTemplate(t, "go/.env"), name+"=") {
			t.Errorf("go/.env lacks %s", name)
		}
	}
	if strings.Contains(main, `"LUMO_`) {
		t.Error("a new project reads only the LUMOAUTH_ names")
	}
}

func mustTemplate(t *testing.T, path string) string {
	t.Helper()
	data, err := initTemplates.ReadFile("templates/init/" + path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// The starter's .env gets the organization and the region that every other
// command uses: flags, then the environment, then the active profile.
func TestInitFillsTheEnvironmentFromTheConfiguration(t *testing.T) {
	t.Setenv("LUMO_CONFIG_DIR", t.TempDir())
	t.Setenv("LUMO_ORG", "acme-eu")
	t.Setenv("LUMO_BASE_URL", "https://eu.app.lumoauth.dev")
	t.Setenv("LUMO_SDK_PATH", "")
	run := func(args ...string) string {
		dir := t.TempDir()
		resetCommandFlags(rootCmd)
		rootCmd.SetArgs(append([]string{"init", "--framework", "express", "--dir", dir}, args...))
		defer func() { rootCmd.SetArgs(nil); resetCommandFlags(rootCmd) }()
		if err := rootCmd.Execute(); err != nil {
			t.Fatal(err)
		}
		env, err := os.ReadFile(filepath.Join(dir, ".env"))
		if err != nil {
			t.Fatal(err)
		}
		return string(env)
	}
	if env := run(); !strings.Contains(env, "LUMOAUTH_URL=https://eu.app.lumoauth.dev\nLUMOAUTH_ORG_ID=acme-eu\n") {
		t.Errorf("environment ignored:\n%s", env)
	}
	if env := run("--org", "other", "--base-url", "https://lumo.example"); !strings.Contains(env, "LUMOAUTH_URL=https://lumo.example\nLUMOAUTH_ORG_ID=other\n") {
		t.Errorf("flags ignored:\n%s", env)
	}
}

func TestInitAgentStarterHoldsNoSecretAndEndsAtARefusal(t *testing.T) {
	t.Setenv("LUMO_CONFIG_DIR", t.TempDir())
	t.Setenv("LUMOAUTH_ORG_ID", "acme")
	t.Setenv("LUMOAUTH_URL", "https://app.lumoauth.dev")
	t.Setenv("LUMOAUTH_SDK_PATH", "")
	dir := t.TempDir()
	resetCommandFlags(rootCmd)
	rootCmd.SetArgs([]string{"init", "--framework", "agent", "--dir", dir})
	defer func() { rootCmd.SetArgs(nil); resetCommandFlags(rootCmd) }()
	if err := rootCmd.Execute(); err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	env := read(".env")
	if !strings.Contains(env, "LUMOAUTH_URL=https://app.lumoauth.dev\nLUMOAUTH_ORG_ID=acme\n") {
		t.Errorf(".env:\n%s", env)
	}
	for _, secret := range []string{"SECRET", "API_KEY", "TOKEN", "PRIVATE"} {
		for _, line := range strings.Split(env, "\n") {
			if !strings.HasPrefix(line, "#") && strings.Contains(line, secret) {
				t.Errorf(".env of the agent starter must hold no secret, found %q", line)
			}
		}
	}
	agent := read("agent.py")
	for _, want := range []string{"dpop=True", "agent.ask(", "payments:refund", "lumo agents enroll"} {
		if !strings.Contains(agent, want) {
			t.Errorf("agent.py must contain %q", want)
		}
	}
	if strings.Contains(agent, "client_secret") || strings.Contains(agent, "api_key") {
		t.Error("the agent starter must use no stored secret")
	}
	if !strings.Contains(read("README.md"), "Refused: payments:refund") || !strings.Contains(read(".gitignore"), ".venv") {
		t.Error("README or .gitignore is incomplete")
	}
	sdk := &localSDK{framework: "agent", root: "/src/lumo"}
	if out, err := sdk.rewrite("requirements.txt", read("requirements.txt")); err != nil || !strings.Contains(out, "lumoauth[dpop] @ file:///src/lumo/sdk-python") {
		t.Errorf("local SDK rewrite: %q %v", out, err)
	}
}
