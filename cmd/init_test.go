package cmd

import (
	"os"
	"path/filepath"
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
			want: "replace github.com/lumoauth/lumo-auth-go => /src/lumo/sdk-go",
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
		"go/go.mod.tmpl":           {"github.com/lumoauth/lumo-auth-go v1.8.0"},
		"go/go.sum":                {"github.com/lumoauth/lumo-auth-go v1.8.0 h1:", "github.com/lumoauth/lumo-auth-go v1.8.0/go.mod h1:"},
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
	if env := run(); !strings.Contains(env, "LUMO_BASE_URL=https://eu.app.lumoauth.dev\nLUMO_ORG_ID=acme-eu\n") {
		t.Errorf("environment ignored:\n%s", env)
	}
	if env := run("--org", "other", "--base-url", "https://lumo.example"); !strings.Contains(env, "LUMO_BASE_URL=https://lumo.example\nLUMO_ORG_ID=other\n") {
		t.Errorf("flags ignored:\n%s", env)
	}
}
