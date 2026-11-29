package cmd

import (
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
			gone: `"@lumoauth/nextjs": "^1.0.0"`,
		},
		{
			name: "express",
			sdk: &localSDK{framework: "express", root: "/src/lumo", npmDeps: [][2]string{
				{"@lumoauth/express", "file:./vendor/lumoauth-express-1.0.0.tgz"},
			}},
			tmpl: "express/package.json", rel: "package.json",
			want: `"@lumoauth/express": "file:./vendor/lumoauth-express-1.0.0.tgz"`,
			gone: `"@lumoauth/express": "^1.7.0"`,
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

// CLI-16: the Express starter signs the person out at LumoAuth too. With a
// relative postLogoutRedirect, @lumoauth/express 1.7.0 clears only the
// app's session, so the template passes an absolute address.
func TestExpressTemplateEndsTheLumoAuthSession(t *testing.T) {
	server := mustTemplate(t, "express/server.js")
	for _, want := range []string{
		"postLogoutRedirect: `${appUrl}/`",
		"process.env.APP_URL || `http://localhost:${port}`",
	} {
		if !strings.Contains(server, want) {
			t.Errorf("express/server.js lacks %q", want)
		}
	}
	if env := mustTemplate(t, "express/.env"); !strings.Contains(env, "APP_URL=http://localhost:3000") {
		t.Errorf("express/.env lacks APP_URL")
	}
	if pkg := mustTemplate(t, "express/package.json"); !strings.Contains(pkg, `"@lumoauth/express": "^1.7.0"`) {
		t.Errorf("express/package.json must need @lumoauth/express 1.7.0 or later")
	}
	if readme := mustTemplate(t, "express/README.md"); !strings.Contains(readme, "Post-logout redirect URIs") {
		t.Errorf("express/README.md must say how to register the post-logout address")
	}
}

// CLI-16: the Go starter works with lumo-auth-go v1.7.0: it tells to use
// opaque access tokens (a JWT access token does not fit in the session
// cookie) and signs out at LumoAuth through /signout, because /auth/logout
// of v1.7.0 ends only the app's session.
func TestGoTemplateWorksWithTheReleasedSDK(t *testing.T) {
	main := mustTemplate(t, "go/main.go.tmpl")
	for _, want := range []string{
		`r.Get("/signout"`,
		`<a href=\"/signout\">Sign out</a>`,
		`auth.Client().OrgPath("/oauth/logout")`,
		`"post_logout_redirect_uri": {appURL + "/"}`,
		`"id_token_hint":            {tokens.IDToken}`,
		"opaque access tokens",
	} {
		if !strings.Contains(main, want) {
			t.Errorf("go/main.go.tmpl lacks %q", want)
		}
	}
	if mod := mustTemplate(t, "go/go.mod.tmpl"); !strings.Contains(mod, "github.com/lumoauth/lumo-auth-go v1.7.0") {
		t.Errorf("go/go.mod.tmpl must require lumo-auth-go v1.7.0")
	}
	readme := mustTemplate(t, "go/README.md")
	for _, want := range []string{"Opaque tokens", "securecookie: the value is too long", "Post-logout redirect URIs", "/signout"} {
		if !strings.Contains(readme, want) {
			t.Errorf("go/README.md lacks %q", want)
		}
	}
	if env := mustTemplate(t, "go/.env"); !strings.Contains(env, "APP_URL=http://localhost:3000") {
		t.Errorf("go/.env lacks APP_URL")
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

// CLI-17: the FastAPI starter signs out at LumoAuth too: /auth/logout of
// lumoauth 1.7.0 ends only the app's session, so the page links to a
// /signout route that goes through the end-session endpoint.
func TestFastAPITemplateEndsTheLumoAuthSession(t *testing.T) {
	main := mustTemplate(t, "fastapi/main.py")
	for _, want := range []string{
		`@app.api_route("/signout", methods=["GET", "POST"])`,
		`<a href='/signout'>Sign out</a>`,
		`request.session.pop("__lumoauth", None)`,
		`"post_logout_redirect_uri": APP_URL + "/"`,
		`"id_token_hint": tokens["id_token"]`,
		`/api/v1/oauth/logout?{query}`,
	} {
		if !strings.Contains(main, want) {
			t.Errorf("fastapi/main.py lacks %q", want)
		}
	}
	if req := mustTemplate(t, "fastapi/requirements.txt"); !strings.Contains(req, "lumoauth[fastapi]>=1.7.0") {
		t.Errorf("fastapi/requirements.txt must need lumoauth 1.7.0 or later")
	}
	if env := mustTemplate(t, "fastapi/.env"); !strings.Contains(env, "APP_URL=http://localhost:3000") {
		t.Errorf("fastapi/.env lacks APP_URL")
	}
	if readme := mustTemplate(t, "fastapi/README.md"); !strings.Contains(readme, "Post-logout redirect URIs") || !strings.Contains(readme, "/signout") {
		t.Errorf("fastapi/README.md must explain /signout and the registration")
	}
}
