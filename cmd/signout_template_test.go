package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Pass 3, sign-out rule: the Go starter's guard (templates/init/go/
// signout.go.tmpl) is compiled and run here against the rule: same-origin or
// typed GET signs out; cross-site, same-site or unknown GET shows the
// confirmation page and changes nothing; POST from the app's origin (or
// without Origin but same-origin) signs out; a cross-site POST is refused;
// an allowed extra origin may POST.
func TestGoTemplateSignOutGuard(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not found")
	}
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module signoutguard\n\ngo 1.22\n")
	write("signout.go", mustTemplate(t, "go/signout.go.tmpl"))
	write("guard_test.go", `package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRule(t *testing.T) {
	signedOut := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if signOutPaths[r.URL.Path] {
			signedOut++
		}
		w.WriteHeader(http.StatusFound)
	})
	h := signOutGuard("http://localhost:3000", []string{"https://portal.example.com", ""}, next)
	cases := []struct {
		method, path, site, origin string
		wantStatus                 int
		wantSignedOut              bool
	}{
		{"GET", "/signout", "same-origin", "", 302, true},
		{"GET", "/auth/logout", "none", "", 302, true},
		{"GET", "/signout", "cross-site", "", 200, false},
		{"GET", "/auth/logout", "same-site", "", 200, false},
		{"GET", "/signout", "", "", 200, false},
		{"POST", "/signout", "same-origin", "http://localhost:3000", 302, true},
		{"POST", "/auth/logout", "same-origin", "", 302, true},
		{"POST", "/signout", "cross-site", "https://evil.example", 403, false},
		{"POST", "/auth/logout", "", "", 403, false},
		{"POST", "/signout", "cross-site", "https://portal.example.com", 302, true},
		// Origin "null" (an app page with Referrer-Policy: no-referrer) counts
		// as a missing Origin: only Sec-Fetch-Site same-origin passes.
		{"POST", "/signout", "same-origin", "null", 302, true},
		{"POST", "/auth/logout", "cross-site", "null", 403, false},
		{"POST", "/signout", "", "null", 403, false},
		{"POST", "/signout", "same-site", "null", 403, false},
		{"PUT", "/signout", "same-origin", "http://localhost:3000", 405, false},
		{"GET", "/", "cross-site", "", 302, false},
	}
	for _, c := range cases {
		before := signedOut
		req := httptest.NewRequest(c.method, c.path, nil)
		if c.site != "" {
			req.Header.Set("Sec-Fetch-Site", c.site)
		}
		if c.origin != "" {
			req.Header.Set("Origin", c.origin)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != c.wantStatus {
			t.Errorf("%s %s site=%q origin=%q: status %d, want %d", c.method, c.path, c.site, c.origin, rec.Code, c.wantStatus)
		}
		if got := signedOut > before; got != c.wantSignedOut {
			t.Errorf("%s %s site=%q origin=%q: signed out = %v, want %v", c.method, c.path, c.site, c.origin, got, c.wantSignedOut)
		}
		if c.wantStatus == 200 {
			body := rec.Body.String()
			if !strings.Contains(body, "<form method=\"post\" action=\""+c.path+"\">") {
				t.Errorf("%s: confirmation page must POST to the same route:\n%s", c.path, body)
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Location") != "" {
				t.Errorf("%s: confirmation page headers %v", c.path, rec.Header())
			}
			// With no-referrer the page's own POST would carry Origin: null.
			if rec.Header().Get("Referrer-Policy") != "same-origin" {
				t.Errorf("%s: confirmation page Referrer-Policy = %q, want same-origin", c.path, rec.Header().Get("Referrer-Policy"))
			}
			// form-action would block the redirect to LumoAuth after the
			// button's POST (Chromium checks it on every redirect).
			if strings.Contains(rec.Header().Get("Content-Security-Policy"), "form-action") {
				t.Errorf("%s: the confirmation page must not restrict form-action", c.path)
			}
		}
	}
}
`)
	cmd := exec.Command(goBin, "test", "-count=1", "./...")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOWORK=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the guard of the Go starter breaks the sign-out rule:\n%s", out)
	}
	if !strings.Contains(string(out), "ok") {
		t.Fatalf("unexpected output:\n%s", out)
	}
}

// Pass 3, sign-out rule: the Express and FastAPI starters guard their
// sign-out routes the same way (checked by content here and live in a
// browser), and the Go starter wraps its handler in the guard.
func TestStarterSignOutRoutesAreGuarded(t *testing.T) {
	express := mustTemplate(t, "express/server.js")
	for _, want := range []string{
		`app.all("/auth/logout", (req, res, next) => {`,
		`if (site === "same-origin" || site === "none") return next();`,
		`<form method="post" action="/auth/logout">`,
		`"Cache-Control": "no-store"`,
		`const origin = req.get("origin") === "null" ? undefined : req.get("origin");`,
		`if (origin ? signOutOrigins.has(origin) : site === "same-origin") return next();`,
		`"Referrer-Policy": "same-origin"`,
		`res.status(403)`,
		`process.env.SIGNOUT_ALLOWED_ORIGINS`,
	} {
		if !strings.Contains(express, want) {
			t.Errorf("express/server.js lacks %q", want)
		}
	}
	// The guard must run before the SDK's /auth/logout.
	if strings.Index(express, `app.all("/auth/logout"`) > strings.Index(express, "app.use(lumoAuthMiddleware(") {
		t.Errorf("express/server.js: the sign-out guard must be registered before lumoAuthMiddleware")
	}

	fastapi := mustTemplate(t, "fastapi/main.py")
	for _, want := range []string{
		`SIGN_OUT_PATHS = {"/signout", "/auth/logout"}`,
		`@app.middleware("http")`,
		`if site in ("same-origin", "none"):`,
		`<form method="post" action="{path}">`,
		`"Cache-Control": "no-store"`,
		`origin = request.headers.get("origin")`,
		`if origin == "null":`,
		`if (origin in SIGN_OUT_ORIGINS) if origin else site == "same-origin":`,
		`"Referrer-Policy": "same-origin"`,
		`status_code=403`,
		`@app.api_route("/signout", methods=["GET", "POST"])`,
		`SIGNOUT_ALLOWED_ORIGINS`,
	} {
		if !strings.Contains(fastapi, want) {
			t.Errorf("fastapi/main.py lacks %q", want)
		}
	}

	// form-action on the confirmation page blocks the redirect to LumoAuth
	// after its POST (seen in Chromium during the live check).
	for name, src := range map[string]string{"express/server.js": express, "fastapi/main.py": fastapi} {
		if strings.Contains(src, "form-action") && !strings.Contains(src, "No form-action") {
			t.Errorf("%s: the confirmation page must not restrict form-action", name)
		}
		if strings.Contains(src, "form-action 'self'") {
			t.Errorf("%s: the confirmation page must not restrict form-action", name)
		}
	}

	goMain := mustTemplate(t, "go/main.go.tmpl")
	for _, want := range []string{
		`handler := signOutGuard(appURL, strings.Split(os.Getenv("SIGNOUT_ALLOWED_ORIGINS"), ","), r)`,
		`http.ListenAndServe(":"+port, handler)`,
		`r.Post("/signout", signOut)`,
	} {
		if !strings.Contains(goMain, want) {
			t.Errorf("go/main.go.tmpl lacks %q", want)
		}
	}
	for _, d := range []string{"express", "fastapi", "go"} {
		if env := mustTemplate(t, d+"/.env"); !strings.Contains(env, "SIGNOUT_ALLOWED_ORIGINS=") {
			t.Errorf("%s/.env lacks SIGNOUT_ALLOWED_ORIGINS", d)
		}
		if readme := mustTemplate(t, d+"/README.md"); !strings.Contains(readme, "## Sign-out protection") {
			t.Errorf("%s/README.md lacks the sign-out protection section", d)
		}
	}
}
