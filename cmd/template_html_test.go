package cmd

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// hostileEmail is an address that LumoAuth accepts (the part before the @ is a
// quoted string). It must reach a page as text, never as a tag.
const hostileEmail = `"<img/src=x/onerror=alert(1)>"@example.com`

// A value inside an HTML string of a template goes through the escaping
// function of its language. A new starter in a language that this test does
// not know fails until it is added here.
func TestTemplatesEscapeEveryValueInHTML(t *testing.T) {
	type rule struct {
		// hole finds the values that are put into a string, in group 1.
		hole *regexp.Regexp
		// safe matches a value that is escaped, or that is a constant of the template.
		safe *regexp.Regexp
	}
	rules := map[string]rule{
		".js":  {regexp.MustCompile(`\$\{((?:[^{}]|\{[^{}]*\})*)\}`), regexp.MustCompile(`^(escapeHtml\(.*\)|html)$`)},
		".py":  {regexp.MustCompile(`\{([^{}]*)\}`), regexp.MustCompile(`^(escape\(.*\)|name)$`)},
		".go":  {regexp.MustCompile(`(%[sv])`), nil},
		".tsx": {},
	}
	dangerousReact := regexp.MustCompile(`dangerouslySetInnerHTML|innerHTML|document\.write`)
	tag := regexp.MustCompile(`</?(h1|body|a|p|div|title|html)\b`)

	err := fs.WalkDir(initTemplates, "templates/init", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		name := strings.TrimSuffix(filepath.Base(path), ".tmpl")
		src := mustTemplate(t, strings.TrimPrefix(path, "templates/init/"))
		ext := filepath.Ext(name)
		if ext == ".tsx" {
			// React escapes the values itself, unless it is told not to.
			if m := dangerousReact.FindString(src); m != "" {
				t.Errorf("%s: %s puts unescaped text into the page", path, m)
			}
			return nil
		}
		r, known := rules[ext]
		if !known {
			if ext != ".md" && tag.MatchString(src) {
				t.Errorf("%s builds HTML in a language that this test does not check", path)
			}
			return nil
		}
		for i, line := range strings.Split(src, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || !tag.MatchString(line) {
				continue
			}
			for _, m := range r.hole.FindAllStringSubmatch(line, -1) {
				if ext == ".go" {
					// The arguments follow the template string.
					rest := strings.Join(strings.Split(src, "\n")[i:], "\n")
					if !regexp.MustCompile("^[^`]*`, html\\.EscapeString\\(\\w+\\)\\)").MatchString(rest) {
						t.Errorf("%s:%d puts a value into HTML without html.EscapeString: %s", path, i+1, trimmed)
					}
					continue
				}
				if !r.safe.MatchString(strings.TrimSpace(m[1])) {
					t.Errorf("%s:%d puts %q into HTML unescaped: %s", path, i+1, m[1], trimmed)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// `name` is safe in the FastAPI starter only because of this line.
	if !strings.Contains(mustTemplate(t, "fastapi/main.py"), "name = escape(user.email or user.sub)") {
		t.Error("fastapi/main.py: the name on the page must come from escape()")
	}
}

// assertHostileEmailIsText checks the page that a starter makes for a person
// with hostileEmail, and its Content-Security-Policy.
func assertHostileEmailIsText(t *testing.T, out string) {
	t.Helper()
	if strings.Contains(out, "<img") {
		t.Errorf("the email address became a tag:\n%s", out)
	}
	if !strings.Contains(out, "onerror=alert(1)") {
		t.Errorf("the page does not show the email address:\n%s", out)
	}
	for _, want := range []string{"default-src 'none'", "frame-ancestors 'none'"} {
		if !strings.Contains(out, want) {
			t.Errorf("the page lacks %q in its Content-Security-Policy:\n%s", want, out)
		}
	}
	// Only same-origin forms: the starter's page itself posts nowhere else.
	if strings.Contains(out, "unsafe-inline") {
		t.Errorf("the policy must not allow inline scripts:\n%s", out)
	}
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// runExpressStarter runs server.js with stand-ins for its packages. It prints
// the page for a person with hostileEmail, then "trust proxy=…" and "secure=…".
func runExpressStarter(t *testing.T, env ...string) (string, error) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found")
	}
	dir := t.TempDir()
	pkg := func(name string) string { return `{"name":"` + name + `","type":"module","main":"index.js"}` }
	writeFiles(t, dir, map[string]string{
		"package.json":                                `{"type":"module"}`,
		"server.js":                                   mustTemplate(t, "express/server.js"),
		"node_modules/dotenv/package.json":            `{"name":"dotenv","type":"module","exports":{"./config":"./config.js"}}`,
		"node_modules/dotenv/config.js":               "",
		"node_modules/cookie-parser/package.json":     pkg("cookie-parser"),
		"node_modules/cookie-parser/index.js":         "export default () => 'cookies';",
		"node_modules/express-session/package.json":   pkg("express-session"),
		"node_modules/express-session/index.js":       "export default (o) => { console.log('secure=' + o.cookie.secure); return 'session'; };",
		"node_modules/@lumoauth/express/package.json": pkg("@lumoauth/express"),
		"node_modules/@lumoauth/express/index.js":     "export const lumoAuthMiddleware = () => 'auth'; export const requireAuth = () => 'gate';",
		"node_modules/express/package.json":           pkg("express"),
		"node_modules/express/index.js": `const routes = {};
export default () => ({
  set: (name, value) => console.log(name + '=' + JSON.stringify(value)),
  use() {},
  get: (path, ...handlers) => { routes[path] = handlers.at(-1); },
  listen() {
    const res = { set(h) { console.log(JSON.stringify(h)); return res; }, type: () => res, send: (b) => console.log(b), redirect: (to) => console.log('redirect ' + to) };
    routes['/']({ user: { sub: 'u1', email: process.env.HOSTILE } }, res);
    routes['/']({ user: { sub: process.env.HOSTILE } }, res);
  },
});
`,
	})
	cmd := exec.Command(node, "server.js")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), append([]string{"HOSTILE=" + hostileEmail, "PORT=3000", "APP_URL=", "TRUST_PROXY="}, env...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestExpressStarterShowsAHostileEmailAsText(t *testing.T) {
	out, err := runExpressStarter(t)
	if err != nil {
		t.Fatalf("server.js: %v\n%s", err, out)
	}
	assertHostileEmailIsText(t, out)
}

// The proxy is a setting. Without it no forwarded header counts, and "true"
// (trust every client) is refused.
func TestExpressStarterProxyAndCookieSettings(t *testing.T) {
	for _, tc := range []struct {
		name         string
		env          []string
		want, absent string
	}{
		{"localhost", nil, "secure=false", "trust proxy"},
		{"https without a proxy", []string{"APP_URL=https://app.example.com"}, "secure=true", "trust proxy="},
		{"http on a public name", []string{"APP_URL=http://app.example.com"}, "secure=true", "trust proxy="},
		{"a look-alike of localhost", []string{"APP_URL=http://localhost.example.com"}, "secure=true", "trust proxy="},
		{"one proxy", []string{"APP_URL=https://app.example.com", "TRUST_PROXY=1"}, "trust proxy=1", "TRUST_PROXY is empty"},
		{"a named proxy", []string{"APP_URL=https://app.example.com", "TRUST_PROXY=10.0.0.5"}, `trust proxy="10.0.0.5"`, "TRUST_PROXY is empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runExpressStarter(t, tc.env...)
			if err != nil {
				t.Fatalf("server.js: %v\n%s", err, out)
			}
			if !strings.Contains(out, tc.want) || strings.Contains(out, tc.absent) {
				t.Errorf("want %q and not %q in:\n%s", tc.want, tc.absent, out)
			}
		})
	}
	if out, err := runExpressStarter(t, "TRUST_PROXY=true"); err == nil || !strings.Contains(out, "trusts every client") {
		t.Errorf("TRUST_PROXY=true must be refused, got err=%v:\n%s", err, out)
	}
}

// runFastAPIStarter runs main.py with stand-ins for its packages.
func runFastAPIStarter(t *testing.T, env ...string) string {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found")
	}
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"main.py": mustTemplate(t, "fastapi/main.py"),
		"check.py": `import os, sys, types

class Anything:
    def __init__(self, *args, **kwargs):
        self.args, self.headers = args, kwargs.get("headers")

class FastAPI:
    def add_middleware(self, cls, **options):
        print("https_only=" + str(options["https_only"]))
    def include_router(self, *args, **kwargs):
        pass
    def get(self, *args, **kwargs):
        return lambda handler: handler

def module(name, **members):
    sys.modules[name] = types.ModuleType(name)
    sys.modules[name].__dict__.update(members)

class User:
    def __init__(self, sub, email=None):
        self.sub, self.email = sub, email

module("dotenv", load_dotenv=lambda: None)
module("fastapi", FastAPI=FastAPI, Depends=lambda d=None: None, Request=object)
module("fastapi.responses", HTMLResponse=Anything, RedirectResponse=Anything)
module("starlette")
module("starlette.middleware")
module("starlette.middleware.sessions", SessionMiddleware=object)
module("lumoauth")
module("lumoauth.fastapi", lumo_auth_router=lambda **k: None, get_current_user=None, require_auth=lambda: None, User=User)

import main
for user in (User("u1", os.environ["HOSTILE"]), User(os.environ["HOSTILE"])):
    page = main.root(None, user)
    print(page.headers, page.args[0])
`,
	})
	cmd := exec.Command(python, "check.py")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), append([]string{"HOSTILE=" + hostileEmail, "APP_URL=", "SESSION_SECRET=s", "LUMOAUTH_URL=https://lumo.example", "LUMOAUTH_ORG_ID=acme", "LUMOAUTH_CLIENT_ID=c"}, env...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("main.py: %v\n%s", err, out)
	}
	return string(out)
}

func TestFastAPIStarterShowsAHostileEmailAsText(t *testing.T) {
	assertHostileEmailIsText(t, runFastAPIStarter(t))
}

func TestFastAPIStarterSessionCookieIsSecureExceptOnLocalhost(t *testing.T) {
	for appURL, want := range map[string]string{
		"":                             "https_only=False",
		"http://localhost:3000":        "https_only=False",
		"http://127.0.0.1:3000/":       "https_only=False",
		"https://app.example.com":      "https_only=True",
		"http://app.example.com":       "https_only=True",
		"http://localhost.example.com": "https_only=True",
	} {
		if out := runFastAPIStarter(t, "APP_URL="+appURL); !strings.Contains(out, want) {
			t.Errorf("APP_URL=%q: want %s, got:\n%s", appURL, want, out)
		}
	}
}
