package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/lumoauth/cli/internal/config"
)

// runLoginAgainst runs `lumo login` against a server whose CLI client allows
// only `allowed`. It returns stderr, the scope of each device request and the
// scopes that were saved.
func runLoginAgainst(t *testing.T, allowed string, args ...string) (string, []string, []string, error) {
	t.Helper()
	t.Setenv("LUMO_CONFIG_DIR", t.TempDir())
	t.Setenv(config.EnvProfile, "")
	config.SetProfileOverride("")
	t.Setenv("LUMO_API_KEY", "")
	t.Setenv("LUMO_ORG", "")

	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/orgs/acme/api/v1/oauth/device_authorization":
			_ = r.ParseForm()
			asked = append(asked, r.Form.Get("scope"))
			for _, s := range strings.Fields(r.Form.Get("scope")) {
				if !strings.Contains(" "+allowed+" ", " "+s+" ") {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = io.WriteString(w, `{"error":"invalid_scope","error_description":"The scope '`+s+`' is not allowed for this client"}`)
					return
				}
			}
			_, _ = io.WriteString(w, `{"device_code":"d","user_code":"ABCD-EFGH","verification_uri":"https://lumo.example/device","expires_in":60,"interval":1}`)
		case "/orgs/acme/api/v1/oauth/token":
			_, _ = io.WriteString(w, `{"access_token":"at","token_type":"Bearer","expires_in":3600,"scope":"`+asked[len(asked)-1]+`"}`)
		case "/orgs/acme/api/v1/me":
			_, _ = io.WriteString(w, `{"email":"jane@acme.com"}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	old := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w
	resetCommandFlags(rootCmd)
	loginScopes = nil
	rootCmd.SetArgs(append([]string{"login", "--org", "acme", "--base-url", srv.URL, "--no-browser"}, args...))
	err := rootCmd.Execute()
	w.Close()
	os.Stderr = old
	out, _ := io.ReadAll(r)
	rootCmd.SetArgs(nil)
	resetCommandFlags(rootCmd)
	loginScopes = nil

	var saved []string
	if creds, _ := config.LoadCredentials(); creds != nil {
		saved = creds.Scopes
	}
	return string(out), asked, saved, err
}

// The CLI client of a new organization does not allow `admin`. The first
// `lumo login` signs in without it and says what is missing and where to
// allow it.
func TestLoginOfANewOrganizationWorksWithoutAdmin(t *testing.T) {
	out, asked, saved, err := runLoginAgainst(t, "openid profile email admin:users:read admin:clients:read admin:agents:read admin:analytics:read")
	if err != nil {
		t.Fatalf("login: %v\n%s", err, out)
	}
	if want := []string{"openid profile email admin", "openid profile email admin:users:read admin:clients:read admin:agents:read admin:analytics:read"}; !reflect.DeepEqual(asked, want) {
		t.Fatalf("asked for %q, want %q", asked, want)
	}
	if want := []string{"openid", "profile", "email", "admin:users:read", "admin:clients:read", "admin:agents:read", "admin:analytics:read"}; !reflect.DeepEqual(saved, want) {
		t.Fatalf("saved scopes = %v, want %v", saved, want)
	}
	for _, want := range []string{"does not allow the CLI the scope 'admin' yet", "Logged in to acme", "MCP servers and the next steps ('lumo next')", "/orgs/acme/portal/applications?tab=provided", "LumoAuth CLI (first-party) → Configuration → Allowed scopes", "lumo logout"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// A server release from before `admin:analytics:read` joined the list, or an
// organization whose administrator removed that scope from the CLI client:
// the sign-in keeps the other read scopes, and never asks for the scope alone.
func TestLoginKeepsTheReadScopesWhereTheNextStepsScopeIsNotAllowed(t *testing.T) {
	out, asked, saved, err := runLoginAgainst(t, "openid profile email admin:users:read admin:clients:read admin:agents:read")
	if err != nil {
		t.Fatalf("login: %v\n%s", err, out)
	}
	if want := []string{
		"openid profile email admin",
		"openid profile email admin:users:read admin:clients:read admin:agents:read admin:analytics:read",
		"openid profile email admin:users:read admin:clients:read admin:agents:read",
	}; !reflect.DeepEqual(asked, want) {
		t.Fatalf("asked for %q, want %q", asked, want)
	}
	if want := []string{"openid", "profile", "email", "admin:users:read", "admin:clients:read", "admin:agents:read"}; !reflect.DeepEqual(saved, want) {
		t.Fatalf("saved scopes = %v, want %v", saved, want)
	}
	if !strings.Contains(out, "This login can read users, applications, agents and MCP servers.") || strings.Contains(out, "lumo next") {
		t.Errorf("the output must not promise the next steps:\n%s", out)
	}
}

// A CLI client whose list an administrator shortened allows the identity scopes only.
func TestLoginFallsBackToTheIdentityScopes(t *testing.T) {
	out, asked, saved, err := runLoginAgainst(t, "openid profile email agents:read")
	if err != nil || len(asked) != 4 || len(saved) != 3 {
		t.Fatalf("err=%v asked=%q saved=%v\n%s", err, asked, saved, out)
	}
	if !strings.Contains(out, "This login has no admin scope") {
		t.Errorf("the missing scope is not named:\n%s", out)
	}
}

func TestLoginAsksOnceWhenAdminIsAllowed(t *testing.T) {
	out, asked, saved, err := runLoginAgainst(t, "openid profile email admin")
	if err != nil || len(asked) != 1 || len(saved) != 4 {
		t.Fatalf("err=%v asked=%q saved=%v\n%s", err, asked, saved, out)
	}
	if strings.Contains(out, "does not allow") || strings.Contains(out, "no admin scope") {
		t.Errorf("no warning expected:\n%s", out)
	}
}

// A scope that the person named is never dropped, and nothing is saved.
func TestLoginNeverDropsANamedScope(t *testing.T) {
	_, asked, saved, err := runLoginAgainst(t, "openid profile email", "--scope", "openid,admin")
	if err == nil || !strings.Contains(err.Error(), "invalid_scope") || !strings.Contains(err.Error(), "Provided by LumoAuth") && !strings.Contains(err.Error(), "tab=provided") {
		t.Fatalf("want the refusal with the portal path, got %v", err)
	}
	if len(asked) != 1 || saved != nil {
		t.Fatalf("asked=%q saved=%v, want one request and no saved login", asked, saved)
	}
}

func TestAppsListShowsTheClientType(t *testing.T) {
	out, _, err := runAgainstFakeServer(t, 200, `{"data":[{"clientId":"client_web","name":"Web","isPublic":false,"isActive":true},{"clientId":"client_spa","name":"Spa","isPublic":true,"isActive":true}],"meta":{"total":2,"page":1,"totalPages":1}}`, "apps", "list", "-o", "table")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "client_web") && !strings.Contains(line, "confidential") || strings.Contains(line, "client_spa") && !strings.Contains(line, "public") {
			t.Errorf("the type is missing: %q", line)
		}
	}
	if !strings.Contains(out, "client_web") || !strings.Contains(out, "client_spa") {
		t.Fatalf("table:\n%s", out)
	}
}

func TestSandboxStartSaysWhenTheLifetimeIsShortened(t *testing.T) {
	const week = `{"data":{"slug":"sandbox-a","created_at":"2026-12-01T10:00:00+00:00","expires_at":"2026-12-08T10:00:01+00:00"}}`
	run := func(args ...string) (string, string) {
		old := os.Stderr
		r, w, _ := os.Pipe()
		os.Stderr = w
		stdout, _, err := runAgainstFakeServer(t, 201, week, append([]string{"sandbox", "start"}, args...)...)
		w.Close()
		os.Stderr = old
		stderr, _ := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		return stdout, string(stderr)
	}
	stdout, stderr := run("--ttl-hours", "500", "-o", "json")
	if !strings.Contains(stderr, "You asked for 500 hours. The sandbox gets 168") {
		t.Errorf("stderr = %q", stderr)
	}
	if strings.Contains(stdout, "You asked") {
		t.Errorf("the note must not be in the JSON answer: %q", stdout)
	}
	if _, stderr := run("--ttl-hours", "168", "-o", "json"); strings.Contains(stderr, "You asked") {
		t.Errorf("no note expected for 168 hours: %q", stderr)
	}
}
