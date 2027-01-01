package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// `lumo mcp doctor` is the tool that needs no account. A person who never
// ran `lumo login` gets the whole report of the public checks, and the
// command asks for no sign-in and stores nothing.
func TestMcpDoctorNeedsNoAccount(t *testing.T) {
	f := &fakeMcp{}
	srv := f.start()
	defer srv.Close()

	res := runWithoutAccount(t, "mcp", "doctor", srv.URL+"/mcp", "--output", "table")
	if res.err != nil {
		t.Fatalf("doctor failed without an account: %v\n%s", res.err, res.stderr)
	}
	for _, want := range []string{
		"The server answers at this address", "A call without a token is refused",
		"The protected resource metadata can be read", "The authorization server publishes its metadata",
		"PKCE with S256 is offered", "A token that nobody issued is refused",
		"A token without a signature is refused", "A token signed with a foreign key is refused",
		"0 failed",
	} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("the report lacks %q:\n%s", want, res.stdout)
		}
	}
	// The checks that need a token are skipped, and the report says how to
	// run them. It never sends the person to `lumo login`.
	if !strings.Contains(res.stdout, "--interactive to sign in through the browser (any authorization server)") {
		t.Errorf("the skipped checks must name --interactive:\n%s", res.stdout)
	}
	for _, never := range []string{"lumo login", "not signed in", "No credentials", "API key"} {
		if strings.Contains(res.stdout+res.stderr, never) {
			t.Errorf("the run without an account says %q:\n%s%s", never, res.stdout, res.stderr)
		}
	}

	// The JSON form works the same way.
	res = runWithoutAccount(t, "mcp", "doctor", srv.URL+"/mcp", "--json")
	if res.err != nil {
		t.Fatalf("doctor --json failed without an account: %v", res.err)
	}
	var report mcpDoctorReport
	if err := json.Unmarshal([]byte(res.stdout), &report); err != nil {
		t.Fatalf("the output is not JSON: %v\n%s", err, res.stdout)
	}
	if !report.OK || report.Summary["failed"] != 0 || report.Summary["passed"] == 0 {
		t.Errorf("report: ok=%v summary=%v", report.OK, report.Summary)
	}
	wantStatus(t, &report, "refusals.random", mcpPass)
	wantStatus(t, &report, "token.issue", mcpSkip)
}

// The help says it, because the website quotes it.
func TestMcpDoctorHelpSaysThatNoAccountIsNeeded(t *testing.T) {
	for _, want := range []string{"needs no LumoAuth account and no 'lumo login'", "of any vendor", "--interactive"} {
		if !strings.Contains(mcpDoctorCmd.Long, want) {
			t.Errorf("the help lacks %q", want)
		}
	}
}

// An authorization server that gives no answer at all is a connection
// problem. The report names it, and not the issuer value.
func TestDoctorNamesAnAuthorizationServerThatCannotBeReached(t *testing.T) {
	// An address where nothing listens: a server that was closed.
	gone := httptest.NewServer(http.NotFoundHandler())
	issuer := gone.URL
	gone.Close()

	mcp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/.well-known/oauth-protected-resource") {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"resource": "http://" + r.Host + "/mcp", "authorization_servers": []string{issuer},
			})
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="http://`+r.Host+`/.well-known/oauth-protected-resource/mcp"`)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_token"}`))
	}))
	defer mcp.Close()

	d := &mcpDoctor{target: mcp.URL + "/mcp", hc: noRedirectClient(&http.Client{Timeout: 10 * time.Second}), log: io.Discard, sleep: func(time.Duration) {}}
	d.run()
	report := buildMcpDoctorReport(d)
	c := wantStatus(t, report, "as.metadata", mcpFail)
	if !strings.Contains(c.Detail, "could not be reached") || !strings.Contains(c.Detail, "Nothing accepts connections") {
		t.Errorf("detail: %s", c.Detail)
	}
	if !strings.Contains(c.Fix, "Start the server") || strings.Contains(c.Fix, "issuer") {
		t.Errorf("fix: %s", c.Fix)
	}
	if report.FirstFailure == nil || report.FirstFailure.ID != "as.metadata" {
		t.Errorf("first failure: %+v", report.FirstFailure)
	}
}
