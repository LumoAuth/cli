package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lumoauth/cli/internal/config"
	"github.com/spf13/cobra"
)

// fakeRun is one run of `lumo <args>` against a fake server, for the commands
// of the agent security groups (approvals, MCP grants, budgets, Tether).
// Unlike runAgainstFakeServer it can answer per request, sign in with a
// login token in place of an API key, feed stdin and capture stderr.
type fakeRun struct {
	// login signs in with a 'lumo login' token (Bearer at_test) and no API key.
	login bool
	// answer decides the answer per request. Nil answers 200 {}.
	answer func(r recordedRequest) (int, string)
	// stdin is what the command reads from stdin (never a terminal).
	stdin string
}

type fakeResult struct {
	stdout string
	stderr string
	reqs   []recordedRequest
	err    error
}

func fixed(status int, body string) func(recordedRequest) (int, string) {
	return func(recordedRequest) (int, string) { return status, body }
}

func (f fakeRun) run(t *testing.T, args ...string) fakeResult {
	t.Helper()
	home := t.TempDir()
	// Every name under which a build of the CLI reads its directory, so that
	// a test never reads or writes the real one.
	for _, name := range []string{"LUMOAUTH_HOME", "LUMOAUTH_CONFIG_DIR", "LUMO_CONFIG_DIR"} {
		t.Setenv(name, home)
	}
	t.Setenv(config.EnvProfile, "")
	t.Setenv("LUMO_PROFILE", "")
	config.SetProfileOverride("")

	var res fakeResult
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		rec := recordedRequest{Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(), Header: r.Header.Clone()}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &rec.Body); err != nil {
				t.Errorf("request body is not a JSON object: %s", raw)
			}
		}
		res.reqs = append(res.reqs, rec)
		status, body := 200, "{}"
		if f.answer != nil {
			status, body = f.answer(rec)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	for _, name := range []string{config.EnvAPIKey, "LUMO_API_KEY", config.EnvOrgID, "LUMO_ORG", "LUMO_ORG_ID", config.EnvURL, "LUMO_BASE_URL"} {
		t.Setenv(name, "")
	}
	if f.login {
		creds := &config.Credentials{
			BaseURL:     srv.URL,
			OrgID:       "acme",
			AccessToken: "at_test",
			TokenType:   "Bearer",
			ExpiresAt:   time.Now().Add(time.Hour),
			Scopes:      []string{"openid", "admin", "jit:approve"},
		}
		if err := config.SaveProfile("default", creds, true); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Setenv(config.EnvAPIKey, "lmk_test")
		t.Setenv(config.EnvOrgID, "acme")
		t.Setenv(config.EnvURL, srv.URL)
	}

	oldIn, oldOut, oldErr := os.Stdin, os.Stdout, os.Stderr
	inR, inW, _ := os.Pipe()
	go func() {
		_, _ = io.WriteString(inW, f.stdin)
		inW.Close()
	}()
	outR, outW, _ := os.Pipe()
	errR, errW, _ := os.Pipe()
	os.Stdin, os.Stdout, os.Stderr = inR, outW, errW
	var outBuf, errBuf bytes.Buffer
	done := make(chan struct{}, 2)
	go func() { _, _ = outBuf.ReadFrom(outR); done <- struct{}{} }()
	go func() { _, _ = errBuf.ReadFrom(errR); done <- struct{}{} }()

	resetCommandFlags(rootCmd)
	rootCmd.SetArgs(args)
	res.err = rootCmd.Execute()

	outW.Close()
	errW.Close()
	<-done
	<-done
	os.Stdin, os.Stdout, os.Stderr = oldIn, oldOut, oldErr
	inR.Close()
	rootCmd.SetArgs(nil)
	resetCommandFlags(rootCmd)
	flagFormat = ""
	res.stdout, res.stderr = outBuf.String(), errBuf.String()
	return res
}

// one returns the single request of a run and checks its method and path.
func (r fakeResult) one(t *testing.T, method, path string) recordedRequest {
	t.Helper()
	if len(r.reqs) != 1 {
		t.Fatalf("expected 1 request, got %d: %+v (err: %v)", len(r.reqs), r.reqs, r.err)
	}
	if r.reqs[0].Method != method || r.reqs[0].Path != path {
		t.Fatalf("got %s %s, want %s %s", r.reqs[0].Method, r.reqs[0].Path, method, path)
	}
	return r.reqs[0]
}

func (r fakeResult) ok(t *testing.T) fakeResult {
	t.Helper()
	if r.err != nil {
		t.Fatalf("unexpected error: %v", r.err)
	}
	return r
}

// refusedLocally checks that the command failed before any request, with
// every given part in its message.
func (r fakeResult) refusedLocally(t *testing.T, parts ...string) {
	t.Helper()
	if r.err == nil {
		t.Fatalf("expected an error, got output: %s", r.stdout)
	}
	if len(r.reqs) != 0 {
		t.Fatalf("expected no request, got %+v", r.reqs)
	}
	wantContains(t, r.err.Error(), parts...)
}

func wantContains(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(text, part) {
			t.Errorf("missing %q in:\n%s", part, text)
		}
	}
}

func wantJSONBody(t *testing.T, got map[string]interface{}, want string) {
	t.Helper()
	var wantObj map[string]interface{}
	if err := json.Unmarshal([]byte(want), &wantObj); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(wantObj)
	if string(a) != string(b) {
		t.Errorf("request body\n got: %s\nwant: %s", a, b)
	}
}

// placeholderRe finds a <placeholder>; a shell redirection is not one.
var placeholderRe = regexp.MustCompile(`<[A-Za-z][A-Za-z0-9 ._-]*>`)

// TestAgentSecurityCommandsHaveRunnableHelp checks the help of every command
// of the new groups: a short text, and for a command that runs something one
// example that a person can paste as it is: no <placeholder> to fill in, and
// only the current environment names.
func TestAgentSecurityCommandsHaveRunnableHelp(t *testing.T) {
	var walk func(c *cobra.Command)
	checked := 0
	walk = func(c *cobra.Command) {
		path := c.CommandPath()
		if c.Short == "" {
			t.Errorf("%s: no Short", path)
		}
		for _, text := range []string{c.Short, c.Long, c.Example} {
			for _, old := range []string{"LUMO_API_KEY", "LUMO_ORG", "LUMO_BASE_URL", "LUMO_CONFIG_DIR", "LUMOAUTH_CONFIG_DIR"} {
				if strings.Contains(text, old) {
					t.Errorf("%s: help names %s", path, old)
				}
			}
			if strings.Contains(text, "—") {
				t.Errorf("%s: help has an em dash", path)
			}
		}
		if c.Runnable() {
			checked++
			if strings.TrimSpace(c.Example) == "" {
				t.Errorf("%s: no Example", path)
			}
			if placeholderRe.MatchString(c.Example) {
				t.Errorf("%s: the example has a placeholder to fill in: %s", path, c.Example)
			}
			if strings.Count(strings.TrimSpace(c.Example), "\n") > 0 {
				t.Errorf("%s: more than one example", path)
			}
			if !strings.Contains(c.Example, path) {
				t.Errorf("%s: the example does not run this command: %s", path, c.Example)
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	for _, group := range []*cobra.Command{approvalsCmd, jitCmd, mcpGrantsCmd, agentsBudgetCmd, tetherCmd, recordsCmd, limitsCmd} {
		walk(group)
	}
	if checked < 25 {
		t.Errorf("only %d runnable commands checked; a group is not registered", checked)
	}
}

// The groups hang where the help says they do.
func TestAgentSecurityCommandsAreRegistered(t *testing.T) {
	for _, path := range [][]string{
		{"approvals", "approve"}, {"jit", "task", "evaluate"},
		{"mcp", "grants", "users", "set"}, {"agents", "budget", "set"},
		{"tether", "devices", "revoke"}, {"tether", "enrollment-tokens", "create"},
		{"tether", "rules", "set"}, {"tether", "events", "list"},
		{"tether", "mode"}, {"tether", "devices", "inventory"},
		{"limits", "list"}, {"limits", "show"}, {"limits", "set"}, {"limits", "remove"},
	} {
		found, _, err := rootCmd.Find(path)
		if err != nil || found.Name() != path[len(path)-1] {
			t.Errorf("lumo %s is not registered (found %q, err %v)", strings.Join(path, " "), found.Name(), err)
		}
	}
}
