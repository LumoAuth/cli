package cmd

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/lumoauth/cli/internal/config"
	"github.com/spf13/pflag"
)

const (
	devSandboxSlug = "sandbox-pr-7-abc123"
	devSandboxKey  = "lmk_sandbox_0123456789abcdef0123456789abcdef"
	devOwnerKey    = "lmk_owner_key"
)

type devRequest struct {
	Method, Path, APIKey string
}

// runDevFlow runs several `lumo` commands against one fake server and one
// config directory, the way a person (or a CI job) uses a sandbox. The fake
// accepts the owner's key for acme and the sandbox's key for the sandbox.
func runDevFlow(t *testing.T, commands ...[]string) (outputs []string, reqs []devRequest) {
	t.Helper()
	t.Setenv("LUMO_CONFIG_DIR", t.TempDir())
	t.Setenv(config.EnvProfile, "")
	config.SetProfileOverride("")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		key := r.Header.Get("X-API-Key")
		reqs = append(reqs, devRequest{Method: r.Method, Path: r.URL.Path, APIKey: key})
		w.Header().Set("Content-Type", "application/json")
		want := devOwnerKey
		if strings.HasPrefix(r.URL.Path, "/orgs/"+devSandboxSlug+"/") {
			want = devSandboxKey
		}
		switch {
		case key != want:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_api_key"}`))
		case r.URL.Path == "/orgs/acme/api/v1/admin/sandbox/spawn":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"slug":"` + devSandboxSlug + `","name":"Sandbox: pr-7","created_at":"2026-11-13T10:00:00+00:00","expires_at":"2099-01-01T00:00:00+00:00","api_key":"` + devSandboxKey + `"}}`))
		case strings.HasSuffix(r.URL.Path, "/destroy"):
			_, _ = w.Write([]byte(`{"message":"Sandbox destroyed"}`))
		default:
			_, _ = w.Write([]byte(`{"data":[]}`))
		}
	}))
	defer srv.Close()

	t.Setenv("LUMO_API_KEY", devOwnerKey)
	t.Setenv("LUMO_ORG", "acme")
	t.Setenv("LUMO_BASE_URL", srv.URL)

	oldIn, oldOut, oldErr := os.Stdin, os.Stdout, os.Stderr
	defer func() { os.Stdin, os.Stdout, os.Stderr = oldIn, oldOut, oldErr }()
	for _, args := range commands {
		inR, inW, _ := os.Pipe()
		inW.Close()
		os.Stdin = inR
		r, w, _ := os.Pipe()
		os.Stdout, os.Stderr = w, w
		resetCommandFlags(rootCmd)
		rootCmd.SetArgs(args)
		err := rootCmd.Execute()
		w.Close()
		os.Stdout, os.Stderr = oldOut, oldErr
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)
		inR.Close()
		rootCmd.SetArgs(nil)
		resetCommandFlags(rootCmd)
		flagFormat, flagOrgID = "", ""
		if err != nil {
			buf.WriteString("\nERROR: " + err.Error())
		}
		outputs = append(outputs, buf.String())
	}
	return outputs, reqs
}

func TestSandboxStartSavesTheSandboxKeyAndFollowUpCommandsUseIt(t *testing.T) {
	outputs, reqs := runDevFlow(t,
		[]string{"sandbox", "start", "--name", "pr-7", "-o", "table"},
		[]string{"--org", devSandboxSlug, "users", "list"},
		[]string{"users", "list"},
		[]string{"sandbox", "stop", devSandboxSlug},
		[]string{"--org", devSandboxSlug, "users", "list"},
	)

	if strings.Contains(outputs[0], devSandboxKey) || strings.Contains(outputs[0], "lmk_") {
		t.Errorf("the table output of sandbox start must not print the key:\n%s", outputs[0])
	}
	for _, want := range []string{"Sandbox spawned", "saved as profile", "lumo --org " + devSandboxSlug + " users list"} {
		if !strings.Contains(outputs[0], want) {
			t.Errorf("sandbox start output lacks %q:\n%s", want, outputs[0])
		}
	}
	if len(reqs) != 5 {
		t.Fatalf("expected 5 requests, got %+v", reqs)
	}
	// 1: spawn with the owner's credential.
	if reqs[0].Path != "/orgs/acme/api/v1/admin/sandbox/spawn" || reqs[0].APIKey != devOwnerKey {
		t.Errorf("spawn request wrong: %+v", reqs[0])
	}
	// 2: the printed follow-up command reaches the sandbox with the sandbox's key.
	if reqs[1].Path != "/orgs/"+devSandboxSlug+"/api/v1/admin/users" || reqs[1].APIKey != devSandboxKey {
		t.Errorf("follow-up command did not use the sandbox key: %+v", reqs[1])
	}
	if strings.Contains(outputs[1], "ERROR") {
		t.Errorf("follow-up command failed:\n%s", outputs[1])
	}
	// 3: the owner organization still gets the owner's key, never the sandbox's.
	if reqs[2].Path != "/orgs/acme/api/v1/admin/users" || reqs[2].APIKey != devOwnerKey {
		t.Errorf("owner request wrong: %+v", reqs[2])
	}
	// 4: stop goes to the owner organization and removes the saved key.
	if reqs[3].Path != "/orgs/acme/api/v1/admin/sandbox/"+devSandboxSlug+"/destroy" || reqs[3].APIKey != devOwnerKey {
		t.Errorf("destroy request wrong: %+v", reqs[3])
	}
	// 5: after stop the sandbox key is gone from the CLI.
	if reqs[4].APIKey == devSandboxKey {
		t.Errorf("the sandbox key was still sent after sandbox stop: %+v", reqs[4])
	}
	raw, _ := os.ReadFile(config.CredentialsPath())
	if strings.Contains(string(raw), devSandboxKey) {
		t.Error("the sandbox key is still on disk after sandbox stop")
	}
}

func TestSandboxStartJSONOutputCarriesTheKeyOnceAndStillSavesIt(t *testing.T) {
	outputs, reqs := runDevFlow(t,
		[]string{"sandbox", "start", "-o", "json"},
		[]string{"--org", devSandboxSlug, "apps", "list"},
	)
	if !strings.Contains(outputs[0], `"api_key"`) || !strings.Contains(outputs[0], devSandboxKey) {
		t.Errorf("-o json must pass the server's one-time answer through:\n%s", outputs[0])
	}
	if len(reqs) != 2 || reqs[1].APIKey != devSandboxKey {
		t.Fatalf("the key was not saved for --org: %+v", reqs)
	}
	if got := config.OrgAPIKey(devSandboxSlug, os.Getenv("LUMO_BASE_URL")); got != devSandboxKey {
		t.Errorf("stored key = %q", got)
	}
}

// `lumo dev` is the earlier name of `lumo sandbox`. It still runs, names the
// new command in one line on stderr, and is not offered in the help or in
// shell completion.
func TestDevIsAHiddenAliasThatNamesTheNewCommand(t *testing.T) {
	const answer = `{"data":{"slug":"sandbox-a","created_at":"2026-12-01T10:00:00+00:00","expires_at":"2026-12-02T10:00:00+00:00"}}`
	run := func(args ...string) (stdout, stderr string, reqs []recordedRequest) {
		old := os.Stderr
		r, w, _ := os.Pipe()
		os.Stderr = w
		stdout, reqs, err := runAgainstFakeServer(t, 201, answer, args...)
		w.Close()
		os.Stderr = old
		raw, _ := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		return stdout, string(raw), reqs
	}

	stdout, stderr, reqs := run("dev", "start", "--name", "pr-7", "--ttl-hours", "24", "-o", "json")
	const note = "Note: 'lumo dev start' is now 'lumo sandbox start'. The old name still works.\n"
	if strings.Count(stderr, note) != 1 || strings.Count(stderr, "\n") != 1 {
		t.Errorf("the old name must print exactly one line on stderr, got %q", stderr)
	}
	if strings.Contains(stdout, "lumo sandbox") || !strings.Contains(stdout, `"slug"`) {
		t.Errorf("stdout must hold the JSON answer only: %q", stdout)
	}
	if len(reqs) != 1 || reqs[0].Method != "POST" || !strings.HasSuffix(reqs[0].Path, "/admin/sandbox/spawn") || reqs[0].Body["name"] != "pr-7" {
		t.Errorf("the old name must send the same request: %+v", reqs)
	}

	if _, stderr, _ := run("sandbox", "start", "-o", "json"); strings.Contains(stderr, "is now") {
		t.Errorf("the new name prints no note: %q", stderr)
	}
	if _, stderr, reqs := run("dev", "stop", "sandbox-a", "-o", "json"); !strings.Contains(stderr, "'lumo dev stop' is now 'lumo sandbox stop'") || len(reqs) != 1 || !strings.HasSuffix(reqs[0].Path, "/admin/sandbox/sandbox-a/destroy") {
		t.Errorf("dev stop: stderr %q, requests %+v", stderr, reqs)
	}

	if !devCmd.Hidden || sandboxCmd.Hidden {
		t.Error("'dev' must be hidden and 'sandbox' shown")
	}
	for _, sub := range sandboxCmd.Commands() {
		old, _, err := devCmd.Find([]string{sub.Name()})
		if err != nil || old.Name() != sub.Name() {
			t.Errorf("'lumo dev' lacks the sub-command %q", sub.Name())
			continue
		}
		sub.Flags().VisitAll(func(f *pflag.Flag) {
			if old.Flags().Lookup(f.Name) == nil {
				t.Errorf("'lumo dev %s' lacks the flag --%s", sub.Name(), f.Name)
			}
		})
	}
	usage := rootCmd.UsageString()
	if !strings.Contains(usage, "\n  sandbox ") || strings.Contains(usage, "\n  dev ") {
		t.Errorf("the help must list sandbox and not dev:\n%s", usage)
	}
}
