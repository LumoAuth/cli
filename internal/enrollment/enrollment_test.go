package enrollment

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lumoauth/cli/internal/agentkey"
)

// store_paths of sdk-contract/vectors/agent-enrollment.json.
func TestStorePathsMatchTheContract(t *testing.T) {
	cases := []struct{ base, org, profile, home, wantJSON string }{
		{"https://app.lumoauth.dev", "acme", "default", "/home/ada/.lumoauth", "/home/ada/.lumoauth/agents/app.lumoauth.dev/acme/default.json"},
		{"https://EU.app.lumoauth.dev/", "acme", "billing", "/home/ada/.lumoauth", "/home/ada/.lumoauth/agents/eu.app.lumoauth.dev/acme/billing.json"},
		{"https://localhost:8000", "northwind-labs", "default", "/srv/agent/state", "/srv/agent/state/agents/localhost_8000/northwind-labs/default.json"},
		{"https://auth.acme.com", "", "default", "/home/ada/.lumoauth", "/home/ada/.lumoauth/agents/auth.acme.com/_/default.json"},
	}
	for _, c := range cases {
		t.Setenv(EnvHome, c.home)
		dir, err := StoreDir(c.base, c.org)
		if err != nil {
			t.Fatal(err)
		}
		if got := filepath.ToSlash(filepath.Join(dir, c.profile+".json")); got != c.wantJSON {
			t.Errorf("%s %s: got %s, want %s", c.base, c.org, got, c.wantJSON)
		}
	}
}

func TestProfileNames(t *testing.T) {
	t.Setenv(EnvAgentProfile, "")
	if name, err := ProfileName(""); err != nil || name != "default" {
		t.Fatalf("default profile: %q %v", name, err)
	}
	t.Setenv(EnvAgentProfile, "staging")
	if name, _ := ProfileName(""); name != "staging" {
		t.Fatalf("LUMOAUTH_AGENT_PROFILE must be read, got %q", name)
	}
	if name, _ := ProfileName("given"); name != "given" {
		t.Fatalf("the given name comes first, got %q", name)
	}
	for _, bad := range []string{".hidden", "../other", "a/b", "name with space", strings.Repeat("a", 65)} {
		if _, err := ProfileName(bad); err == nil {
			t.Errorf("profile %q must be refused", bad)
		}
	}
}

func TestParseCapabilities(t *testing.T) {
	caps, err := ParseCapabilities([]string{"invoices:read", " invoices:send "})
	if err != nil || len(caps) != 2 {
		t.Fatalf("caps = %v, %v", caps, err)
	}
	if caps[0] != (Capability{Scope: "invoices:read", Risk: "read", Label: "invoices:read", Checked: true}) {
		t.Fatalf("defaults of the contract: %+v", caps[0])
	}
	for _, bad := range [][]string{{}, {"invoices.read"}, {"a:b", "a:b"}} {
		if _, err := ParseCapabilities(bad); err == nil {
			t.Errorf("%v must be refused", bad)
		}
	}
}

type fakeEnrollment struct {
	t         *testing.T
	polls     []string // answers to the polls, in order; the last one repeats
	startBody map[string]interface{}
	headers   []http.Header
	pollCount int
	wrongKey  bool
}

func (f *fakeEnrollment) server() *httptest.Server {
	var base string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		f.headers = append(f.headers, r.Header.Clone())
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/orgs/acme/api/v1/agents/enrollments":
			_ = json.Unmarshal(raw, &f.startBody)
			keys := f.startBody["jwks"].(map[string]interface{})["keys"].([]interface{})
			kid := keys[0].(map[string]interface{})["kid"].(string)
			fp := agentkey.FormatFingerprint(kid)
			if f.wrongKey {
				fp = "AAAA-BBBB-CCCC-DDDD"
			}
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"enrollment_code": "ENROLLMENT_CODE_SECRET", "user_code": "BCDF-GHJK",
				"verification_uri": base + "/enroll", "verification_uri_complete": base + "/enroll?code=BCDF-GHJK",
				"key_fingerprint": fp, "pre_ticked": 1, "expires_in": 900, "interval": 5,
			})
		case "/orgs/acme/api/v1/agents/enrollments/token":
			answer := f.polls[len(f.polls)-1]
			if f.pollCount < len(f.polls) {
				answer = f.polls[f.pollCount]
			}
			f.pollCount++
			if answer == "ok" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"agent_id": "agt_0123456789abcdef", "client_id": "agt_0123456789abcdef", "issuer": base + "/orgs/acme/api/v1",
					"token_endpoint": base + "/orgs/acme/api/v1/oauth/token", "capabilities": []string{"invoices:read"},
					"can_act_on_behalf_of_users": false, "owner_user_id": "0195f3c2", "agent_url": base + "/orgs/acme/portal/agents/42",
				})
				return
			}
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": answer})
		default:
			w.WriteHeader(404)
		}
	}))
	base = srv.URL
	return srv
}

func TestEnrollmentFlowStoresAKeyAndNoSecret(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits")
	}
	home := t.TempDir()
	t.Setenv(EnvHome, home)
	fake := &fakeEnrollment{t: t, polls: []string{"authorization_pending", "slow_down", "ok"}}
	srv := fake.server()
	defer srv.Close()

	key, _ := agentkey.Generate()
	caps, _ := ParseCapabilities([]string{"invoices:read"})
	started, err := Start(srv.Client(), key, Request{BaseURL: srv.URL, OrgID: "acme", Name: "invoice-bot", Host: "other", HostLabel: "build-7", Capabilities: caps})
	if err != nil {
		t.Fatal(err)
	}
	if started.UserCode != "BCDF-GHJK" || started.KeyFingerprint != key.Fingerprint() {
		t.Fatalf("started = %+v", started)
	}
	// The request: public key only, with kid, use and alg.
	jwk := fake.startBody["jwks"].(map[string]interface{})["keys"].([]interface{})[0].(map[string]interface{})
	if _, hasD := jwk["d"]; hasD || jwk["kid"] != key.Thumbprint() || jwk["use"] != "sig" || jwk["alg"] != "ES256" {
		t.Fatalf("jwk in the request = %v", jwk)
	}
	if fake.startBody["host"] != "other" || fake.startBody["delegation"] != false {
		t.Fatalf("start body = %v", fake.startBody)
	}

	var waits []time.Duration
	result, err := started.Wait(srv.Client(), func(d time.Duration) { waits = append(waits, d) })
	if err != nil {
		t.Fatal(err)
	}
	if len(waits) != 3 || waits[0] != 5*time.Second || waits[2] != 10*time.Second {
		t.Fatalf("slow_down must add 5 seconds: %v", waits)
	}
	for _, h := range fake.headers {
		if h.Get("Authorization") != "" || h.Get("X-API-Key") != "" {
			t.Fatal("the enrollment requests must carry no credential")
		}
	}

	stored, err := Save(srv.URL, "acme", "default", key, result, false, time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{stored.JSONPath(), stored.KeyPath()} {
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: mode %v, %v", p, info.Mode().Perm(), err)
		}
	}
	raw, _ := os.ReadFile(stored.JSONPath())
	if strings.Contains(string(raw), "ENROLLMENT_CODE_SECRET") || strings.Contains(string(raw), "PRIVATE") || strings.Contains(string(raw), `"d"`) {
		t.Fatalf("the JSON file must hold public values only:\n%s", raw)
	}
	var doc map[string]interface{}
	_ = json.Unmarshal(raw, &doc)
	if doc["version"] != float64(1) || doc["key_file"] != "default.key.pem" || doc["key_alg"] != "ES256" || doc["key_id"] != key.Thumbprint() ||
		doc["enrolled_at"] != "2026-12-24T10:00:00Z" || doc["custom_domain"] != nil || doc["org_id"] != "acme" {
		t.Fatalf("stored enrollment = %v", doc)
	}

	loaded, err := Load(srv.URL, "acme", "default")
	if err != nil || loaded == nil || loaded.AgentID != "agt_0123456789abcdef" {
		t.Fatalf("load: %+v %v", loaded, err)
	}
	if k, err := loaded.Key(); err != nil || k.Thumbprint() != key.Thumbprint() {
		t.Fatalf("key of the enrollment: %v", err)
	}
	if byAgent, _ := FindByAgent(srv.URL, "acme", "agt_0123456789abcdef"); byAgent == nil {
		t.Fatal("FindByAgent must find the enrollment")
	}
	if found, problems := List(); len(found) != 1 || len(problems) != 0 {
		t.Fatalf("list: %d found, %v", len(found), problems)
	}
	// A second enrollment under the same name is refused.
	other, _ := agentkey.Generate()
	if _, err := Save(srv.URL, "acme", "default", other, result, false, time.Now()); err == nil {
		t.Fatal("a stored enrollment must not be replaced without replace")
	}
	if err := Remove(loaded); err != nil {
		t.Fatal(err)
	}
	if again, _ := Load(srv.URL, "acme", "default"); again != nil {
		t.Fatal("Remove must delete the enrollment")
	}
}

func TestEnrollmentStopsOnAnotherFingerprint(t *testing.T) {
	fake := &fakeEnrollment{t: t, polls: []string{"ok"}, wrongKey: true}
	srv := fake.server()
	defer srv.Close()
	key, _ := agentkey.Generate()
	caps, _ := ParseCapabilities([]string{"invoices:read"})
	if _, err := Start(srv.Client(), key, Request{BaseURL: srv.URL, OrgID: "acme", Name: "x", Host: "other", Capabilities: caps}); err == nil {
		t.Fatal("another fingerprint in the answer must stop the enrollment")
	}
	if fake.pollCount != 0 {
		t.Fatal("no poll after a fingerprint mismatch")
	}
}

func TestEnrollmentDeniedAndExpired(t *testing.T) {
	for answer, want := range map[string]error{"access_denied": ErrDenied, "expired_token": ErrExpired} {
		fake := &fakeEnrollment{t: t, polls: []string{answer}}
		srv := fake.server()
		key, _ := agentkey.Generate()
		caps, _ := ParseCapabilities([]string{"invoices:read"})
		started, err := Start(srv.Client(), key, Request{BaseURL: srv.URL, OrgID: "acme", Name: "x", Host: "other", Capabilities: caps})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := started.Wait(srv.Client(), func(time.Duration) {}); !errors.Is(err, want) {
			t.Errorf("%s: got %v", answer, err)
		}
		srv.Close()
	}
}

func TestLoadRefusesAnEnrollmentWithAnotherKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits")
	}
	t.Setenv(EnvHome, t.TempDir())
	key, _ := agentkey.Generate()
	res := &Result{AgentID: "agt_1", Issuer: "https://x.example/orgs/acme/api/v1", TokenEndpoint: "https://x.example/orgs/acme/api/v1/oauth/token"}
	stored, err := Save("https://x.example", "acme", "default", key, res, false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	other, _ := agentkey.Generate()
	if err := other.Save(stored.KeyPath(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := stored.Key(); err == nil {
		t.Fatal("a key file that does not match key_id must be refused")
	}
}

// The contract file itself, where the checkout holds it beside the CLI. The
// tests above copy its values; this one reads the file, so that a change of
// the contract is noticed here.
func TestTheStoreFollowsTheContractFile(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "sdk-contract", "vectors", "agent-enrollment.json"))
	if err != nil {
		t.Skip("no sdk-contract checkout beside the CLI")
	}
	var vector struct {
		Version    int `json:"version"`
		StorePaths []struct {
			BaseURL      string  `json:"base_url"`
			CustomDomain string  `json:"custom_domain"`
			OrgID        *string `json:"org_id"`
			Profile      string  `json:"profile"`
			Home         string  `json:"home"`
			JSON         string  `json:"json"`
			Key          string  `json:"key"`
		} `json:"store_paths"`
		InvalidProfiles  []string               `json:"invalid_profiles"`
		StoredEnrollment map[string]interface{} `json:"stored_enrollment"`
		StartRequest     struct {
			Body struct {
				Capabilities []Capability `json:"capabilities"`
			} `json:"body"`
		} `json:"start_request"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	if vector.Version != 1 || len(vector.StorePaths) == 0 || len(vector.StoredEnrollment) == 0 {
		t.Fatalf("the contract file has another shape (version %d)", vector.Version)
	}

	for _, c := range vector.StorePaths {
		base, org := c.BaseURL, ""
		if base == "" {
			base = c.CustomDomain
		}
		if c.OrgID != nil {
			org = *c.OrgID
		}
		t.Setenv(EnvHome, c.Home)
		dir, err := StoreDir(base, org)
		if err != nil {
			t.Fatal(err)
		}
		s := &Stored{Profile: c.Profile, KeyFile: c.Profile + ".key.pem", dir: dir}
		if got := filepath.ToSlash(s.JSONPath()); got != c.JSON {
			t.Errorf("JSON file: got %s, want %s", got, c.JSON)
		}
		if got := filepath.ToSlash(s.KeyPath()); got != c.Key {
			t.Errorf("key file: got %s, want %s", got, c.Key)
		}
	}

	for _, bad := range vector.InvalidProfiles {
		if bad == "" {
			continue // an empty flag is "not given" in the CLI: the default applies
		}
		if _, err := ProfileName(bad); err == nil {
			t.Errorf("profile %q must be refused", bad)
		}
	}

	// A plain scope becomes the checklist entry of the contract.
	caps, err := ParseCapabilities([]string{vector.StartRequest.Body.Capabilities[0].Scope})
	if err != nil || caps[0] != vector.StartRequest.Body.Capabilities[0] {
		t.Errorf("capability = %+v (%v), want %+v", caps, err, vector.StartRequest.Body.Capabilities[0])
	}

	// What Save writes has the members of stored_enrollment, no more and no
	// fewer, with the null of the contract.
	if runtime.GOOS == "windows" {
		return
	}
	for _, org := range []string{"acme", ""} {
		t.Setenv(EnvHome, t.TempDir())
		key, _ := agentkey.Generate()
		owner := "0195f3c2-0000-7000-8000-000000000001"
		stored, err := Save("https://app.lumoauth.dev/", org, "default", key, &Result{
			AgentID: "agt_0123456789abcdef", Issuer: "https://app.lumoauth.dev/orgs/acme/api/v1",
			TokenEndpoint: "https://app.lumoauth.dev/orgs/acme/api/v1/oauth/token", Capabilities: []string{"invoices:read"}, OwnerUserID: &owner,
		}, false, time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		written, _ := os.ReadFile(stored.JSONPath())
		var got map[string]interface{}
		if err := json.Unmarshal(written, &got); err != nil {
			t.Fatal(err)
		}
		for member := range vector.StoredEnrollment {
			if _, has := got[member]; !has {
				t.Errorf("the stored file lacks %q", member)
			}
		}
		for member := range got {
			if _, has := vector.StoredEnrollment[member]; !has {
				t.Errorf("the stored file has %q, which the contract does not name", member)
			}
		}
		if got["enrolled_at"] != "2026-12-24T10:00:00Z" || got["key_file"] != "default.key.pem" || got["key_alg"] != "ES256" || got["base_url"] != "https://app.lumoauth.dev" || got["version"] != float64(1) {
			t.Errorf("stored = %v", got)
		}
		if org != "" && (got["org_id"] != "acme" || got["custom_domain"] != nil) {
			t.Errorf("with an organization: org_id %v, custom_domain %v", got["org_id"], got["custom_domain"])
		}
		if org == "" && (got["org_id"] != nil || got["custom_domain"] != "https://app.lumoauth.dev") {
			t.Errorf("with a custom domain: org_id %v, custom_domain %v", got["org_id"], got["custom_domain"])
		}
	}
}
