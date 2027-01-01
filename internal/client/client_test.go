package client

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lumoauth/cli/internal/config"
)

func isolatedConfig(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("LUMO_CONFIG_DIR", dir)
	t.Setenv(config.EnvProfile, "")
	config.SetProfileOverride("")
}

func TestResolveURL(t *testing.T) {
	isolatedConfig(t)
	c := New(&config.Config{BaseURL: "https://x.test/", OrgID: "acme"})
	cases := map[string]string{
		"/users":                          "https://x.test/orgs/acme/api/v1/admin/users",
		"users":                           "https://x.test/orgs/acme/api/v1/admin/users",
		"/admin/users":                    "https://x.test/orgs/acme/api/v1/admin/users",
		"/orgs/other/api/v1/me":           "https://x.test/orgs/other/api/v1/me",
		"/api/v1/authz/check":             "https://x.test/api/v1/authz/check",
		"/.well-known/agent.json":         "https://x.test/.well-known/agent.json",
		"https://elsewhere.test/anything": "https://elsewhere.test/anything",
	}
	for in, want := range cases {
		if got := c.ResolveURL(in); got != want {
			t.Errorf("ResolveURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAuthPrecedenceTokenBeatsAPIKeyForSameOrg(t *testing.T) {
	isolatedConfig(t)
	creds := &config.Credentials{BaseURL: "https://x.test", OrgID: "acme", AccessToken: "at", RefreshToken: "rt",
		ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"openid", "admin"}}
	if err := config.SaveProfile("default", creds, true); err != nil {
		t.Fatal(err)
	}

	c := New(&config.Config{BaseURL: config.DefaultBaseURL, APIKey: "lmk_key"})
	if c.AuthMethod() != AuthToken {
		t.Fatalf("expected token auth for the logged-in org, got %s", c.AuthMethod())
	}
	if c.Config().OrgID != "acme" || c.Config().BaseURL != "https://x.test" {
		t.Fatalf("org/base URL not inherited from profile: %+v", c.Config())
	}
	name, value, _ := c.AuthorizationHeader()
	if name != "Authorization" || value != "Bearer at" {
		t.Fatalf("unexpected header %s: %s", name, value)
	}

	// A different org falls back to the API key rather than sending the wrong token.
	other := New(&config.Config{BaseURL: "https://x.test", OrgID: "other", APIKey: "lmk_key"})
	if other.AuthMethod() != AuthAPIKey {
		t.Fatalf("expected api-key auth for a different org, got %s", other.AuthMethod())
	}
	name, value, _ = other.AuthorizationHeader()
	if name != "X-API-Key" || value != "lmk_key" {
		t.Fatalf("unexpected header %s: %s", name, value)
	}
}

func TestErrorHintsAndRefreshRetry(t *testing.T) {
	isolatedConfig(t)

	var tokenCalls, adminCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth/token"):
			tokenCalls++
			_ = r.ParseForm()
			if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != "rt" {
				w.WriteHeader(400)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"access_token": "at2", "refresh_token": "rt2", "expires_in": 3600, "scope": "openid admin"})
		case strings.HasSuffix(r.URL.Path, "/admin/users"):
			adminCalls++
			if r.Header.Get("Authorization") != "Bearer at2" {
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"error":"unauthorized","message":"Authentication required","status":401}`))
				return
			}
			if r.Header.Get("X-Requested-With") != "XMLHttpRequest" {
				t.Errorf("missing CSRF witness header")
			}
			_, _ = w.Write([]byte(`{"data":[]}`))
		case strings.HasSuffix(r.URL.Path, "/admin/webhooks"):
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"error":"forbidden","message":"Insufficient scope","status":403,"details":{"required_scopes":["admin:webhooks:read"],"granted_scopes":["admin:users:read"]}}`))
		case strings.HasSuffix(r.URL.Path, "/admin/organization"):
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"invalid_request","message":"Unsupported settings key(s): sandbox","status":400,"details":{"rejected_keys":["sandbox"]}}`))
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"not_found","message":"Resource not found","status":404}`))
		}
	}))
	defer srv.Close()

	creds := &config.Credentials{BaseURL: srv.URL, OrgID: "acme", AccessToken: "stale", RefreshToken: "rt",
		ExpiresAt: time.Now().Add(time.Hour)}
	if err := config.SaveProfile("default", creds, true); err != nil {
		t.Fatal(err)
	}

	c := New(&config.Config{BaseURL: srv.URL, OrgID: "acme"})
	if c.AuthMethod() != AuthToken {
		t.Fatalf("expected token auth, got %s", c.AuthMethod())
	}

	// 401 with a stale token → one refresh + one retry, then success.
	if _, err := c.Get("/users", nil); err != nil {
		t.Fatalf("expected retry after refresh to succeed, got %v", err)
	}
	if tokenCalls != 1 || adminCalls != 2 {
		t.Fatalf("expected 1 refresh and 2 admin calls, got %d/%d", tokenCalls, adminCalls)
	}
	stored, _ := config.LoadCredentials()
	if stored.AccessToken != "at2" || stored.RefreshToken != "rt2" || !stored.HasScope("admin") {
		t.Fatalf("rotated tokens/scopes not persisted: %+v", stored)
	}
	if b, _ := os.ReadFile(filepath.Join(os.Getenv("LUMO_CONFIG_DIR"), config.CredentialsFile)); strings.Contains(string(b), "stale") {
		t.Fatalf("stale token still on disk")
	}

	// 403 with required_scopes → hint names the scope and how to get it.
	_, err := c.Get("/webhooks", nil)
	apiErr, ok := err.(*APIError)
	if !ok {
		t.Fatalf("expected *APIError, got %T (%v)", err, err)
	}
	if apiErr.StatusCode != 403 || apiErr.Code != "forbidden" {
		t.Fatalf("unexpected error %+v", apiErr)
	}
	if got := apiErr.RequiredScopes(); len(got) != 1 || got[0] != "admin:webhooks:read" {
		t.Fatalf("RequiredScopes = %v", got)
	}
	if h := apiErr.Hint(); !strings.Contains(h, "admin:webhooks:read") || !strings.Contains(h, "lumo login --scope") {
		t.Fatalf("hint not actionable: %q", h)
	}

	// 400 rejected settings keys → hint lists them.
	_, err = c.Patch("/organization", map[string]interface{}{"settings": map[string]interface{}{"sandbox": 1}})
	apiErr, _ = err.(*APIError)
	if apiErr == nil || apiErr.StatusCode != 400 || !strings.Contains(apiErr.Hint(), "sandbox") {
		t.Fatalf("expected rejected_keys hint, got %v", err)
	}

	// 404 names the org. Only a typed path ('lumo api') gets the hint about
	// how paths are resolved; a named command builds its own path.
	_, err = c.Get("/nope", nil)
	apiErr, _ = err.(*APIError)
	if apiErr == nil || apiErr.StatusCode != 404 || !strings.Contains(apiErr.Hint(), "acme") {
		t.Fatalf("expected 404 hint naming the org, got %v", err)
	}
	if strings.Contains(apiErr.Hint(), "lumo api") {
		t.Fatalf("a named command's 404 must not talk about 'lumo api' paths: %q", apiErr.Hint())
	}
	_, err = c.WithTypedPaths().Request("GET", "/nope", nil, nil)
	apiErr, _ = err.(*APIError)
	if apiErr == nil || !apiErr.TypedPath || !strings.Contains(apiErr.Hint(), "'lumo api' paths are relative to") {
		t.Fatalf("a typed path's 404 should explain path resolution, got %v", err)
	}
}

func TestAPIKeyHintsWithoutToken(t *testing.T) {
	isolatedConfig(t)
	c := New(&config.Config{BaseURL: "https://x.test", OrgID: "acme", APIKey: "lmk_abc"})
	e := c.apiError(401, "GET", "https://x.test/orgs/acme/api/v1/admin/users", []byte(`{"error":"unauthorized","message":"Invalid API key","status":401}`))
	if !strings.Contains(e.Hint(), "portal/settings/api-keys") {
		t.Fatalf("api-key 401 hint should link to the portal, got %q", e.Hint())
	}
	e = c.apiError(403, "POST", "https://x.test/orgs/acme/api/v1/admin/users", []byte(`{"error":"forbidden","message":"Access denied: this API key has no admin write scope for this operation","status":403}`))
	if !strings.Contains(e.Hint(), "admin:<resource>:<read|write>") {
		t.Fatalf("api-key 403 hint should explain resource scopes, got %q", e.Hint())
	}
	// OAuth-style envelope and legacy boolean `error` are both tolerated.
	e = c.apiError(400, "POST", "https://x.test/orgs/acme/api/v1/oauth/token", []byte(`{"error":"invalid_grant","error_description":"Code expired"}`))
	if e.Error() != "Code expired (HTTP 400 invalid_grant)" {
		t.Fatalf("unexpected OAuth error text %q", e.Error())
	}
	e = c.apiError(500, "GET", "https://x.test/x", []byte(`{"error":true,"message":"boom"}`))
	if e.Error() != "boom (HTTP 500)" {
		t.Fatalf("unexpected legacy error text %q", e.Error())
	}
}

func TestMfaErrorHints(t *testing.T) {
	cases := map[string]string{
		"step_up_required":  "--mfa-challenge",
		"mfa_reset_removed": "lumo users tap",
	}
	for code, want := range cases {
		e := &APIError{StatusCode: 403, Code: code, OrgID: "acme"}
		if code == "mfa_reset_removed" {
			e.StatusCode = 410
		}
		if h := e.Hint(); !strings.Contains(h, want) {
			t.Errorf("hint for %s = %q, want it to mention %q", code, h, want)
		}
	}
}

// The hint names the 'admin' scope only where the server accepts it in
// place of the missing scope: never for jit:approve.
func TestScopeHintNamesAdminOnlyWhereItHelps(t *testing.T) {
	cases := []struct {
		required  []interface{}
		wantAdmin bool
	}{
		{[]interface{}{"admin:agents:write"}, true},
		{[]interface{}{"mcp:read"}, true},
		{[]interface{}{"jit:approve"}, false},
		{[]interface{}{"admin:clients:register"}, false},
		{[]interface{}{"jit:approve", "admin:agents:read"}, true},
	}
	for _, c := range cases {
		e := &APIError{StatusCode: 403, Auth: AuthToken, OrgID: "acme", Details: map[string]interface{}{"required_scopes": c.required}}
		hint := e.Hint()
		if got := strings.Contains(hint, "'admin' scope"); got != c.wantAdmin {
			t.Errorf("required %v: hint names the admin scope = %v, want %v: %s", c.required, got, c.wantAdmin, hint)
		}
		if !strings.Contains(hint, "lumo login --scope") {
			t.Errorf("required %v: the hint must name the sign-in command: %s", c.required, hint)
		}
	}
}

func TestBillingGateHints(t *testing.T) {
	isolatedConfig(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		switch {
		case strings.HasSuffix(r.URL.Path, "/admin/sandbox/spawn"):
			// FeatureGateSubscriber's body for a Business org without the add-on.
			_, _ = w.Write([]byte(`{"error":"feature_not_in_plan","message":"Feature \"dev_sandboxes\" is not included in the current plan","feature":"dev_sandboxes","upgrade":{"addon":"dev_sandboxes"},"status":403}`))
		case strings.HasSuffix(r.URL.Path, "/admin/pro/sandbox/spawn"):
			_, _ = w.Write([]byte(`{"error":"feature_not_in_plan","message":"Feature \"dev_sandboxes\" is not included in the current plan","feature":"dev_sandboxes","upgrade":{"plan":"business","addon":"dev_sandboxes"},"status":403}`))
		case strings.HasSuffix(r.URL.Path, "/admin/custom-domains"):
			_, _ = w.Write([]byte(`{"error":"plan_limit_reached","message":"Plan limit reached for custom_domains","limit":"custom_domains","included":1,"current":1,"upgrade":{"plan":"business"},"status":403}`))
		default:
			_, _ = w.Write([]byte(`{"error":"forbidden","message":"Permission denied","status":403}`))
		}
	}))
	defer srv.Close()

	c := New(&config.Config{BaseURL: srv.URL, OrgID: "acme", APIKey: "lmk_test"})

	_, err := c.Post("/sandbox/spawn", map[string]interface{}{})
	apiErr, ok := err.(*APIError)
	if !ok {
		t.Fatalf("expected *APIError, got %T (%v)", err, err)
	}
	if apiErr.Code != "feature_not_in_plan" || apiErr.Feature != "dev_sandboxes" || apiErr.Upgrade["addon"] != "dev_sandboxes" {
		t.Fatalf("billing fields not parsed: %+v", apiErr)
	}
	h := apiErr.Hint()
	for _, want := range []string{"Developer sandboxes ($199/month)", "lumo sandbox start", "/orgs/acme/portal/billing?unlock=dev_sandboxes"} {
		if !strings.Contains(h, want) {
			t.Fatalf("hint %q lacks %q", h, want)
		}
	}
	if strings.Contains(h, "Upgrade to") {
		t.Fatalf("a Business org only needs the add-on, got %q", h)
	}

	// From Pro the server points at Business + the add-on.
	_, err = c.Post("/pro/sandbox/spawn", map[string]interface{}{})
	apiErr, _ = err.(*APIError)
	if apiErr == nil || !strings.Contains(apiErr.Hint(), "Upgrade to the Business plan and add the Developer sandboxes") {
		t.Fatalf("expected plan+add-on hint, got %v", err)
	}

	// Quota gates share the shape with a limit key instead of a feature.
	_, err = c.Post("/custom-domains", map[string]interface{}{})
	apiErr, _ = err.(*APIError)
	if apiErr == nil || apiErr.Limit != "custom_domains" || !strings.Contains(apiErr.Hint(), "custom domains") || !strings.Contains(apiErr.Hint(), "Upgrade to the Business plan") {
		t.Fatalf("expected limit hint, got %v", err)
	}
}

// `status` is the HTTP status as a number in the generic envelope, and the
// state of the named object as a word in a few answers. Only the word is
// kept.
func TestErrorStateIsTheStatusWordOnly(t *testing.T) {
	c := &Client{cfg: &config.Config{BaseURL: "https://x.test", OrgID: "acme"}}
	e := c.apiError(410, "GET", "https://x.test/orgs/acme/api/v1/jit/pending/jit_1", []byte(`{"error":"request_not_pending","error_description":"The request no longer waits for a decision.","status":"denied"}`))
	if e.Code != "request_not_pending" || e.State != "denied" {
		t.Errorf("code %q, state %q", e.Code, e.State)
	}
	e = c.apiError(404, "GET", "https://x.test/orgs/acme/api/v1/admin/users/1", []byte(`{"error":true,"message":"User not found","status":404}`))
	if e.State != "" || e.Message != "User not found" {
		t.Errorf("a numeric status is not a state: %q, message %q", e.State, e.Message)
	}
}

// The agent features are part of every plan and no add-on holds them. A
// refusal that names one of them, or the one plan feature of the group,
// reads as the billing page names it, and never as a key.
func TestAgentFeatureAndLimitNames(t *testing.T) {
	features := map[string]string{
		"jit_permissions":           "just-in-time agent permissions",
		"approval_channels":         "approval channels",
		"token_vault":               "the token vault",
		"delegation_chains":         "agents that act on behalf of users",
		"external_user_issuers":     "users from your identity provider",
		"agent_budgets":             "agent budgets",
		"agent_registries":          "agent registry sync",
		"agent_trace_integrations":  "agent trace integrations",
		"caep_dashboard":            "the agent activity dashboard",
		"agent_approval_separation": "separation of duties for agent approvals",
	}
	for key, want := range features {
		if got := featureLabel(key); got != want {
			t.Errorf("featureLabel(%q) = %q, want %q", key, got, want)
		}
	}
	limits := map[string]string{
		"external_user_issuers": "registered identity providers",
		"agent_approvals":       "requests of this month that wait for a person",
		"agent_action_limits":   "limit rules for agent actions",
		"custom_domains":        "custom domains",
	}
	for key, want := range limits {
		if got := limitLabel(key); got != want {
			t.Errorf("limitLabel(%q) = %q, want %q", key, got, want)
		}
	}

	// The server's answer for separation of duties on a plan without it.
	sep := &APIError{StatusCode: 403, Code: "feature_not_in_plan", Feature: "agent_approval_separation", Upgrade: map[string]string{"plan": "business"}, BaseURL: "https://app.lumoauth.dev", OrgID: "acme"}
	if h := sep.Hint(); !strings.Contains(h, "does not include separation of duties for agent approvals.") || !strings.Contains(h, "Upgrade to the Business plan at https://app.lumoauth.dev/orgs/acme/portal/billing?unlock=agent_approval_separation") {
		t.Errorf("hint for separation of duties: %q", h)
	}

	// The 50 requests a month that wait for a person.
	limit := &APIError{StatusCode: 403, Code: "plan_limit_reached", Limit: "agent_approvals", Upgrade: map[string]string{"plan": "pro"}, BaseURL: "https://app.lumoauth.dev", OrgID: "acme"}
	if h := limit.Hint(); !strings.Contains(h, "plan limit for requests of this month that wait for a person.") {
		t.Errorf("hint for the approval limit: %q", h)
	}

	// No catalog id names an add-on that does not exist.
	if got := addonLabel("agent_governance"); strings.Contains(got, "Governance") {
		t.Errorf("addonLabel still names the removed add-on: %q", got)
	}
}
