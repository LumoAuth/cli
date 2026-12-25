package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lumoauth/cli/internal/agentkey"
)

// fakeMcp is an MCP server together with its authorization server. Each
// switch breaks one thing, so that a test can check that the doctor names
// it.
type fakeMcp struct {
	acceptNoToken   bool // answers without a token
	acceptAnyToken  bool // answers for every token
	ignoreAudience  bool // accepts the token for another audience
	ignoreProof     bool // accepts a bound token without checking the proof
	noChallenge     bool // 401 without WWW-Authenticate
	wrongResource   bool
	wrongIssuer     bool
	noPKCE          bool
	noCIMD          bool
	dcr             string // "", "open", "closed"
	requireDPoP     bool
	noDPoPAtAS      bool
	notFound        bool
	goodToken       string
	otherToken      string
	boundThumbprint string
	srv             *httptest.Server
}

func (f *fakeMcp) start() *httptest.Server {
	f.goodToken, f.otherToken = "good-token-value", "other-audience-token-value"
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	return f.srv
}

func (f *fakeMcp) handle(w http.ResponseWriter, r *http.Request) {
	base := f.srv.URL
	w.Header().Set("Content-Type", "application/json")
	switch {
	case strings.HasPrefix(r.URL.Path, "/.well-known/oauth-protected-resource"):
		resource := base + "/mcp"
		if f.wrongResource {
			resource = "https://other.example/mcp"
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"resource": resource, "authorization_servers": []string{base + "/orgs/acme/api/v1"},
			"dpop_bound_access_tokens_required": f.requireDPoP,
		})
	case r.URL.Path == "/.well-known/oauth-authorization-server/orgs/acme/api/v1":
		issuer := base + "/orgs/acme/api/v1"
		if f.wrongIssuer {
			issuer = base + "/orgs/other/api/v1"
		}
		meta := map[string]interface{}{
			"issuer": issuer, "authorization_endpoint": issuer + "/oauth/authorize", "token_endpoint": issuer + "/oauth/token",
			"authorization_response_iss_parameter_supported": true, "resource_indicators_supported": true,
			"token_endpoint_auth_methods_supported": []string{"none", "private_key_jwt"},
		}
		if !f.noPKCE {
			meta["code_challenge_methods_supported"] = []string{"S256"}
		}
		if !f.noCIMD {
			meta["client_id_metadata_document_supported"] = true
		}
		if f.dcr != "" {
			meta["registration_endpoint"] = issuer + "/connect/register"
		}
		if !f.noDPoPAtAS {
			meta["dpop_signing_alg_values_supported"] = []string{"ES256"}
		}
		_ = json.NewEncoder(w).Encode(meta)
	case r.URL.Path == "/orgs/acme/api/v1/connect/register":
		if f.dcr == "open" {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"invalid_redirect_uri"}`))
			return
		}
		w.WriteHeader(403)
	case r.URL.Path == "/mcp" && r.Method == "POST":
		f.mcp(w, r)
	default:
		w.WriteHeader(404)
	}
}

func (f *fakeMcp) mcp(w http.ResponseWriter, r *http.Request) {
	if f.notFound {
		w.WriteHeader(404)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var msg struct {
		ID     interface{} `json:"id"`
		Method string      `json:"method"`
	}
	_ = json.Unmarshal(raw, &msg)
	auth := r.Header.Get("Authorization")
	scheme, token, _ := strings.Cut(auth, " ")
	ok := false
	switch {
	case auth == "":
		ok = f.acceptNoToken
	case f.acceptAnyToken:
		ok = true
	case token == f.otherToken:
		ok = f.ignoreAudience
	case token == f.goodToken && !f.requireDPoP:
		ok = scheme == "Bearer"
	case token == f.goodToken:
		ok = f.ignoreProof || (scheme == "DPoP" && proofThumbprint(r.Header.Get("DPoP")) == f.boundThumbprint)
	}
	if !ok {
		if !f.noChallenge {
			scheme := "Bearer"
			if f.requireDPoP {
				scheme = "DPoP"
			}
			w.Header().Set("WWW-Authenticate", scheme+` resource_metadata="`+f.srv.URL+`/.well-known/oauth-protected-resource/mcp", scope="mcp:read", error="invalid_token"`)
		}
		w.WriteHeader(401)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]interface{}{"tools": []map[string]string{{"name": "echo"}, {"name": "add"}}}})
}

// proofThumbprint reads the key of a DPoP proof (the fake does not verify
// the signature; the tests need only to tell two keys apart).
func proofThumbprint(proof string) string {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return ""
	}
	header := jwtClaims("x." + parts[0] + ".x")
	jwk, _ := header["jwk"].(map[string]interface{})
	x, _ := jwk["x"].(string)
	y, _ := jwk["y"].(string)
	return x + "." + y
}

func keyID(k *agentkey.Key) string {
	jwk := k.PublicJWK()
	return jwk["x"] + "." + jwk["y"]
}

func runDoctorOn(t *testing.T, f *fakeMcp, withToken bool) *mcpDoctorReport {
	t.Helper()
	srv := f.start()
	t.Cleanup(srv.Close)
	d := &mcpDoctor{target: srv.URL + "/mcp", hc: noRedirectClient(srv.Client()), log: io.Discard, sleep: func(time.Duration) {}, noToken: "pass --agent"}
	if withToken {
		d.tokenFor = func(resource, scope string, requireDpop bool) (*mcpToken, error) {
			tok := &mcpToken{value: f.goodToken, expiresIn: 300, source: "a test"}
			if resource == "" {
				tok.value = f.otherToken
			}
			if requireDpop {
				key, _ := agentkey.Generate()
				tok.dpopKey = key
				if resource != "" {
					f.boundThumbprint = keyID(key)
				}
			}
			return tok, nil
		}
	}
	d.run()
	return buildMcpDoctorReport(d)
}

func checkByID(r *mcpDoctorReport, id string) *mcpDoctorCheck {
	for i := range r.Checks {
		if r.Checks[i].ID == id {
			return &r.Checks[i]
		}
	}
	return nil
}

func wantStatus(t *testing.T, r *mcpDoctorReport, id, status string) *mcpDoctorCheck {
	t.Helper()
	c := checkByID(r, id)
	if c == nil {
		t.Fatalf("check %s is missing; checks: %+v", id, r.Checks)
	}
	if c.Status != status {
		t.Fatalf("check %s: status %s, want %s (%s)", id, c.Status, status, c.Detail)
	}
	return c
}

func TestDoctorPassesAServerThatChecksEverything(t *testing.T) {
	r := runDoctorOn(t, &fakeMcp{}, true)
	if !r.OK || r.FirstFailure != nil {
		t.Fatalf("a correct server must pass, first failure: %+v", r.FirstFailure)
	}
	for _, id := range []string{"address.reach", "challenge.no_token", "challenge.header", "metadata.resource", "as.issuer", "as.pkce", "as.iss",
		"registration.cimd", "token.issue", "refusals.random", "refusals.unsigned", "refusals.forged", "refusals.audience", "call.tools_list"} {
		wantStatus(t, r, id, mcpPass)
	}
	if c := checkByID(r, "call.tools_list"); !strings.Contains(c.Detail, "2 tools") {
		t.Fatalf("tools/list detail = %q", c.Detail)
	}
	wantStatus(t, r, "refusals.expired", mcpSkip)
}

func TestDoctorWithoutATokenSourceSkipsAndSaysHow(t *testing.T) {
	r := runDoctorOn(t, &fakeMcp{}, false)
	if !r.OK {
		t.Fatalf("skipped checks must not fail the run: %+v", r.FirstFailure)
	}
	c := wantStatus(t, r, "token.issue", mcpSkip)
	if c.Fix != "pass --agent" {
		t.Fatalf("the skip must name the next command, got %q", c.Fix)
	}
	wantStatus(t, r, "refusals.forged", mcpPass)
	wantStatus(t, r, "call.tools_list", mcpSkip)
}

func TestDoctorNamesTheFirstFailingStep(t *testing.T) {
	cases := []struct {
		name     string
		fake     *fakeMcp
		token    bool
		id       string
		security bool
	}{
		{"answers without a token", &fakeMcp{acceptNoToken: true}, false, "challenge.no_token", true},
		{"metadata for another resource", &fakeMcp{wrongResource: true}, false, "metadata.resource", true},
		{"issuer mismatch", &fakeMcp{wrongIssuer: true}, false, "as.issuer", true},
		{"no PKCE", &fakeMcp{noPKCE: true}, false, "as.pkce", true},
		{"accepts a forged token", &fakeMcp{acceptAnyToken: true}, false, "refusals.random", true},
		{"accepts a token for another audience", &fakeMcp{ignoreAudience: true}, true, "refusals.audience", true},
		{"accepts a bound token without its proof", &fakeMcp{requireDPoP: true, ignoreProof: true}, true, "refusals.no_proof", true},
		{"DPoP required, not offered", &fakeMcp{requireDPoP: true, noDPoPAtAS: true}, false, "dpop.required", false},
		{"not an MCP endpoint", &fakeMcp{notFound: true}, false, "address.reach", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := runDoctorOn(t, c.fake, c.token)
			if r.OK || r.FirstFailure == nil {
				t.Fatalf("the run must fail")
			}
			if r.FirstFailure.ID != c.id {
				t.Fatalf("first failure = %s (%s), want %s", r.FirstFailure.ID, r.FirstFailure.Detail, c.id)
			}
			if r.FirstFailure.Security != c.security {
				t.Fatalf("security = %v, want %v", r.FirstFailure.Security, c.security)
			}
			if r.FirstFailure.Fix == "" {
				t.Fatal("the first failure must come with a fix")
			}
			if c.security && r.Summary["security_failures"] == 0 {
				t.Fatal("security failures must be counted")
			}
		})
	}
}

func TestDoctorSendsNoCredentialAfterAFailedMetadataCheck(t *testing.T) {
	asked := false
	f := &fakeMcp{wrongIssuer: true}
	srv := f.start()
	defer srv.Close()
	d := &mcpDoctor{target: srv.URL + "/mcp", hc: noRedirectClient(srv.Client()), log: io.Discard, sleep: func(time.Duration) {},
		tokenFor: func(string, string, bool) (*mcpToken, error) { asked = true; return nil, nil }}
	d.run()
	if asked {
		t.Fatal("no token may be requested when the issuer check failed")
	}
	if c := checkByID(buildMcpDoctorReport(d), "token.issue"); c == nil || c.Status != mcpSkip {
		t.Fatalf("token step must be skipped: %+v", c)
	}
}

func TestDoctorWithDPoPChecksTheProofs(t *testing.T) {
	r := runDoctorOn(t, &fakeMcp{requireDPoP: true}, true)
	if !r.OK {
		t.Fatalf("first failure: %+v", r.FirstFailure)
	}
	wantStatus(t, r, "dpop.required", mcpPass)
	wantStatus(t, r, "refusals.no_proof", mcpPass)
	wantStatus(t, r, "refusals.wrong_key", mcpPass)
	wantStatus(t, r, "call.tools_list", mcpPass)
	if r.Server.RequiresDPoP != "yes" {
		t.Fatalf("requires_dpop = %s", r.Server.RequiresDPoP)
	}
}

func TestDoctorWarnsWithoutAChallengeHeaderAndStillFindsTheMetadata(t *testing.T) {
	r := runDoctorOn(t, &fakeMcp{noChallenge: true}, false)
	c := wantStatus(t, r, "challenge.header", mcpWarn)
	if !strings.Contains(c.Fix, "WWW-Authenticate: Bearer resource_metadata=") {
		t.Fatalf("fix = %q", c.Fix)
	}
	wantStatus(t, r, "metadata.document", mcpPass)
	if !r.OK {
		t.Fatal("a warning must not fail the run")
	}
}

func TestDoctorRegistrationPaths(t *testing.T) {
	r := runDoctorOn(t, &fakeMcp{noCIMD: true, dcr: "closed"}, false)
	if r.Server.CIMD != "no" || r.Server.DCR != "needs_token" {
		t.Fatalf("server facts = %+v", r.Server)
	}
	wantStatus(t, r, "registration.automatic", mcpWarn)
	r = runDoctorOn(t, &fakeMcp{noCIMD: true, dcr: "open"}, false)
	if r.Server.DCR != "open" {
		t.Fatalf("an endpoint that judges an open request is open, got %s", r.Server.DCR)
	}
}

func TestDoctorOutputHoldsNoToken(t *testing.T) {
	f := &fakeMcp{acceptAnyToken: true}
	r := runDoctorOn(t, f, true)
	var human bytes.Buffer
	printMcpDoctorReport(&human, r)
	asJSON, _ := json.Marshal(r)
	for _, out := range []string{human.String(), string(asJSON)} {
		if strings.Contains(out, f.goodToken) || strings.Contains(out, f.otherToken) || strings.Contains(out, "eyJ") {
			t.Fatalf("the output must hold no token:\n%s", out)
		}
	}
	if !strings.Contains(human.String(), "First problem (security)") {
		t.Fatalf("the report must name the first problem:\n%s", human.String())
	}
}

func TestAddressChecks(t *testing.T) {
	for target, id := range map[string]string{
		"ftp://example.com/mcp": "address.url", "https://example.com/mcp#x": "address.fragment", "http://mcp.example.com/mcp": "address.tls",
	} {
		d := &mcpDoctor{target: target, hc: http.DefaultClient, log: io.Discard}
		d.run()
		if len(d.checks) != 1 || d.checks[0].ID != id || d.checks[0].Status != mcpFail {
			t.Errorf("%s: checks = %+v", target, d.checks)
		}
	}
}

func TestParseChallenges(t *testing.T) {
	schemes, params := parseChallenges([]string{`DPoP resource_metadata="https://x/.well-known/oauth-protected-resource/mcp", scope="a b", algs="ES256"`, `Bearer realm="x"`})
	if len(schemes) != 2 || schemes[0] != "DPoP" || schemes[1] != "Bearer" {
		t.Fatalf("schemes = %v", schemes)
	}
	if params["resource_metadata"] != "https://x/.well-known/oauth-protected-resource/mcp" || params["scope"] != "a b" {
		t.Fatalf("params = %v", params)
	}
}

func TestMetadataAddressesFollowTheSpecificationOrder(t *testing.T) {
	got := asMetadataURLs("https://app.example.com/orgs/acme/api/v1")
	want := []string{
		"https://app.example.com/.well-known/oauth-authorization-server/orgs/acme/api/v1",
		"https://app.example.com/.well-known/openid-configuration/orgs/acme/api/v1",
		"https://app.example.com/orgs/acme/api/v1/.well-known/openid-configuration",
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("got %v", got)
	}
	if got := asMetadataURLs("https://as.example.com"); len(got) != 2 || !strings.HasSuffix(got[0], "/.well-known/oauth-authorization-server") {
		t.Fatalf("got %v", got)
	}
}

func TestResourcePrefixMatch(t *testing.T) {
	if !resourcePrefixMatch("https://a.example/mcp/v1", "https://a.example/mcp") || resourcePrefixMatch("https://a.example/mcp2", "https://a.example/mcp") ||
		resourcePrefixMatch("https://b.example/mcp", "https://a.example/mcp") {
		t.Fatal("prefix rule is wrong")
	}
}

func TestRedactSecrets(t *testing.T) {
	in := "token eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl and key lmk_abcdefghijklmnop"
	out := redactSecrets(in)
	if strings.Contains(out, "eyJ") || strings.Contains(out, "lmk_abc") {
		t.Fatalf("not redacted: %s", out)
	}
}

func TestLocalHosts(t *testing.T) {
	for _, h := range []string{"localhost", "127.0.0.1", "mcp.northwind-labs.test", "10.1.2.3", "192.168.1.5", "buildbox", "api.internal"} {
		if !isLocalHost(h) {
			t.Errorf("%s is not reachable from the internet", h)
		}
	}
	if isLocalHost("mcp.acme.dev") {
		t.Error("a public name is not local")
	}
}

// ── client facts ───────────────────────────────────────────────────────

func TestEveryClientFactHasASource(t *testing.T) {
	catalog, err := loadMcpClients()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"claude-code", "claude-ai", "chatgpt", "cursor", "vscode", "windsurf", "codex-cli"}
	if len(catalog.Clients) != len(want) {
		t.Fatalf("%d clients, want %d", len(catalog.Clients), len(want))
	}
	for i, c := range catalog.Clients {
		if c.ID != want[i] {
			t.Errorf("client %d = %s, want %s", i, c.ID, want[i])
		}
		for key, f := range c.Facts {
			switch f.Evidence {
			case "tested":
				if f.Date == "" || f.Version == "" || f.Source == "" {
					t.Errorf("%s.%s: a tested fact needs a date, a version and a source", c.ID, key)
				}
			case "documentation":
				if f.Date == "" || f.Quote == "" {
					t.Errorf("%s.%s: a documented fact needs a date and the quoted sentence", c.ID, key)
				}
				if u, err := url.Parse(f.Source); err != nil || u.Scheme != "https" {
					t.Errorf("%s.%s: a documented fact needs the https address of the page, got %q", c.ID, key, f.Source)
				}
			case "none":
				if f.Value != "unknown" {
					t.Errorf("%s.%s: value %q has no source; without one the value must be unknown", c.ID, key, f.Value)
				}
			default:
				t.Errorf("%s.%s: unknown evidence %q", c.ID, key, f.Evidence)
			}
			if f.Evidence != "none" && f.Value == "unknown" {
				t.Errorf("%s.%s: a sourced fact cannot be unknown", c.ID, key)
			}
		}
	}
}

func clientByID(t *testing.T, id string) mcpClient {
	t.Helper()
	catalog, _ := loadMcpClients()
	for _, c := range catalog.Clients {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no client %s", id)
	return mcpClient{}
}

func TestClientVerdicts(t *testing.T) {
	open := mcpServerFacts{HTTPS: true, RequiresDPoP: "no", CIMD: "yes", DCR: "needs_token", PKCES256: "yes", PublicClients: "yes"}

	v := evaluateClient(clientByID(t, "claude-code"), open)
	if v.Verdict != clientFits {
		t.Fatalf("Claude Code with CIMD and no DPoP: %s %v", v.Verdict, v.Reasons)
	}

	dpop := open
	dpop.RequiresDPoP = "yes"
	v = evaluateClient(clientByID(t, "claude-code"), dpop)
	if v.Verdict != clientCannot || !strings.Contains(strings.Join(v.Reasons, " "), "sends no DPoP proof") || !strings.Contains(strings.Join(v.Reasons, " "), "tested on ") {
		t.Fatalf("Claude Code with DPoP required: %s %v", v.Verdict, v.Reasons)
	}
	// No documentation states DPoP for the other clients: never a claim.
	for _, id := range []string{"cursor", "vscode", "windsurf", "codex-cli"} {
		if v := evaluateClient(clientByID(t, id), dpop); v.Verdict != clientNotVerified {
			t.Errorf("%s with DPoP required must be not verified, got %s", id, v.Verdict)
		}
	}

	manual := open
	manual.CIMD = "no"
	v = evaluateClient(clientByID(t, "claude-code"), manual)
	if v.Verdict != clientManualStep || !strings.Contains(strings.Join(v.Reasons, " "), "--client-id") {
		t.Fatalf("no automatic registration: %s %v", v.Verdict, v.Reasons)
	}

	local := open
	local.LocalAddress = true
	for _, id := range []string{"claude-ai", "chatgpt"} {
		if v := evaluateClient(clientByID(t, id), local); v.Verdict != clientCannot {
			t.Errorf("%s cannot reach a local address, got %s", id, v.Verdict)
		}
	}
	port := open
	port.Port = "8443"
	if v := evaluateClient(clientByID(t, "claude-ai"), port); v.Verdict != clientCannot {
		t.Errorf("Claude.ai connects on port 443 only, got %s", v.Verdict)
	}

	allow := open
	allow.AllowedClients = 2
	if v := evaluateClient(clientByID(t, "vscode"), allow); v.Verdict != clientManualStep {
		t.Errorf("an allow list needs a manual step, got %s", v.Verdict)
	}

	// A client without any verified fact gets no claim.
	unknown := mcpClient{ID: "x", Name: "X", Facts: map[string]mcpClientFact{}}
	if v := evaluateClient(unknown, open); v.Verdict != clientNotVerified {
		t.Fatalf("no facts, no claim: got %s", v.Verdict)
	}
}

func TestMcpServersUpdateSendsOnlyWhatWasGiven(t *testing.T) {
	_, reqs, err := runAgainstFakeServer(t, 200, `{"data":{"server_id":"mcp_1"}}`, "mcp", "servers", "update", "mcp_1", "--require-dpop", "--allowed-client", "", "--token-lifetime", "900")
	if err == nil || len(reqs) != 0 || !strings.Contains(err.Error(), "every client of the organization may request tokens") {
		t.Fatalf("emptying the list of allowed clients must need --yes in a script, got err=%v reqs=%d", err, len(reqs))
	}
	_, reqs, err = runAgainstFakeServer(t, 200, `{"data":{"server_id":"mcp_1"}}`, "mcp", "servers", "update", "mcp_1", "--require-dpop", "--allowed-client", "", "--token-lifetime", "900", "--yes")
	if err != nil {
		t.Fatal(err)
	}
	req := expectOneRequest(t, reqs, "PATCH", adminBase+"/mcp/servers/mcp_1")
	if len(req.Body) != 3 || req.Body["require_dpop"] != true || req.Body["token_lifetime"] != float64(900) {
		t.Fatalf("body = %v", req.Body)
	}
	if list, ok := req.Body["allowed_client_ids"].([]interface{}); !ok || len(list) != 0 {
		t.Fatalf("an empty value must empty the list, got %v", req.Body["allowed_client_ids"])
	}
	if _, reqs, err := runAgainstFakeServer(t, 200, `{}`, "mcp", "servers", "update", "mcp_1"); err == nil || len(reqs) != 0 {
		t.Fatalf("no flag must send nothing, got err=%v reqs=%d", err, len(reqs))
	}
}
