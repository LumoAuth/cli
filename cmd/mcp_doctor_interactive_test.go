package cmd

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// fakeAuthorizationServer is an authorization server for the browser
// sign-in of the doctor. Its authorize endpoint answers at once, as a
// signed-in person who approves would, and its token endpoint checks PKCE.
type fakeAuthorizationServer struct {
	srv *httptest.Server
	mu  sync.Mutex

	// What the redirect carries.
	sendIss   string
	sendState string // "" echoes the state of the request

	challenge     string
	authorize     url.Values
	tokenRequests []url.Values
	tokenProofs   []string
}

func newFakeAuthorizationServer(t *testing.T) *fakeAuthorizationServer {
	t.Helper()
	f := &fakeAuthorizationServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f.mu.Lock()
		f.authorize, f.challenge = q, q.Get("code_challenge")
		iss, state := f.sendIss, f.sendState
		f.mu.Unlock()
		if state == "" {
			state = q.Get("state")
		}
		back := url.Values{"code": {"code-1"}, "state": {state}}
		if iss != "" {
			back.Set("iss", iss)
		}
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+back.Encode(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		f.tokenRequests = append(f.tokenRequests, r.PostForm)
		f.tokenProofs = append(f.tokenProofs, r.Header.Get("DPoP"))
		challenge := f.challenge
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		w.Header().Set("Content-Type", "application/json")
		if base64.RawURLEncoding.EncodeToString(sum[:]) != challenge || r.PostForm.Get("code") != "code-1" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		}
		tokenType := "Bearer"
		if r.Header.Get("DPoP") != "" {
			tokenType = "DPoP"
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"access_token": "at-browser-secret", "token_type": tokenType, "expires_in": 300})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// doctor returns a doctor that has read this server's metadata, with a
// browser that follows the redirect to the loopback address.
func (f *fakeAuthorizationServer) doctor(dpop bool) (*mcpDoctor, *strings.Builder) {
	log := &strings.Builder{}
	as := map[string]interface{}{
		"issuer":                 f.srv.URL,
		"authorization_endpoint": f.srv.URL + "/authorize",
		"token_endpoint":         f.srv.URL + "/token",
	}
	if dpop {
		as["dpop_signing_alg_values_supported"] = []interface{}{"ES256"}
	}
	d := &mcpDoctor{target: "https://mcp.example.com/mcp", hc: noRedirectClient(&http.Client{}), log: log, as: as}
	d.facts.Issuer, d.facts.IssParameter = f.srv.URL, "yes"
	d.openBrowser = func(address string) error {
		go func() {
			if resp, err := http.Get(address); err == nil {
				resp.Body.Close()
			}
		}()
		return nil
	}
	return d, log
}

func (f *fakeAuthorizationServer) tokenRequestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.tokenRequests)
}

func TestDoctorBrowserSignInUsesPKCEAndBindsTheToken(t *testing.T) {
	f := newFakeAuthorizationServer(t)
	f.sendIss = f.srv.URL
	d, log := f.doctor(true)

	tok, err := doctorInteractiveToken(d, "client-1", 0, "https://mcp.example.com/mcp", "mcp:read", true)
	if err != nil {
		t.Fatal(err)
	}
	if tok.value != "at-browser-secret" || tok.dpopKey == nil || !strings.Contains(tok.source, "DPoP-bound") {
		t.Errorf("token: source %q, bound %v", tok.source, tok.dpopKey != nil)
	}
	a := f.authorize
	if a.Get("code_challenge_method") != "S256" || a.Get("code_challenge") == "" || a.Get("response_type") != "code" {
		t.Errorf("authorization request without PKCE S256: %v", a)
	}
	if a.Get("resource") != "https://mcp.example.com/mcp" || a.Get("client_id") != "client-1" || a.Get("scope") != "mcp:read" {
		t.Errorf("authorization request: %v", a)
	}
	if !strings.HasPrefix(a.Get("redirect_uri"), "http://127.0.0.1:") || !strings.HasSuffix(a.Get("redirect_uri"), "/callback") {
		t.Errorf("the redirect address must be on the loopback interface: %q", a.Get("redirect_uri"))
	}
	if a.Get("dpop_jkt") != tok.dpopKey.Thumbprint() {
		t.Error("the authorization request must name the key that the token is bound to")
	}
	if f.tokenRequestCount() != 1 {
		t.Fatalf("token requests: %d", f.tokenRequestCount())
	}
	form := f.tokenRequests[0]
	if form.Get("grant_type") != "authorization_code" || form.Get("resource") != "https://mcp.example.com/mcp" || form.Get("redirect_uri") != a.Get("redirect_uri") {
		t.Errorf("token request: %v", form)
	}
	if f.tokenProofs[0] == "" {
		t.Error("the token request must carry a DPoP proof")
	}
	if len(d.checks) != 1 || d.checks[0].ID != "token.iss_response" || d.checks[0].Status != mcpPass {
		t.Errorf("checks: %+v", d.checks)
	}
	if strings.Contains(log.String(), "at-browser-secret") || strings.Contains(log.String(), "code-1") {
		t.Error("the log must hold no token and no code")
	}
}

func TestDoctorBrowserSignInRefusesAResponseFromAnotherIssuer(t *testing.T) {
	for name, iss := range map[string]string{"another issuer": "https://attacker.example", "no issuer": ""} {
		t.Run(name, func(t *testing.T) {
			f := newFakeAuthorizationServer(t)
			f.sendIss = iss
			d, _ := f.doctor(false)

			tok, err := doctorInteractiveToken(d, "client-1", 0, "https://mcp.example.com/mcp", "", false)
			if err == nil || tok != nil {
				t.Fatalf("expected a refusal, got token %v and error %v", tok != nil, err)
			}
			if f.tokenRequestCount() != 0 {
				t.Error("the code must not be sent after a response without the right issuer")
			}
			if len(d.checks) != 1 || d.checks[0].Status != mcpFail || !d.checks[0].Security {
				t.Errorf("checks: %+v", d.checks)
			}
		})
	}
}

func TestDoctorBrowserSignInRefusesAnotherState(t *testing.T) {
	f := newFakeAuthorizationServer(t)
	f.sendIss, f.sendState = f.srv.URL, "state-of-another-sign-in"
	d, _ := f.doctor(false)

	tok, err := doctorInteractiveToken(d, "client-1", 0, "https://mcp.example.com/mcp", "", false)
	if err == nil || tok != nil {
		t.Fatalf("expected a refusal, got token %v and error %v", tok != nil, err)
	}
	if f.tokenRequestCount() != 0 {
		t.Error("the code must not be sent when the state is not the state of this sign-in")
	}
}

func TestDoctorBrowserSignInNeedsAClientWhenRegistrationIsNotOpen(t *testing.T) {
	f := newFakeAuthorizationServer(t)
	d, _ := f.doctor(false)
	d.facts.DCR = "needs_token"
	opened := false
	d.openBrowser = func(string) error { opened = true; return nil }

	_, err := doctorInteractiveToken(d, "", 0, "https://mcp.example.com/mcp", "", false)
	if err == nil || !strings.Contains(err.Error(), "--client-id") {
		t.Fatalf("expected the hint to pass --client-id, got %v", err)
	}
	if opened {
		t.Error("no browser must open without a client")
	}
}

func TestDoctorBrowserSignInUsesTheClientThatTheServerPublishesForTheCLI(t *testing.T) {
	f := newFakeAuthorizationServer(t)
	f.sendIss = f.srv.URL
	d, log := f.doctor(true)
	d.facts.DCR = "needs_token"
	published := f.srv.URL + "/.well-known/lumoauth-cli.json"
	d.as["lumoauth_cli_client_id"] = published

	tok, err := doctorInteractiveToken(d, "", 0, "https://mcp.example.com/mcp", "mcp:read", true)
	if err != nil {
		t.Fatal(err)
	}
	if tok.value != "at-browser-secret" || tok.dpopKey == nil {
		t.Errorf("token: bound %v", tok.dpopKey != nil)
	}
	if f.authorize.Get("client_id") != published || f.tokenRequests[0].Get("client_id") != published {
		t.Errorf("client_id: authorize %q, token %q", f.authorize.Get("client_id"), f.tokenRequests[0].Get("client_id"))
	}
	if !strings.HasPrefix(f.authorize.Get("redirect_uri"), "http://127.0.0.1:") || !strings.HasSuffix(f.authorize.Get("redirect_uri"), "/callback") {
		t.Errorf("redirect address: %q", f.authorize.Get("redirect_uri"))
	}
	if !strings.Contains(log.String(), published) {
		t.Error("the log must say which client signs in")
	}

	// --client-id wins over the published client.
	f2 := newFakeAuthorizationServer(t)
	f2.sendIss = f2.srv.URL
	d2, _ := f2.doctor(false)
	d2.as["lumoauth_cli_client_id"] = f2.srv.URL + "/.well-known/lumoauth-cli.json"
	if _, err := doctorInteractiveToken(d2, "client-1", 0, "https://mcp.example.com/mcp", "", false); err != nil {
		t.Fatal(err)
	}
	if f2.authorize.Get("client_id") != "client-1" {
		t.Errorf("client_id = %q", f2.authorize.Get("client_id"))
	}
}

func TestDoctorBrowserSignInIgnoresAPublishedClientOfAnotherHost(t *testing.T) {
	for _, published := range []string{"https://clients.example.net/cli.json", "http://clients.example.net/cli.json", "not an address", "PREFIX.evil.example/cli.json"} {
		f := newFakeAuthorizationServer(t)
		d, _ := f.doctor(false)
		d.facts.DCR = "needs_token"
		d.as["lumoauth_cli_client_id"] = strings.Replace(published, "PREFIX", f.srv.URL, 1)
		opened := false
		d.openBrowser = func(string) error { opened = true; return nil }
		_, err := doctorInteractiveToken(d, "", 0, "https://mcp.example.com/mcp", "", false)
		if err == nil || !strings.Contains(err.Error(), "--client-id") || opened {
			t.Errorf("%q must not be used as the client of this CLI: err=%v opened=%v", published, err, opened)
		}
	}
}
