package cmd

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lumoauth/cli/internal/agentkey"
	"github.com/lumoauth/cli/internal/enrollment"
)

func TestRequestTokenRetriesOnceWithTheServersNonce(t *testing.T) {
	var proofs []map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proof := r.Header.Get("DPoP")
		parts := strings.Split(proof, ".")
		if len(parts) != 3 {
			t.Errorf("no DPoP proof on the token request")
		}
		claims := jwtClaims(proof)
		proofs = append(proofs, claims)
		w.Header().Set("Content-Type", "application/json")
		if claims["nonce"] != "server-nonce" {
			w.Header().Set("DPoP-Nonce", "server-nonce")
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"use_dpop_nonce"}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"tok","token_type":"DPoP","expires_in":600,"scope":"mcp:read"}`))
	}))
	defer srv.Close()
	key, _ := agentkey.Generate()
	builds := 0
	ans, err := requestToken(srv.Client(), srv.URL+"/oauth/token", func() (url.Values, error) {
		builds++
		return url.Values{"grant_type": {"client_credentials"}}, nil
	}, key)
	if err != nil || ans.AccessToken != "tok" {
		t.Fatalf("answer %+v, %v", ans, err)
	}
	if len(proofs) != 2 || builds != 2 {
		t.Fatalf("one retry with a new form (a client assertion is single-use): %d proofs, %d forms", len(proofs), builds)
	}
	if proofs[1]["htu"] != srv.URL+"/oauth/token" || proofs[1]["htm"] != "POST" || proofs[1]["ath"] != nil {
		t.Fatalf("proof claims = %v", proofs[1])
	}
}

func TestRequestTokenErrorHoldsNoToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"invalid_scope","error_description":"bad eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl"}`))
	}))
	defer srv.Close()
	_, err := requestToken(srv.Client(), srv.URL, func() (url.Values, error) { return url.Values{}, nil }, nil)
	if err == nil || strings.Contains(err.Error(), "eyJ") || !strings.Contains(err.Error(), "invalid_scope") {
		t.Fatalf("err = %v", err)
	}
}

// An MCP server that requires DPoP, the organization's token endpoint and
// the Admin API in one fake.
func TestMcpTestUsesTheEnrolledKeyAndSendsProofs(t *testing.T) {
	home := t.TempDir()
	key, _ := agentkey.Generate()
	var tokenForm url.Values
	var tokenProof, mcpAuth, mcpProof string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case adminBase + "/mcp/servers/mcp_1":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{
				"server_id": "mcp_1", "resource_uri": srv.URL + "/mcp", "endpoint_url": nil, "scopes_supported": []string{"mcp:read"}, "require_dpop": true}})
		case "/orgs/acme/api/v1/oauth/token":
			raw, _ := io.ReadAll(r.Body)
			tokenForm, _ = url.ParseQuery(string(raw))
			tokenProof = r.Header.Get("DPoP")
			_, _ = w.Write([]byte(`{"access_token":"bound-token","token_type":"DPoP","expires_in":600}`))
		case "/mcp":
			mcpAuth, mcpProof = r.Header.Get("Authorization"), r.Header.Get("DPoP")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	t.Setenv("LUMOAUTH_HOME", home)
	res := &enrollment.Result{AgentID: "agt_enrolled", ClientID: "agt_enrolled", Issuer: srv.URL + "/orgs/acme/api/v1", TokenEndpoint: srv.URL + "/orgs/acme/api/v1/oauth/token"}
	if _, err := enrollment.Save(srv.URL, "acme", "default", key, res, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LUMOAUTH_API_KEY", "lmk_test")
	t.Setenv("LUMOAUTH_ORG_ID", "acme")
	t.Setenv("LUMOAUTH_URL", srv.URL)
	t.Setenv("LUMOAUTH_PROFILE", "")

	old := os.Stdout
	devnull, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	os.Stdout = devnull
	resetCommandFlags(rootCmd)
	rootCmd.SetArgs([]string{"mcp", "test", "mcp_1", "agt_enrolled"})
	err := rootCmd.Execute()
	os.Stdout = old
	devnull.Close()
	rootCmd.SetArgs(nil)
	resetCommandFlags(rootCmd)
	if err != nil {
		t.Fatalf("mcp test failed: %v", err)
	}

	// The token request: a client assertion of the stored key, a proof of
	// another key, the resource of the server.
	if tokenForm.Get("grant_type") != "client_credentials" || tokenForm.Get("client_id") != "agt_enrolled" || tokenForm.Get("resource") != srv.URL+"/mcp" ||
		tokenForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || tokenForm.Get("client_secret") != "" {
		t.Fatalf("token form = %v", tokenForm)
	}
	assertion := tokenForm.Get("client_assertion")
	header := jwtClaims("x." + strings.Split(assertion, ".")[0] + ".x")
	claims := jwtClaims(assertion)
	if header["typ"] != "client-authentication+jwt" || header["kid"] != key.Thumbprint() || claims["aud"] != srv.URL+"/orgs/acme/api/v1" || claims["iss"] != "agt_enrolled" {
		t.Fatalf("assertion header %v claims %v", header, claims)
	}
	if proofThumbprint(tokenProof) == "" || proofThumbprint(tokenProof) == keyID(key) {
		t.Fatal("the DPoP key must be a key of this run, not the stored identity key")
	}
	// The MCP request: the DPoP scheme and a proof of the same key with ath.
	if mcpAuth != "DPoP bound-token" {
		t.Fatalf("Authorization = %q", mcpAuth)
	}
	if proofThumbprint(mcpProof) != proofThumbprint(tokenProof) || jwtClaims(mcpProof)["ath"] == nil || jwtClaims(mcpProof)["htu"] != srv.URL+"/mcp" {
		t.Fatalf("the MCP request needs a proof of the token's key with ath and htu: %v", jwtClaims(mcpProof))
	}
}

// proofJkt is the RFC 7638 thumbprint of the key that signed a DPoP proof.
func proofJkt(proof string) string {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return ""
	}
	header := jwtClaims("x." + parts[0] + ".x")
	jwk, _ := header["jwk"].(map[string]interface{})
	sum := sha256.Sum256([]byte(fmt.Sprintf(`{"crv":"%v","kty":"%v","x":"%v","y":"%v"}`, jwk["crv"], jwk["kty"], jwk["x"], jwk["y"])))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// mintFake is an MCP server that requires DPoP and the Admin API in one
// fake. mint decides the answer of POST /agents/{id}/token.
type mintFake struct {
	srv       *httptest.Server
	mints     []map[string]interface{}
	mcpAuth   string
	mcpProof  string
	mcpCalls  int
	tipCalls  int
	serverDoc map[string]interface{}
}

func newMintFake(t *testing.T, requireDpop bool, mint func(body map[string]interface{}) (int, string)) *mintFake {
	t.Helper()
	f := &mintFake{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case adminBase + "/mcp/servers/mcp_1":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{
				"server_id": "mcp_1", "resource_uri": f.srv.URL + "/mcp", "endpoint_url": nil, "scopes_supported": []string{"mcp:read"}, "require_dpop": requireDpop}})
		case adminBase + "/agents/agt_other/token":
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.mints = append(f.mints, body)
			status, answer := mint(body)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, answer)
		case "/mcp":
			f.mcpCalls++
			f.mcpAuth, f.mcpProof = r.Header.Get("Authorization"), r.Header.Get("DPoP")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
		case adminBase + "/next-steps":
			// A failed run asks for the tip of a refused request. This fake
			// is a server without the route: the run prints no tip.
			f.tipCalls++
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"error":"not_found"}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// run runs `lumo mcp test mcp_1 agt_other` against the fake with an API key
// and an empty LUMOAUTH_HOME, and returns the error and that directory.
func (f *mintFake) run(t *testing.T) (error, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("LUMOAUTH_HOME", home)
	t.Setenv("LUMOAUTH_API_KEY", "lmk_test")
	t.Setenv("LUMOAUTH_ORG_ID", "acme")
	t.Setenv("LUMOAUTH_URL", f.srv.URL)
	t.Setenv("LUMOAUTH_PROFILE", "")
	t.Setenv("LUMOAUTH_AGENT_CLIENT_SECRET", "")
	t.Setenv("AGENT_CLIENT_SECRET", "")
	old := os.Stdout
	devnull, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	os.Stdout = devnull
	resetCommandFlags(rootCmd)
	rootCmd.SetArgs([]string{"mcp", "test", "mcp_1", "agt_other"})
	err := rootCmd.Execute()
	os.Stdout = old
	devnull.Close()
	rootCmd.SetArgs(nil)
	resetCommandFlags(rootCmd)
	return err, home
}

func boundMintAnswer(body map[string]interface{}) (int, string) {
	return 200, fmt.Sprintf(`{"data":{"accessToken":"minted-bound","tokenType":"DPoP","dpopJkt":%q,"expiresIn":300,"scopes":["mcp:read"]}}`, body["dpopJkt"])
}

func TestMcpTestMintsABoundTokenForAServerThatRequiresDPoP(t *testing.T) {
	// The server requires DPoP and this machine holds no key of the agent:
	// the CLI makes a key, asks for a token that is bound to it, and sends
	// a proof of that key with the MCP request.
	f := newMintFake(t, true, boundMintAnswer)
	err, home := f.run(t)
	if err != nil {
		t.Fatalf("mcp test failed: %v", err)
	}
	if len(f.mints) != 1 {
		t.Fatalf("mint requests: %d", len(f.mints))
	}
	jkt, _ := f.mints[0]["dpopJkt"].(string)
	if len(jkt) != 43 || f.mints[0]["resource"] != f.srv.URL+"/mcp" {
		t.Fatalf("the mint must name the key and the resource: %v", f.mints[0])
	}
	if f.mcpAuth != "DPoP minted-bound" {
		t.Fatalf("Authorization = %q", f.mcpAuth)
	}
	if proofJkt(f.mcpProof) != jkt || jwtClaims(f.mcpProof)["ath"] == nil || jwtClaims(f.mcpProof)["htu"] != f.srv.URL+"/mcp" {
		t.Fatalf("the MCP request needs a proof of the key that the mint named, with ath and htu: %v", jwtClaims(f.mcpProof))
	}
	// The key lived in memory only.
	var files []string
	_ = filepath.Walk(home, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			files = append(files, path)
		}
		return nil
	})
	if len(files) != 0 {
		t.Fatalf("nothing may be stored, found %v", files)
	}
}

func TestMcpTestBindsTheTokenWhenTheAgentTakesOnlyBoundTokens(t *testing.T) {
	// The server does not require DPoP, the agent does. The Admin API
	// refuses the bearer mint and names the field; the second request
	// sends a key.
	f := newMintFake(t, false, func(body map[string]interface{}) (int, string) {
		if body["dpopJkt"] == nil {
			return 400, "{\"error\":true,\"message\":\"This agent accepts only DPoP-bound tokens. Send `dpopJkt` (the RFC 7638 SHA-256 thumbprint of the key that will present the token) to mint a token bound to that key.\",\"status\":400}"
		}
		return boundMintAnswer(body)
	})
	err, _ := f.run(t)
	if err != nil {
		t.Fatalf("mcp test failed: %v", err)
	}
	if len(f.mints) != 2 || f.mints[0]["dpopJkt"] != nil || f.mints[1]["dpopJkt"] == nil {
		t.Fatalf("mint requests: %v", f.mints)
	}
	if f.mcpAuth != "DPoP minted-bound" || proofJkt(f.mcpProof) != f.mints[1]["dpopJkt"] {
		t.Fatalf("Authorization = %q, proof key %q", f.mcpAuth, proofJkt(f.mcpProof))
	}
}

func TestMcpTestDoesNotUseAMintedTokenThatIsNotBound(t *testing.T) {
	// A LumoAuth that ignores dpopJkt answers with a bearer token. The CLI
	// asked for a bound token, so it does not send this one anywhere.
	for name, answer := range map[string]string{
		"bearer":      `{"data":{"accessToken":"minted-bearer","tokenType":"Bearer","expiresIn":300}}`,
		"no type":     `{"data":{"accessToken":"minted-bearer","expiresIn":300}}`,
		"another key": `{"data":{"accessToken":"minted-bearer","tokenType":"DPoP","dpopJkt":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","expiresIn":300}}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newMintFake(t, true, func(map[string]interface{}) (int, string) { return 200, answer })
			err, _ := f.run(t)
			if err == nil || !strings.Contains(err.Error(), "not bound") || strings.Contains(err.Error(), "minted-bearer") {
				t.Fatalf("err = %v", err)
			}
			if f.mcpCalls != 0 {
				t.Fatal("the token must not be sent to the MCP server")
			}
		})
	}
}

func TestARefusedBoundMintIsNotAskedAgainAsABearerToken(t *testing.T) {
	f := newMintFake(t, true, func(map[string]interface{}) (int, string) {
		return 400, `{"error":true,"message":"dpopJkt must be the RFC 7638 SHA-256 thumbprint of a public JWK","status":400}`
	})
	err, _ := f.run(t)
	if err == nil || len(f.mints) != 1 || f.mcpCalls != 0 {
		t.Fatalf("err = %v, mints = %d, MCP calls = %d", err, len(f.mints), f.mcpCalls)
	}
}

func TestAgentsCreateWithoutTypeCreatesNoSecret(t *testing.T) {
	// No terminal here: the command sends nothing and names the choices.
	_, reqs, err := runAgainstFakeServer(t, 201, `{"data":{}}`, "agents", "create", "--name", "release-bot")
	if err == nil || len(reqs) != 0 {
		t.Fatalf("without --type nothing may be created by a script: err=%v reqs=%d", err, len(reqs))
	}
	for _, want := range []string{"--type workload", "--workload-provider github", "lumo agents enroll", "--type api_key"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the message must name %q:\n%v", want, err)
		}
	}
	t.Setenv("GITHUB_REPOSITORY", "acme/app")
	t.Setenv("GITHUB_REF", "refs/heads/main")
	if msg := agentsCreateNoTypeMessage("release-bot"); !strings.Contains(msg, `--workload-identity "github:acme/app:refs/heads/main"`) {
		t.Fatalf("in GitHub Actions the command must be exact:\n%s", msg)
	}
}

func TestAgentsCreateWithAnExplicitType(t *testing.T) {
	_, reqs, err := runAgainstFakeServer(t, 201, `{"data":{"agentId":"agt_1"}}`,
		"agents", "create", "--name", "release-bot", "--type", "workload", "--workload-provider", "github",
		"--workload-identity", "github:acme/app:refs/heads/main", "--workload-config", "environment=production", "--capabilities", "deployments:write")
	if err != nil {
		t.Fatal(err)
	}
	body := expectOneRequest(t, reqs, "POST", adminBase+"/agents").Body
	cfg, _ := body["workloadIdentityConfig"].(map[string]interface{})
	if body["identityType"] != "workload" || body["workloadIdentityProvider"] != "github" || body["workloadIdentity"] != "github:acme/app:refs/heads/main" || cfg["environment"] != "production" {
		t.Fatalf("body = %v", body)
	}
	if _, reqs, err := runAgainstFakeServer(t, 201, `{}`, "agents", "create", "--name", "x", "--type", "api_key", "--workload-provider", "github"); err == nil || len(reqs) != 0 {
		t.Fatalf("workload flags need --type workload: err=%v", err)
	}
	if _, reqs, err := runAgainstFakeServer(t, 201, `{}`, "agents", "create", "--name", "x", "--key-expires-in-days", "30"); err == nil || len(reqs) != 0 || !strings.Contains(err.Error(), "--type api_key") {
		t.Fatalf("a key lifetime without --type must be refused: err=%v", err)
	}
}

func TestEnrollNeedsCapabilitiesAndAnOrganization(t *testing.T) {
	_, reqs, err := runAgainstFakeServer(t, 201, `{}`, "agents", "enroll", "--name", "x")
	if err == nil || len(reqs) != 0 || !strings.Contains(err.Error(), "--capabilities") {
		t.Fatalf("err = %v, reqs = %d", err, len(reqs))
	}
	_, reqs, err = runAgainstFakeServer(t, 201, `{}`, "agents", "enroll", "--capabilities", "invoices.read")
	if err == nil || len(reqs) != 0 || !strings.Contains(err.Error(), "invoices:read") {
		t.Fatalf("the dot form must be refused with the right form: %v", err)
	}
}
