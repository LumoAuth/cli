package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const idpBase = adminBase + "/external-user-issuers"

const idpRow = `{"id":12,"name":"Customer sign-in","issuer":"https://acme.us.auth0.com/","keySource":"jwks_uri","jwks":null,
	"jwksUri":"https://acme.us.auth0.com/.well-known/jwks.json","audiences":["https://api.acme.com"],"authorizedParties":[],
	"requiredClaims":[{"claim":"token_use","value":"access"}],"agentIds":["agt_1","agt_2"],"scopes":["invoices:read"],
	"maxTokenAgeSeconds":600,"tokenLifetimeSeconds":900,"maxUsers":1000,"users":3,"displayClaim":null,"enabled":true,
	"createdAt":"2027-01-01T10:00:00+00:00","updatedAt":null}`

func TestIdentityProvidersList(t *testing.T) {
	res := fakeRun{answer: fixed(200, `{"data":[`+idpRow+`],"total":1}`)}.run(t,
		"agents", "identity-providers", "list", "-o", "table").ok(t)
	req := res.one(t, "GET", idpBase)
	if req.Header.Get("X-API-Key") != "lmk_test" {
		t.Error("the Admin API call went without the API key")
	}
	wantContains(t, res.stdout, "ID", "ISSUER", "12", "Customer sign-in", "https://acme.us.auth0.com/", "jwks uri", "2", "3", "yes")

	res = fakeRun{answer: fixed(200, `{"data":[],"total":0}`)}.run(t, "agents", "idp", "list", "-o", "table").ok(t)
	wantContains(t, res.stderr, "No identity provider is registered", "lumo agents identity-providers add --help")

	// -o json is the answer as it came.
	res = fakeRun{answer: fixed(200, `{"data":[`+idpRow+`],"total":1}`)}.run(t, "agents", "identity-providers", "list", "-o", "json").ok(t)
	wantContains(t, res.stdout, `"total": 1`, `"keySource": "jwks_uri"`)
}

func TestIdentityProvidersShow(t *testing.T) {
	res := fakeRun{answer: fixed(200, `{"data":`+idpRow+`}`)}.run(t,
		"agents", "identity-providers", "show", "12", "-o", "table").ok(t)
	res.one(t, "GET", idpBase+"/12")
	wantContains(t, res.stdout,
		"Issuer:                https://acme.us.auth0.com/",
		"Keys:                  https://acme.us.auth0.com/.well-known/jwks.json",
		"Required claims:       token_use=access",
		"Agents:                agt_1, agt_2",
		"Oldest token accepted: 600 seconds",
		"Users:                 3 of at most 1000",
		"Display claim:         none",
		"Enabled:               yes")

	// An id that is no number never reaches the server.
	fakeRun{}.run(t, "agents", "identity-providers", "show", "clerk").
		refusedLocally(t, "is not the id of an identity provider", "lumo agents identity-providers list")
}

// A text that the server returns is untrusted: a control character is shown
// as its code point and never reaches the terminal.
func TestIdentityProvidersShowMakesHiddenCharactersVisible(t *testing.T) {
	res := fakeRun{answer: fixed(200, `{"data":{"id":1,"name":"Clerk\u001b[2J","issuer":"https://x.example","keySource":"metadata"}}`)}.run(t,
		"agents", "identity-providers", "show", "1", "-o", "table").ok(t)
	wantContains(t, res.stdout, "Clerk[U+001B][2J", "from the metadata of the issuer")
	if strings.Contains(res.stdout, "\x1b") {
		t.Error("an escape character reached the terminal")
	}
}

func TestIdentityProvidersAddWithAPreset(t *testing.T) {
	res := fakeRun{answer: fixed(201, `{"data":`+idpRow+`}`)}.run(t,
		"agents", "identity-providers", "add", "--preset", "auth0", "--issuer", "https://acme.us.auth0.com/",
		"--audience", "https://api.acme.com", "--agent", "agt_1, agt_2", "--agent", "agt_1", "--scope", "invoices:read", "-o", "table").ok(t)
	req := res.one(t, "POST", idpBase)
	// The preset gives the name and fills the JWKS address from the issuer.
	wantJSONBody(t, req.Body, `{"name":"Auth0","issuer":"https://acme.us.auth0.com/",
		"jwksUri":"https://acme.us.auth0.com/.well-known/jwks.json","audiences":["https://api.acme.com"],
		"agentIds":["agt_1","agt_2"],"scopes":["invoices:read"]}`)
	wantContains(t, res.stdout, "Identity provider 12 registered: Customer sign-in",
		"Keys:         https://acme.us.auth0.com/.well-known/jwks.json", "Agents:       agt_1, agt_2")
	wantContains(t, res.stderr, "About Auth0 tokens:", "A token that is signed with HS256 is refused.")
}

func TestIdentityProvidersAddSendsEveryField(t *testing.T) {
	dir := t.TempDir()
	jwks := filepath.Join(dir, "jwks.json")
	if err := os.WriteFile(jwks, []byte(`{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","x":"AA","y":"BB"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	res := fakeRun{answer: fixed(201, `{"data":{"id":3,"name":"Own","issuer":"https://login.example.com","keySource":"jwks",
		"jwks":{"keys":[{"kty":"EC"}]},"agentIds":[],"enabled":false}}`)}.run(t,
		"agents", "identity-providers", "add", "--name", "Own", "--issuer", "https://login.example.com",
		"--jwks-file", jwks, "--audience", "a,b", "--audience", "c", "--authorized-party", "app_1",
		"--required-claim", "token_use=access", "--required-claim", "tier = gold", "--scope", "orders:read,orders:write",
		"--max-token-age", "120", "--token-lifetime", "300", "--max-users", "50", "--display-claim", "email", "--disabled", "-o", "table").ok(t)
	req := res.one(t, "POST", idpBase)
	// An audience is an exact string: a comma does not split it.
	wantJSONBody(t, req.Body, `{"name":"Own","issuer":"https://login.example.com",
		"jwks":{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","x":"AA","y":"BB"}]},
		"audiences":["a,b","c"],"authorizedParties":["app_1"],
		"requiredClaims":[{"claim":"token_use","value":"access"},{"claim":"tier","value":"gold"}],
		"scopes":["orders:read","orders:write"],"maxTokenAgeSeconds":120,"tokenLifetimeSeconds":300,"maxUsers":50,
		"displayClaim":"email","enabled":false}`)
	wantContains(t, res.stdout, "Keys:         1 key stored in the registration")
	wantContains(t, res.stderr, "The registration is switched off", "--enable",
		"No agent is on the list", "lumo agents identity-providers update 3 --add-agent")
	if strings.Contains(res.stderr, "tokens:") {
		t.Errorf("notes of a preset without a preset:\n%s", res.stderr)
	}

	res = fakeRun{answer: fixed(201, `{"data":{"id":4}}`)}.run(t,
		"agents", "identity-providers", "add", "--preset", "custom", "--name", "Own", "--issuer", "https://login.example.com",
		"--keys-from-metadata", "--audience", "a", "--scope", "orders:read").ok(t)
	body := res.one(t, "POST", idpBase).Body
	if _, sent := body["jwks"]; sent {
		t.Error("jwks was sent with --keys-from-metadata")
	}
	if _, sent := body["jwksUri"]; sent {
		t.Error("jwksUri was sent with --keys-from-metadata")
	}
}

func TestIdentityProvidersAddRefusesLocally(t *testing.T) {
	base := []string{"agents", "identity-providers", "add", "--audience", "a", "--scope", "orders:read"}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }

	fakeRun{}.run(t, with("--preset", "auth0")...).refusedLocally(t, "--issuer is required")
	fakeRun{}.run(t, with("--preset", "keycloak", "--issuer", "https://kc.example.com")...).
		refusedLocally(t, `--preset "keycloak" is not known`, "clerk, auth0, supabase, firebase, cognito, entra, okta, custom")
	// The issuer of Auth0 ends with a slash. The command says the form and does not guess.
	fakeRun{}.run(t, with("--preset", "auth0", "--issuer", "https://acme.us.auth0.com")...).
		refusedLocally(t, "does not have the form that Auth0 uses: https://{your-auth0-domain}/", "--jwks-uri")
	fakeRun{}.run(t, with("--preset", "clerk", "--issuer", "https://{frontend-api-host}")...).
		refusedLocally(t, "still holds the placeholder {frontend-api-host}")
	fakeRun{}.run(t, with("--preset", "firebase", "--issuer", "https://securetoken.google.com/demo")...).
		refusedLocally(t, "the preset firebase has no address for the keys")
	fakeRun{}.run(t, with("--issuer", "https://login.example.com", "--jwks-uri", "https://login.example.com/jwks")...).
		refusedLocally(t, "--name is required without a preset")
	fakeRun{}.run(t, with("--name", "Own", "--issuer", "https://login.example.com")...).
		refusedLocally(t, "say where the keys come from", "--keys-from-metadata")
	fakeRun{}.run(t, with("--name", "Own", "--issuer", "https://login.example.com", "--jwks-uri", "https://x.example/jwks", "--keys-from-metadata")...).
		refusedLocally(t, "give the keys in one way")
	fakeRun{}.run(t, with("--preset", "clerk", "--issuer", "https://clerk.acme.com", "--required-claim", "token_use")...).
		refusedLocally(t, "not in the form claim=value")
	fakeRun{}.run(t, with("--preset", "clerk", "--issuer", "https://clerk.acme.com", "--display-claim", "phone")...).
		refusedLocally(t, "--display-claim is one of email, name, preferred_username or none")
	fakeRun{}.run(t, "agents", "identity-providers", "add", "--preset", "clerk", "--issuer", "https://clerk.acme.com", "--scope", "orders:read").
		refusedLocally(t, "give --audience at least once")
	fakeRun{}.run(t, "agents", "identity-providers", "add", "--preset", "clerk", "--issuer", "https://clerk.acme.com", "--audience", "a").
		refusedLocally(t, "give --scope at least once", "resource:action")

	notAKeySet := filepath.Join(t.TempDir(), "key.json")
	if err := os.WriteFile(notAKeySet, []byte(`{"kty":"EC"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeRun{}.run(t, with("--name", "Own", "--issuer", "https://login.example.com", "--jwks-file", notAKeySet)...).
		refusedLocally(t, "is not a JSON Web Key Set")
}

// A key flag wins over the address of the preset, also for an issuer that
// does not have the form of the preset (a custom domain).
func TestIdentityProvidersAddKeyFlagReplacesThePresetAddress(t *testing.T) {
	res := fakeRun{answer: fixed(201, `{"data":{"id":5}}`)}.run(t,
		"agents", "identity-providers", "add", "--preset", "supabase", "--issuer", "https://auth.acme.com/auth/v1",
		"--jwks-uri", "https://auth.acme.com/auth/v1/.well-known/jwks.json", "--audience", "authenticated", "--scope", "orders:read").ok(t)
	body := res.one(t, "POST", idpBase).Body
	if body["jwksUri"] != "https://auth.acme.com/auth/v1/.well-known/jwks.json" || body["name"] != "Supabase" {
		t.Errorf("body = %v", body)
	}
}

func TestIdentityProviderPresetFillsTheJwksAddress(t *testing.T) {
	for _, c := range []struct{ preset, issuer, want string }{
		{"clerk", "https://clerk.acme.com", "https://clerk.acme.com/.well-known/jwks.json"},
		{"auth0", "https://acme.eu.auth0.com/", "https://acme.eu.auth0.com/.well-known/jwks.json"},
		{"supabase", "https://abcdefgh.supabase.co/auth/v1", "https://abcdefgh.supabase.co/auth/v1/.well-known/jwks.json"},
		{"cognito", "https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_Ab12", "https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_Ab12/.well-known/jwks.json"},
		{"entra", "https://login.microsoftonline.com/8b1c0e2e-0000-4000-8000-5d3f3f1f2a10/v2.0", "https://login.microsoftonline.com/8b1c0e2e-0000-4000-8000-5d3f3f1f2a10/discovery/v2.0/keys"},
		{"okta", "https://acme.okta.com/oauth2/aus1abc", "https://acme.okta.com/oauth2/aus1abc/v1/keys"},
	} {
		p, _ := findIdpPreset(c.preset)
		if got, ok := idpPresetJwksURI(p, c.issuer); !ok || got != c.want {
			t.Errorf("%s %s: got %q (%v), want %q", c.preset, c.issuer, got, ok, c.want)
		}
	}
	for _, c := range []struct{ preset, issuer string }{
		{"clerk", "https://clerk.acme.com/"},                  // no slash at the end for Clerk
		{"auth0", "https://acme.eu.auth0.com"},                // a slash at the end for Auth0
		{"auth0", "https://acme.eu.auth0.com/extra/"},         // one host part only
		{"supabase", "https://abc.supabase.co"},               // the path is part of the issuer
		{"entra", "https://login.microsoftonline.com/x/v1.0"}, // v2.0 tokens only
		{"okta", "https://acme.okta.com"},                     // the org authorization server
		{"firebase", "https://securetoken.google.com/demo"},   // no JWKS address in the preset
		{"custom", "https://login.example.com"},
		{"clerk", "http://clerk.acme.com"},
	} {
		p, _ := findIdpPreset(c.preset)
		if got, ok := idpPresetJwksURI(p, c.issuer); ok {
			t.Errorf("%s %s: filled %q, want no address", c.preset, c.issuer, got)
		}
	}
}

func TestIdentityProvidersUpdate(t *testing.T) {
	answer := `{"data":` + idpRow + `,"changed":["scope_ceiling","audiences"],"revokedTokens":4}`
	res := fakeRun{answer: fixed(200, answer)}.run(t,
		"agents", "identity-providers", "update", "12", "--audience", "https://api.acme.com", "--scope", "invoices:read", "-o", "table").ok(t)
	req := res.one(t, "PATCH", idpBase+"/12")
	// Only what was named goes out.
	wantJSONBody(t, req.Body, `{"audiences":["https://api.acme.com"],"scopes":["invoices:read"]}`)
	wantContains(t, res.stdout, "Identity provider 12 changed: audiences, scope ceiling", "Enabled:      yes", "Tokens ended: 4")

	// A new key source replaces the stored one whatever it was: both members go out.
	res = fakeRun{answer: fixed(200, answer)}.run(t,
		"agents", "identity-providers", "update", "12", "--jwks-uri", "https://acme.us.auth0.com/.well-known/jwks.json").ok(t)
	wantJSONBody(t, res.one(t, "PATCH", idpBase+"/12").Body, `{"jwks":null,"jwksUri":"https://acme.us.auth0.com/.well-known/jwks.json"}`)
	res = fakeRun{answer: fixed(200, answer)}.run(t, "agents", "identity-providers", "update", "12", "--keys-from-metadata").ok(t)
	wantJSONBody(t, res.one(t, "PATCH", idpBase+"/12").Body, `{"jwks":null,"jwksUri":null}`)

	res = fakeRun{answer: fixed(200, answer)}.run(t,
		"agents", "identity-providers", "update", "12", "--disable", "--no-agents", "--clear-authorized-parties",
		"--clear-required-claims", "--display-claim", "none", "--name", "Customers").ok(t)
	wantJSONBody(t, res.one(t, "PATCH", idpBase+"/12").Body,
		`{"enabled":false,"agentIds":[],"authorizedParties":[],"requiredClaims":[],"displayClaim":null,"name":"Customers"}`)

	res = fakeRun{answer: fixed(200, `{"data":`+idpRow+`,"changed":[],"revokedTokens":0}`)}.run(t,
		"agents", "identity-providers", "update", "12", "--enable", "-o", "table").ok(t)
	wantContains(t, res.stdout, "already has these values. Nothing was changed")

	for _, c := range [][]string{
		{"nothing to change"},
		{"--enable and --disable do not go together", "--enable", "--disable"},
		{"--audience needs at least one value", "--audience", " "},
		{"--scope needs at least one value", "--scope", ","},
		{"Use one way", "--agent", "agt_1", "--add-agent", "agt_2"},
		{"Use one way", "--no-agents", "--remove-agent", "agt_2"},
		{"--no-agents and a new list", "--no-agents", "--agent", "agt_2"},
	} {
		fakeRun{}.run(t, append([]string{"agents", "identity-providers", "update", "12"}, c[1:]...)...).refusedLocally(t, c[0])
	}
}

// --add-agent and --remove-agent read the stored list and send the whole new list.
func TestIdentityProvidersUpdateAddsAndRemovesOneAgent(t *testing.T) {
	answer := func(r recordedRequest) (int, string) {
		if r.Method == "GET" {
			return 200, `{"data":` + idpRow + `}`
		}
		return 200, `{"data":` + idpRow + `,"changed":["agents"],"revokedTokens":1}`
	}
	res := fakeRun{answer: answer}.run(t,
		"agents", "identity-providers", "update", "12", "--add-agent", "agt_3", "--remove-agent", "agt_1", "-o", "table").ok(t)
	if len(res.reqs) != 2 || res.reqs[0].Method != "GET" || res.reqs[1].Method != "PATCH" {
		t.Fatalf("requests: %+v", res.reqs)
	}
	wantJSONBody(t, res.reqs[1].Body, `{"agentIds":["agt_2","agt_3"]}`)
	wantContains(t, res.stdout, "Identity provider 12 changed: agents", "Tokens ended: 1")

	res = fakeRun{answer: answer}.run(t, "agents", "identity-providers", "update", "12", "--remove-agent", "agt_9")
	if res.err == nil || len(res.reqs) != 1 {
		t.Fatalf("expected a refusal after the read, got err=%v reqs=%d", res.err, len(res.reqs))
	}
	wantContains(t, res.err.Error(), "agent agt_9 is not on the list of identity provider 12. Nothing was changed")
}

func TestIdentityProvidersRemoveAsksFirst(t *testing.T) {
	fakeRun{}.run(t, "agents", "identity-providers", "remove", "12").
		refusedLocally(t, "refusing to remove identity provider 12 without confirmation; re-run with --yes")

	res := fakeRun{answer: fixed(200, `{"message":"Registration removed","revokedTokens":2,"accountsKept":3}`)}.run(t,
		"agents", "identity-providers", "remove", "12", "--yes", "-o", "table").ok(t)
	req := res.one(t, "DELETE", idpBase+"/12")
	if req.Body != nil {
		t.Errorf("DELETE sent a body: %v", req.Body)
	}
	wantContains(t, res.stdout, "Identity provider 12 removed", "Tokens ended:  2", "Accounts kept: 3")
}

// The plan refusal says the limit with its numbers and where to look. It
// names no plan, also when the answer carries one.
func TestIdentityProvidersAddSaysThePlanLimit(t *testing.T) {
	res := fakeRun{answer: fixed(403, `{"error":"plan_limit_reached","message":"Plan limit reached for external user issuers (1 of 1)",
		"limit":"external_user_issuers","included":1,"current":1,"upgrade":{"plan":"pro"}}`)}.run(t,
		"agents", "identity-providers", "add", "--preset", "clerk", "--issuer", "https://clerk.acme.com",
		"--audience", "https://api.acme.com", "--scope", "invoices:read")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	if got, want := res.err.Error(), "The plan of this organization includes 1 registered identity provider, and 1 is registered. Nothing was registered."; got != want {
		t.Errorf("message\n got: %s\nwant: %s", got, want)
	}
	hint := errorHint(res.err)
	wantContains(t, hint, "lumo agents identity-providers remove", "/orgs/acme/portal/billing")
	for _, word := range []string{"Pro", "Business", "Upgrade", "add-on", "sales"} {
		if strings.Contains(hint, word) || strings.Contains(res.err.Error(), word) {
			t.Errorf("the refusal names %q:\n%s\n%s", word, res.err, hint)
		}
	}
	if exitCode(res.err) != ExitAuth {
		t.Errorf("exit code %d", exitCode(res.err))
	}
	// The JSON failure keeps the code of the server.
	if f := failureFromError(res.err, hint); f.Code != "plan_limit_reached" || f.Status != 403 {
		t.Errorf("failure = %+v", f)
	}

	res = fakeRun{answer: fixed(403, `{"error":"plan_limit_reached","message":"Plan limit reached for external user issuers (3 of 3)",
		"limit":"external_user_issuers","included":3,"current":3,"upgrade":{"plan":"business"}}`)}.run(t,
		"agents", "identity-providers", "update", "12", "--enable")
	if res.err == nil || !strings.Contains(res.err.Error(), "includes 3 registered identity providers, and 3 are registered. Nothing was changed.") {
		t.Errorf("err = %v", res.err)
	}
}

// A refused field is named by its flag.
func TestIdentityProvidersAddNamesTheFlagOfARefusedField(t *testing.T) {
	res := fakeRun{answer: fixed(400, `{"error":"invalid_request","message":"List each scope by name. A wildcard is not accepted here.","status":400,"details":{"field":"scopes"}}`)}.run(t,
		"agents", "identity-providers", "add", "--preset", "clerk", "--issuer", "https://clerk.acme.com", "--audience", "a", "--scope", "orders:*")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	wantContains(t, res.err.Error(), "A wildcard is not accepted here.", "Next: correct --scope and run the command again. Nothing was registered.")

	// The address that the preset made is named, because the person did not type it.
	res = fakeRun{answer: fixed(400, `{"error":"invalid_request","message":"The address of the keys must be a public https address.","status":400,"details":{"field":"jwksUri"}}`)}.run(t,
		"agents", "identity-providers", "add", "--preset", "clerk", "--issuer", "https://clerk.acme.test", "--audience", "a", "--scope", "orders:read")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	wantContains(t, res.err.Error(), "the preset made the address https://clerk.acme.test/.well-known/jwks.json from the issuer", "Check --issuer")
}

// A 'lumo login' token does not pass the server's check for a recent
// sign-in. The hint names the way that works.
func TestIdentityProvidersWriteWithALoginTokenPointsToAnAPIKey(t *testing.T) {
	res := fakeRun{login: true, answer: fixed(401, `{"error":"insufficient_user_authentication","message":"This action requires the user to have signed in within the last 600 seconds; obtain a new access token with max_age=600.","status":401}`)}.run(t,
		"agents", "identity-providers", "remove", "12", "--yes")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	if got := res.one(t, "DELETE", idpBase+"/12").Header.Get("Authorization"); got != "Bearer at_test" {
		t.Errorf("Authorization = %q", got)
	}
	hint := errorHint(res.err)
	wantContains(t, hint, "a 'lumo login' token does not state when you signed in", "lumo logout", "LUMOAUTH_API_KEY", "/portal/settings/api-keys")
	if strings.Contains(hint, "expired") {
		t.Errorf("the hint says that the login expired:\n%s", hint)
	}
}

func TestIdentityProvidersCommandsAreRegisteredWithRunnableHelp(t *testing.T) {
	for _, name := range []string{"list", "show", "add", "update", "remove"} {
		found, _, err := rootCmd.Find([]string{"agents", "identity-providers", name})
		if err != nil || found.Name() != name {
			t.Fatalf("lumo agents identity-providers %s is not registered", name)
		}
		path := found.CommandPath()
		if found.Short == "" || found.Long == "" {
			t.Errorf("%s: no Short or Long", path)
		}
		example := strings.TrimSpace(found.Example)
		if example == "" || strings.Contains(example, "\n") || placeholderRe.MatchString(example) || !strings.Contains(example, path) {
			t.Errorf("%s: the example must be one line that runs the command, without a placeholder: %q", path, example)
		}
		for _, text := range []string{found.Short, found.Long, found.Example} {
			if strings.Contains(text, "—") {
				t.Errorf("%s: help has an em dash", path)
			}
		}
	}
	// The group is listed under "Agents and tools" with its parent.
	if agentsIdpCmd.Parent() != agentsCmd {
		t.Error("identity-providers does not hang under 'lumo agents'")
	}
}

// The Admin API does not serve the presets, so the CLI holds a copy. The
// copy must equal ExternalUserIssuerPresets::PRESETS of the server. Skipped
// without the server repository.
func TestIdentityProviderPresetsMatchTheServer(t *testing.T) {
	path := os.Getenv("LUMO_SERVER_PATH")
	if path == "" {
		path = filepath.Join("..", "..", "server")
	}
	raw, err := os.ReadFile(filepath.Join(path, "src", "Service", "ExternalUser", "ExternalUserIssuerPresets.php"))
	if err != nil {
		t.Skipf("server repository not found (set LUMO_SERVER_PATH or check out the server next to cli/): %v", err)
	}
	src := string(raw)
	start := strings.Index(src, "private const PRESETS = [")
	end := strings.Index(src, "private function __construct")
	if start < 0 || end < start {
		t.Fatal("the PRESETS constant was not found; the server file changed its form")
	}
	block := src[start:end]

	entryRe := regexp.MustCompile(`(?s)(?:'([a-z0-9]+)'|self::CUSTOM) => \[\s*'label' => '([^']*)',\s*'issuer' => '([^']*)',\s*'jwksUri' => '([^']*)',\s*'notes' => \[(.*?)\],\s*\],`)
	noteRe := regexp.MustCompile(`'((?:[^'\\]|\\.)*)',`)
	entries := entryRe.FindAllStringSubmatch(block, -1)
	if len(entries) != len(idpPresets) {
		t.Fatalf("the server has %d presets, the CLI has %d", len(entries), len(idpPresets))
	}
	for i, m := range entries {
		key := m[1]
		if key == "" {
			key = idpPresetCustom
		}
		got := idpPresets[i]
		if got.key != key || got.label != m[2] || got.issuer != m[3] || got.jwksURI != m[4] {
			t.Errorf("preset %d: CLI has %q %q %q %q, server has %q %q %q %q", i, got.key, got.label, got.issuer, got.jwksURI, key, m[2], m[3], m[4])
		}
		var notes []string
		for _, n := range noteRe.FindAllStringSubmatch(m[5], -1) {
			notes = append(notes, strings.ReplaceAll(n[1], `\'`, `'`))
		}
		if strings.Join(notes, "\n") != strings.Join(got.notes, "\n") {
			t.Errorf("preset %s: the notes differ\n CLI:    %q\n server: %q", key, got.notes, notes)
		}
	}
}
