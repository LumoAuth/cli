package cmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lumoauth/cli/internal/client"
	"github.com/lumoauth/cli/internal/config"
)

const (
	nextStepsPath = adminBase + "/next-steps"
	findingsPath  = adminBase + "/attention/findings"
)

func refusedSteps(kind string) string {
	return `{"data":{"main":{"key":"next.refused.app.sign_in.client.shop","kind":"` + kind + `","title":"Sign-in with Shop was refused",
	 "body":"LumoAuth refused 3 requests in the last hour.","cause":"The request asked to return to an address that is not registered for this application.",
	 "fix":"Send a registered address, or add the address to the application.",
	 "facts":[{"label":"Received","value":"https://wrong.example/cb","type":"code","untrusted":true},{"label":"Registered","value":"https://shop.example/callback","type":"code","untrusted":false}],
	 "action":{"label":"Open the application","url":"https://app.lumoauth.dev/orgs/acme/portal/applications/7#redirects"},
	 "secondaryAction":null,"docsUrl":"https://docs.lumoauth.dev/troubleshooting","subject":{"type":"application","id":"shop","name":"Shop"},"at":"2026-12-30T10:00:00+00:00"},
	 "others":[{"key":"next.quest.mcp","kind":"quest","title":"Protect an MCP server","body":"","cause":null,"fix":null,"facts":[],"action":{"label":"Start","url":"https://app.lumoauth.dev/orgs/acme/portal/progress"},"docsUrl":null,"subject":null,"at":null}],
	 "generatedAt":"2026-12-30T10:05:00+00:00"}}`
}

func resetTips(t *testing.T) {
	t.Helper()
	tipsShown = map[string]bool{}
	t.Cleanup(func() { tipsShown = map[string]bool{} })
}

func TestNextPrintsTheMainStepWithCauseFixFactsAndLink(t *testing.T) {
	res := fakeRun{answer: fixed(200, refusedSteps("refused"))}.run(t, "next", "-o", "table").ok(t)
	res.one(t, "GET", nextStepsPath)
	wantContains(t, res.stdout,
		"Your next step: Sign-in with Shop was refused",
		"Cause:  The request asked to return to an address that is not registered",
		"Fix:    Send a registered address",
		"Received (from the request): https://wrong.example/cb",
		"Registered: https://shop.example/callback",
		"Open the application:\n  https://app.lumoauth.dev/orgs/acme/portal/applications/7#redirects",
		"Guide: https://docs.lumoauth.dev/troubleshooting",
		"Also worth a look:\n  - Protect an MCP server  https://app.lumoauth.dev/orgs/acme/portal/progress")
	if strings.Contains(res.stdout, "Registered (from the request)") {
		t.Errorf("a registered value is not marked as coming from the request:\n%s", res.stdout)
	}
}

func TestNextPrintsTheAnswerOfTheAPIAsJSON(t *testing.T) {
	for _, args := range [][]string{{"next", "--json"}, {"next", "-o", "json"}, {"next", "--json", "-o", "table"}} {
		res := fakeRun{answer: fixed(200, refusedSteps("refused"))}.run(t, args...).ok(t)
		var out struct {
			Data struct {
				Main struct {
					Key   string `json:"key"`
					Facts []struct {
						Untrusted bool `json:"untrusted"`
					} `json:"facts"`
				} `json:"main"`
				Others []json.RawMessage `json:"others"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
			t.Fatalf("%v: stdout is not the JSON answer: %v\n%s", args, err, res.stdout)
		}
		if out.Data.Main.Key != "next.refused.app.sign_in.client.shop" || len(out.Data.Others) != 1 || !out.Data.Main.Facts[0].Untrusted {
			t.Errorf("%v: the answer was changed: %+v", args, out)
		}
	}
}

func TestNextSaysWhenNothingIsOpen(t *testing.T) {
	res := fakeRun{answer: fixed(200, `{"data":{"main":null,"others":[],"generatedAt":"2026-12-30T10:05:00+00:00"}}`)}.run(t, "next", "-o", "table").ok(t)
	wantContains(t, res.stdout, "No next step is open.")
}

func TestNextKeepsControlCharactersOffTheTerminal(t *testing.T) {
	answer := `{"data":{"main":{"key":"k","kind":"refused","title":"Sign-in with \u001b[31mShop\u001b[0m was refused","body":"line one\nline two","cause":"c","fix":"f",
	 "facts":[{"label":"Received","value":"https://a.example/\u202ecb\u0007","type":"code","untrusted":true}],"action":null,"docsUrl":null},"others":[]}}`
	res := fakeRun{answer: fixed(200, answer)}.run(t, "next", "-o", "table").ok(t)
	for _, bad := range []string{"\x1b", "\x07", "\u202e"} {
		if strings.Contains(res.stdout, bad) {
			t.Errorf("the output holds the character %q:\n%q", bad, res.stdout)
		}
	}
	wantContains(t, res.stdout, "Sign-in with [31mShop[0m was refused", "  line one line two", "https://a.example/cb")
}

func TestNextPassesARefusalOfTheServerOn(t *testing.T) {
	res := fakeRun{answer: fixed(403, `{"error":"insufficient_scope","message":"missing scope"}`)}.run(t, "next")
	if res.err == nil || exitCode(res.err) != ExitAuth {
		t.Errorf("a 403 must fail the command with the auth exit code, got %v", res.err)
	}
}

const findingsList = `{"data":[{"id":42,"type":"account.takeover_reported","severity":"high","status":"open","title":"Dana Example reported that somebody else used the account","subject":{"type":"user","id":"u1","name":"Dana Example"},"lastSeenAt":"2026-12-30T09:00:00+00:00"}],
 "meta":{"total":1,"page":1,"limit":25,"totalPages":1},"pagination":{"total":1,"page":1,"limit":25,"totalPages":1},"resourceType":"attention_findings"}`

func TestAttentionListsTheFindings(t *testing.T) {
	for _, args := range [][]string{{"attention"}, {"attention", "list"}} {
		res := fakeRun{answer: fixed(200, findingsList)}.run(t, append(args, "--severity", "high", "--status", "open", "--limit", "10", "-o", "table")...).ok(t)
		req := res.one(t, "GET", findingsPath)
		if req.Query.Get("severity") != "high" || req.Query.Get("status") != "open" || req.Query.Get("limit") != "10" {
			t.Errorf("%v: query = %v", args, req.Query)
		}
		wantContains(t, res.stdout, "42", "high", "Dana Example reported that somebody else used the account", "user Dana Example")
		wantContains(t, res.stderr, "lumo attention show 42")
	}

	res := fakeRun{answer: fixed(200, findingsList)}.run(t, "attention", "--json").ok(t)
	if !json.Valid([]byte(res.stdout)) || !strings.Contains(res.stdout, `"resourceType": "attention_findings"`) {
		t.Errorf("--json must print the answer of the API:\n%s", res.stdout)
	}

	res = fakeRun{answer: fixed(200, `{"data":[],"meta":{"total":0,"page":1,"limit":25,"totalPages":0}}`)}.run(t, "attention", "-o", "table").ok(t)
	wantContains(t, res.stderr, "Nothing needs your attention.")

	fakeRun{}.run(t, "attention", "--status", "closed").refusedLocally(t, "open, expected or resolved")
	fakeRun{}.run(t, "attention", "--severity", "worst").refusedLocally(t, "critical, high, medium or low")
	fakeRun{}.run(t, "attention", "--limit", "500").refusedLocally(t, "between 1 and 100")
}

const findingAnswer = `{"data":{"id":42,"type":"account.takeover_reported","source":"event","severity":"high","status":"open",
 "title":"Dana Example reported that somebody else used the account","why":"Somebody else may hold the password.",
 "facts":[{"key":"account","label":"Account","value":"dana@acme.com"}],"subject":{"type":"user","id":"u1","name":"Dana Example"},
 "occurrences":2,"firstSeenAt":"2026-12-29T09:00:00+00:00","lastSeenAt":"2026-12-30T09:00:00+00:00","closedAt":null,"closedBy":null,"resolution":null,"mayAnswer":true,"fix":null,
 "remedies":[{"key":"user.end_sessions","label":"End the sessions","effect":"The person is signed out everywhere.","undo":"The person signs in again.","removesAccess":true,
   "api":{"route":"api_admin_user_sessions_revoke_all","method":"DELETE","path":"/orgs/acme/api/v1/admin/users/u1/sessions","tool":"revoke_user_sessions"},
   "portalUrl":"https://app.lumoauth.dev/orgs/acme/portal/security/attention/42/action/user.end_sessions"},
  {"key":"api_key.revoke","label":"Revoke the key","effect":"The key stops working.","undo":"Create a new key.","removesAccess":true,"api":null,
   "portalUrl":"https://app.lumoauth.dev/orgs/acme/portal/security/attention/42/action/api_key.revoke"}],
 "portalUrl":"https://app.lumoauth.dev/orgs/acme/portal/security/attention/42"}}`

func TestAttentionShowPrintsTheFactsAndTheRemedies(t *testing.T) {
	res := fakeRun{answer: fixed(200, findingAnswer)}.run(t, "attention", "show", "42", "-o", "table").ok(t)
	res.one(t, "GET", findingsPath+"/42")
	wantContains(t, res.stdout,
		"Finding 42 (high, open): Dana Example reported that somebody else used the account",
		"Why it matters: Somebody else may hold the password.",
		"last seen 2026-12-30T09:00:00+00:00 (2 times)",
		"Account: dana@acme.com",
		"- End the sessions: The person is signed out everywhere.",
		"Run:    lumo api DELETE /users/u1/sessions\n",
		"- Revoke the key: The key stops working.",
		"Portal: https://app.lumoauth.dev/orgs/acme/portal/security/attention/42/action/api_key.revoke",
		"answer it in the portal:\n  https://app.lumoauth.dev/orgs/acme/portal/security/attention/42")
	if strings.Count(res.stdout, "Run:    lumo api") != 1 {
		t.Errorf("a remedy that only the portal offers has no API call:\n%s", res.stdout)
	}

	res = fakeRun{answer: fixed(200, findingAnswer)}.run(t, "attention", "show", "42", "--json").ok(t)
	if !json.Valid([]byte(res.stdout)) || !strings.Contains(res.stdout, `"tool": "revoke_user_sessions"`) {
		t.Errorf("--json must print the answer of the API:\n%s", res.stdout)
	}

	res = fakeRun{answer: fixed(404, `{"error":"not_found","message":"Finding not found"}`)}.run(t, "attention", "show", "43")
	if res.err == nil || exitCode(res.err) != ExitNotFound || !strings.Contains(res.err.Error(), "you are not asked about it") {
		t.Errorf("a finding that is not shown to the caller: %v", res.err)
	}
	fakeRun{}.run(t, "attention", "show", "latest").refusedLocally(t, "is not a finding id")
}

func TestAttentionSummary(t *testing.T) {
	answer := `{"data":{"score":82,"raise":[{"type":"posture.mfa","label":"Require a second factor for administrators","count":1,"points":10}],"clearWeeks":3,
	 "open":{"total":2,"critical":0,"high":1,"medium":1,"low":0},"lastCheckedAt":"2026-12-30T09:45:00+00:00","checks":["API keys"],"portalUrl":"https://app.lumoauth.dev/orgs/acme/portal/security/attention"}}`
	res := fakeRun{answer: fixed(200, answer)}.run(t, "attention", "summary", "-o", "table").ok(t)
	res.one(t, "GET", adminBase+"/attention/summary")
	wantContains(t, res.stdout, "Security score: 82 of 100", "+10  Require a second factor for administrators",
		"Open findings: 2 (critical 0, high 1, medium 1, low 0)", "severity: 3", "Last check: 2026-12-30T09:45:00+00:00")

	hidden := `{"data":{"score":null,"raise":[],"clearWeeks":0,"open":{"total":0,"critical":0,"high":0,"medium":0,"low":0},"lastCheckedAt":null,"checks":[]}}`
	res = fakeRun{answer: fixed(200, hidden)}.run(t, "attention", "summary", "-o", "table").ok(t)
	wantContains(t, res.stdout, "Security score: not shown", "Last check: none yet")
}

// The tip of a failed run: only a step that explains a refusal, and nothing
// at all when the server cannot give one.
func TestDoctorPrintsTheTipOfARefusedRequest(t *testing.T) {
	resetTips(t)
	res := fakeRun{answer: func(r recordedRequest) (int, string) {
		switch {
		case strings.HasSuffix(r.Path, "/.well-known/openid-configuration"):
			return 200, `{"issuer":"https://app.lumoauth.dev/orgs/acme/api/v1"}`
		case r.Path == nextStepsPath:
			return 200, refusedSteps("refused")
		}
		return 200, `{"data":{"slug":"acme"}}`
	}}.run(t, "doctor", "-o", "table").ok(t)
	wantContains(t, res.stdout,
		"! next step     Sign-in with Shop was refused: The request asked to return to an address that is not registered for this application.",
		"→ Send a registered address, or add the address to the application. https://app.lumoauth.dev/orgs/acme/portal/applications/7#redirects")

	resetTips(t)
	res = fakeRun{answer: func(r recordedRequest) (int, string) {
		switch {
		case strings.HasSuffix(r.Path, "/.well-known/openid-configuration"):
			return 200, `{"issuer":"https://app.lumoauth.dev/orgs/acme/api/v1"}`
		case r.Path == nextStepsPath:
			return 200, refusedSteps("broken")
		}
		return 200, `{"data":{"slug":"acme"}}`
	}}.run(t, "doctor", "-o", "json").ok(t)
	var out struct {
		OK     bool `json:"ok"`
		Checks []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
		t.Fatalf("doctor -o json: %v\n%s", err, res.stdout)
	}
	last := out.Checks[len(out.Checks)-1]
	if !out.OK || last.Name != "next step" || last.Status != "warn" {
		t.Errorf("the tip is a warning, and never a failed check: ok=%v last=%+v", out.OK, last)
	}
}

func TestTheTipIsSilentWhenTheServerCannotGiveOne(t *testing.T) {
	organization := `{"data":{"slug":"acme"}}`
	for name, steps := range map[string]func() (int, string){
		"an older server":                func() (int, string) { return 404, `{"error":"not_found"}` },
		"a credential without the scope": func() (int, string) { return 403, `{"error":"insufficient_scope"}` },
		"a broken answer":                func() (int, string) { return 200, `not json` },
		"a step of another kind":         func() (int, string) { return 200, refusedSteps("quest") },
		"no step":                        func() (int, string) { return 200, `{"data":{"main":null,"others":[]}}` },
	} {
		resetTips(t)
		res := fakeRun{answer: func(r recordedRequest) (int, string) {
			switch {
			case strings.HasSuffix(r.Path, "/.well-known/openid-configuration"):
				return 200, `{"issuer":"https://app.lumoauth.dev/orgs/acme/api/v1"}`
			case r.Path == nextStepsPath:
				return steps()
			}
			return 200, organization
		}}.run(t, "doctor", "-o", "table").ok(t)
		if strings.Contains(res.stdout, "next step") || strings.Contains(res.stderr, "next step") {
			t.Errorf("%s: doctor must print no tip:\n%s%s", name, res.stdout, res.stderr)
		}
		wantContains(t, res.stdout, "✓ admin api")
	}
}

func TestALoginWithoutTheScopeIsNotAskedForATip(t *testing.T) {
	resetTips(t)
	// The login of fakeRun holds the scope `admin`, which covers the question.
	res := fakeRun{login: true, answer: func(r recordedRequest) (int, string) {
		switch {
		case strings.HasSuffix(r.Path, "/.well-known/openid-configuration"):
			return 200, `{"issuer":"https://app.lumoauth.dev/orgs/acme/api/v1"}`
		case r.Path == nextStepsPath:
			return 200, refusedSteps("refused")
		}
		return 200, `{"data":{"slug":"acme"}}`
	}}.run(t, "doctor", "-o", "table").ok(t)
	wantContains(t, res.stdout, "! next step     Sign-in with Shop was refused")

	// A login with the read scopes of users only: no question, no line.
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		_, _ = w.Write([]byte(refusedSteps("refused")))
	}))
	defer srv.Close()
	home := t.TempDir()
	for _, name := range []string{"LUMOAUTH_HOME", "LUMOAUTH_CONFIG_DIR", "LUMO_CONFIG_DIR"} {
		t.Setenv(name, home)
	}
	for _, name := range []string{config.EnvAPIKey, "LUMO_API_KEY", config.EnvProfile, "LUMO_PROFILE"} {
		t.Setenv(name, "")
	}
	config.SetProfileOverride("")
	creds := &config.Credentials{BaseURL: srv.URL, OrgID: "acme", AccessToken: "at_test", TokenType: "Bearer",
		ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"openid", "admin:users:read"}}
	if err := config.SaveProfile("default", creds, true); err != nil {
		t.Fatal(err)
	}
	c := client.New(&config.Config{BaseURL: srv.URL, OrgID: "acme"})
	if c.AuthMethod() != client.AuthToken {
		t.Fatalf("the client must use the login, got %v", c.AuthMethod())
	}
	if tip := stuckTipOf(c); tip != nil || asked != 0 {
		t.Errorf("a login without the scope must not be asked: tip=%v, requests=%d", tip, asked)
	}
}

func TestATipIsPrintedOncePerRunAndOnlyAboutTheTestedThing(t *testing.T) {
	resetTips(t)
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(refusedSteps("broken")))
	}))
	defer srv.Close()
	c := client.New(&config.Config{BaseURL: srv.URL, OrgID: "acme", APIKey: "lmk_test"})

	// A command that tested another thing prints nothing, and the step stays unprinted.
	var out bytes.Buffer
	printStuckTip(&out, c, "mcp_1", "agt_1")
	if out.Len() != 0 {
		t.Fatalf("the step is about the application 'shop', not about the tested things:\n%s", out.String())
	}
	printStuckTip(&out, c, "mcp_1", "shop")
	wantContains(t, out.String(), "  LumoAuth: Sign-in with Shop was refused: The request asked to return", "  → Send a registered address")
	if strings.Count(out.String(), "\n") != 2 {
		t.Errorf("a tip has two lines:\n%s", out.String())
	}

	// The same step again in the same run: asked, and not printed again.
	out.Reset()
	printStuckTip(&out, c, "shop")
	printStuckTip(&out, c)
	if out.Len() != 0 || asked != 4 {
		t.Errorf("a tip is printed once per run: printed %q after %d requests", out.String(), asked)
	}
}
