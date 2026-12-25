package cmd

import (
	"encoding/json"
	"strings"
	"testing"
)

const (
	limitsBase  = adminBase + "/agent-limits"
	testLimitID = "lim_4c9a1e7b2d6f8a03"
	testMcpID   = "mcp_2aea45bd251cd019451ddcc2"
)

// limitRule builds a limit rule as the server returns it. overrides is a
// JSON object whose members replace the defaults.
func limitRule(t *testing.T, overrides string) map[string]interface{} {
	t.Helper()
	rule := map[string]interface{}{
		"limit_id": testLimitID, "agent_id": nil, "action": "payments:refund", "scope": "agent", "window": "hour",
		"max_count": float64(10), "max_amount": nil, "currency": nil, "on_exceed": "deny", "enabled": true,
		"description":    "At most 10 uses of payments:refund per hour, per agent",
		"created_at":     "2026-12-24T09:00:00+00:00",
		"updated_at":     "2026-12-24T09:00:00+00:00",
		"used_count":     float64(3),
		"used_amount":    nil,
		"window_ends_at": "2026-12-24T10:00:00+00:00",
	}
	if overrides != "" {
		var extra map[string]interface{}
		if err := json.Unmarshal([]byte(overrides), &extra); err != nil {
			t.Fatal(err)
		}
		for key, value := range extra {
			rule[key] = value
		}
	}
	return rule
}

func limitAnswer(t *testing.T, overrides string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]interface{}{"data": limitRule(t, overrides)})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// limitServer answers a GET with the stored rule and a PATCH with the rule
// after the change.
func limitServer(before, after string) func(recordedRequest) (int, string) {
	return func(r recordedRequest) (int, string) {
		if r.Method == "PATCH" {
			return 200, after
		}
		return 200, before
	}
}

// ── list, show ──────────────────────────────────────────────────────────

func TestLimitsList(t *testing.T) {
	second := limitRule(t, `{"limit_id":"lim_00000000000000aa","agent_id":"agt_7308ffa843a90b77","action":"payments:*","window":"day","max_count":null,
	  "max_amount":"500.00","currency":"USD","on_exceed":"review","enabled":false,"used_count":0,"used_amount":"120.00",
	  "description":"At most 500.00 USD of payments:* per day, per agent"}`)
	raw, _ := json.Marshal(map[string]interface{}{"data": []interface{}{limitRule(t, ""), second}, "total": 2})

	res := fakeRun{answer: fixed(200, string(raw))}.run(t, "limits", "list", "--agent", "agt_7308ffa843a90b77", "-o", "table").ok(t)
	req := res.one(t, "GET", limitsBase)
	if req.Query.Get("agent_id") != "agt_7308ffa843a90b77" {
		t.Errorf("query = %v", req.Query)
	}
	wantContains(t, res.stdout, testLimitID, "At most 10 uses of payments:refund per hour, per agent", "every agent", "deny", "3 of 10",
		"lim_00000000000000aa", "agt_7308ffa843a90b77", "review", "120.00 of 500.00 USD", "2026-12-24T10:00:00+00:00")

	// Without the flag no filter is sent, and piped output is the answer.
	res = fakeRun{answer: fixed(200, string(raw))}.run(t, "limits", "list").ok(t)
	if req := res.one(t, "GET", limitsBase); len(req.Query) != 0 {
		t.Errorf("query = %v", req.Query)
	}
	wantContains(t, res.stdout, `"total": 2`, `"limit_id": "lim_4c9a1e7b2d6f8a03"`)
}

func TestLimitsListWithoutALimitSaysWhatThatMeans(t *testing.T) {
	res := fakeRun{answer: fixed(200, `{"data":[],"total":0}`)}.run(t, "limits", "list", "-o", "table").ok(t)
	wantContains(t, res.stderr, "No limit rule", "lumo limits set")

	// An empty list for one agent does not mean that nothing limits the agent.
	res = fakeRun{answer: fixed(200, `{"data":[],"total":0}`)}.run(t, "limits", "list", "--agent", "agt_7308ffa843a90b77", "-o", "table").ok(t)
	wantContains(t, res.stderr, "No limit was written for agent agt_7308ffa843a90b77 alone", "A limit for every agent applies to it too")
	if strings.Contains(res.stderr, "nothing limits") {
		t.Errorf("the note says that nothing limits the agent:\n%s", res.stderr)
	}
}

func TestLimitsShow(t *testing.T) {
	res := fakeRun{answer: fixed(200, limitAnswer(t, `{"max_amount":"500.00","currency":"USD","used_amount":"120.00","scope":"user","on_exceed":"review","enabled":false}`))}.run(t,
		"limits", "show", testLimitID, "-o", "table").ok(t)
	res.one(t, "GET", limitsBase+"/"+testLimitID)
	wantContains(t, res.stdout, "Limit "+testLimitID, "payments:refund", "every agent of the organization",
		"each user whom the agent acts for (scope user)", "10 in one window (3 used now)", "500.00 USD in one window (120.00 used now)",
		"the use goes to a person (review)", "no: the rule limits nothing until you enable it", "Window ends")

	res = fakeRun{answer: fixed(200, limitAnswer(t, ""))}.run(t, "limits", "show", testLimitID).ok(t)
	wantContains(t, res.stdout, `"limit_id": "lim_4c9a1e7b2d6f8a03"`, `"used_count": 3`)
}

func TestLimitCommandsRefuseWhatIsNotALimitID(t *testing.T) {
	fakeRun{}.run(t, "limits", "show", "payments:refund").refusedLocally(t, "is not a limit id", "lumo limits list")
	fakeRun{}.run(t, "limits", "remove", "LIM_4C9A1E7B2D6F8A03", "--yes").refusedLocally(t, "is not a limit id")
	// A person who puts the action where the id goes is told how to create.
	fakeRun{}.run(t, "limits", "set", "payments:refund", "--max-count", "10").
		refusedLocally(t, "is not a limit id", "To create a limit, name the action with --action")
}

// ── set: create ─────────────────────────────────────────────────────────

func TestLimitsSetCreatesALimit(t *testing.T) {
	res := fakeRun{answer: fixed(201, limitAnswer(t, ""))}.run(t,
		"limits", "set", "--action", "payments:refund", "--max-count", "10", "--window", "hour", "-o", "table").ok(t)
	req := res.one(t, "POST", limitsBase)
	// Only what was named is sent: the defaults of the server stay the server's.
	wantJSONBody(t, req.Body, `{"action":"payments:refund","max_count":10,"window":"hour"}`)
	wantContains(t, res.stdout, "Limit "+testLimitID+" created: At most 10 uses of payments:refund per hour, per agent",
		"the use is refused (deny)", "each agent (scope agent)")
	wantContains(t, res.stderr, "applies to every agent of the organization")
}

func TestLimitsSetCreatesALimitOnAnAmount(t *testing.T) {
	res := fakeRun{answer: fixed(201, limitAnswer(t, `{"agent_id":"agt_7308ffa843a90b77","max_count":null,"max_amount":"50.00","currency":"USD","window":"day","scope":"user"}`))}.run(t,
		"limits", "set", "--action", "payments:refund", "--max-amount", "50", "--currency", "usd", "--window", "day",
		"--on-exceed", "deny", "--agent", "agt_7308ffa843a90b77", "--scope", "user", "--disable").ok(t)
	req := res.one(t, "POST", limitsBase)
	// The amount goes as text, as the server asks, and the currency in upper case.
	wantJSONBody(t, req.Body, `{"action":"payments:refund","max_amount":"50","currency":"USD","window":"day","on_exceed":"deny","agent_id":"agt_7308ffa843a90b77","scope":"user","enabled":false}`)
	if _, isText := req.Body["max_amount"].(string); !isText {
		t.Errorf("max_amount was sent as %T", req.Body["max_amount"])
	}
	wantContains(t, res.stdout, `"limit_id": "lim_4c9a1e7b2d6f8a03"`)
}

func TestLimitsSetChecksANewLimitBeforeAnyRequest(t *testing.T) {
	cases := []struct {
		args []string
		want []string
	}{
		{[]string{}, []string{"a new limit needs --action (or --mcp-server), --window, a ceiling", "give its id first"}},
		{[]string{"--action", "payments:refund", "--max-count", "10"}, []string{"a new limit needs --window"}},
		{[]string{"--action", "payments:refund", "--window", "hour"}, []string{"a new limit needs a ceiling (--max-count, or --max-amount with --currency)"}},
		{[]string{"--action", "payments:refund", "--window", "week", "--max-count", "1"}, []string{"--window week: use minute, hour, day, month, task"}},
		{[]string{"--action", "payments:refund", "--window", "hour", "--max-count", "1", "--scope", "org"}, []string{"--scope org: use agent, user, task, organization"}},
		{[]string{"--action", "payments:refund", "--window", "hour", "--max-count", "1", "--on-exceed", "ask"}, []string{"--on-exceed ask: use deny, review"}},
		{[]string{"--action", "payments:refund", "--window", "hour", "--max-count", "0"}, []string{"--max-count must be a whole number from 1 to 1,000,000"}},
		{[]string{"--action", "payments:refund", "--window", "hour", "--max-count", "1000001"}, []string{"--max-count must be a whole number"}},
		{[]string{"--action", "payments:refund", "--window", "day", "--max-amount", "50"}, []string{"--max-amount needs --currency", "--max-amount 50 --currency USD"}},
		{[]string{"--action", "payments:refund", "--window", "day", "--max-amount", "-5", "--currency", "USD"}, []string{"--max-amount must be a decimal number"}},
		{[]string{"--action", "payments:refund", "--window", "day", "--max-amount", "1,000", "--currency", "USD"}, []string{"--max-amount must be a decimal number"}},
		{[]string{"--action", "payments:refund", "--window", "day", "--max-amount", "50", "--currency", "dollars"}, []string{"--currency must be an ISO 4217 code"}},
		{[]string{"--action", "payments:refund", "--window", "day", "--max-count", "5", "--currency", "USD"}, []string{"--currency needs --max-amount"}},
		{[]string{"--action", " ", "--window", "day", "--max-count", "5"}, []string{"--action is empty"}},
		{[]string{"--action", "payments:refund", "--window", "day", "--max-count", "5", "--agent", "agt_1", "--every-agent"}, []string{"--agent and --every-agent cannot be used together"}},
		{[]string{"--action", "payments:refund", "--window", "day", "--max-count", "5", "--enable", "--disable"}, []string{"--enable and --disable cannot be used together"}},
		{[]string{"--action", "payments:refund", "--window", "day", "--max-count", "5", "--no-max-amount"}, []string{"remove a ceiling of a limit that exists"}},
	}
	for _, tc := range cases {
		fakeRun{}.run(t, append([]string{"limits", "set"}, tc.args...)...).refusedLocally(t, tc.want...)
	}
}

// What the server alone can decide is the server's message: the form of an
// action, the plan, an agent that does not exist.
func TestLimitsSetShowsTheServersRefusal(t *testing.T) {
	res := fakeRun{answer: fixed(400, `{"error":true,"message":"\"action\" must be written <resource>:<action>, for example payments:refund.","status":400,"details":{"field":"action"}}`)}.run(t,
		"limits", "set", "--action", "payments.refund", "--max-count", "10", "--window", "hour")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	wantContains(t, res.err.Error(), "must be written <resource>:<action>")
	if exitCode(res.err) != ExitInput {
		t.Errorf("exit code %d", exitCode(res.err))
	}

	res = fakeRun{answer: fixed(403, `{"error":"plan_limit_reached","message":"Your plan allows 1 limit rule.","status":403,"details":{"limit":1,"current":1}}`)}.run(t,
		"limits", "set", "--action", "payments:refund", "--max-count", "10", "--window", "hour")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	wantContains(t, res.err.Error(), "Your plan allows 1 limit rule")
}

// ── set: tool calls on an MCP server ────────────────────────────────────

func TestLimitMcpAction(t *testing.T) {
	for _, tc := range []struct{ server, tool, want string }{
		{testMcpID, "create_issue", "mcp:" + testMcpID + ":create_issue"},
		{testMcpID, "", "mcp:" + testMcpID + ":*"},
		{testMcpID, "*", "mcp:" + testMcpID + ":*"},
		{" " + testMcpID + " ", " search ", "mcp:" + testMcpID + ":search"},
		// The server takes no "." in an action and compares one in a tool name like a ":".
		{testMcpID, "files.read", "mcp:" + testMcpID + ":files:read"},
	} {
		got, err := limitMcpAction(tc.server, tc.tool)
		if err != nil || got != tc.want {
			t.Errorf("limitMcpAction(%q, %q) = %q, %v; want %q", tc.server, tc.tool, got, err, tc.want)
		}
	}
	for _, tc := range []struct{ server, tool, want string }{
		{"", "search", "is not the id of an MCP server"},
		{"mcp:" + testMcpID, "search", "is not the id of an MCP server"},
		{"https://mcp.example.test", "search", "is not the id of an MCP server"},
		{testMcpID, "create_*", "is not the name of one tool"},
		{testMcpID, "two words", "is not the name of one tool"},
		{testMcpID, "...", "--tool is empty"},
	} {
		if _, err := limitMcpAction(tc.server, tc.tool); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("limitMcpAction(%q, %q): error %v, want %q", tc.server, tc.tool, err, tc.want)
		}
	}
}

func TestLimitsSetBuildsTheActionOfAnMcpTool(t *testing.T) {
	action := "mcp:" + testMcpID + ":create_issue"
	created := limitAnswer(t, `{"action":"`+action+`","description":"At most 10 uses of `+action+` per hour, per agent"}`)
	answer := func(r recordedRequest) (int, string) {
		if r.Method == "GET" {
			return 200, `{"data":{"server_id":"` + testMcpID + `","name":"GitHub"}}`
		}
		return 201, created
	}

	res := fakeRun{answer: answer}.run(t, "limits", "set", "--mcp-server", testMcpID, "--tool", "create_issue",
		"--max-count", "10", "--window", "hour", "-o", "table").ok(t)
	if len(res.reqs) != 2 || res.reqs[0].Method != "GET" || res.reqs[0].Path != adminBase+"/mcp/servers/"+testMcpID ||
		res.reqs[1].Method != "POST" || res.reqs[1].Path != limitsBase {
		t.Fatalf("requests = %+v", res.reqs)
	}
	wantJSONBody(t, res.reqs[1].Body, `{"action":"`+action+`","max_count":10,"window":"hour"}`)
	// The built action is shown: in the note, and in the rule.
	wantContains(t, res.stderr, "Built the action "+action+" from --mcp-server and --tool.")
	wantContains(t, res.stdout, "Action:", action)

	// Without --tool: every tool of the server. Piped output is the answer, and the note is on stderr.
	all := "mcp:" + testMcpID + ":*"
	res = fakeRun{answer: func(r recordedRequest) (int, string) {
		if r.Method == "GET" {
			return 200, `{"data":{"server_id":"` + testMcpID + `"}}`
		}
		return 201, limitAnswer(t, `{"action":"`+all+`"}`)
	}}.run(t, "limits", "set", "--mcp-server", testMcpID, "--max-count", "100", "--window", "day").ok(t)
	wantJSONBody(t, res.reqs[1].Body, `{"action":"`+all+`","max_count":100,"window":"day"}`)
	wantContains(t, res.stderr, "Built the action "+all)
	wantContains(t, res.stdout, `"action": "`+all+`"`)
}

func TestLimitsSetRefusesMcpFlagsThatDoNotFit(t *testing.T) {
	fakeRun{}.run(t, "limits", "set", "--action", "payments:refund", "--mcp-server", testMcpID, "--max-count", "1", "--window", "hour").
		refusedLocally(t, "--action cannot be used with --mcp-server", "mcp:<server id>:<tool>")
	fakeRun{}.run(t, "limits", "set", "--tool", "create_issue", "--max-count", "1", "--window", "hour").
		refusedLocally(t, "--tool needs --mcp-server")
	fakeRun{}.run(t, "limits", "set", "--action", "payments:refund", "--tool", "create_issue", "--max-count", "1", "--window", "hour").
		refusedLocally(t, "--tool needs --mcp-server")
	fakeRun{}.run(t, "limits", "set", "--mcp-server", "GitHub MCP", "--max-count", "1", "--window", "hour").
		refusedLocally(t, "is not the id of an MCP server", "server_id")
}

// A limit for a server that does not exist would never count a call, and the
// server stores any action. The CLI stops before it creates one.
func TestLimitsSetStopsWhenTheMcpServerDoesNotExist(t *testing.T) {
	res := fakeRun{answer: fixed(404, `{"error":true,"message":"MCP server not found","status":404}`)}.run(t,
		"limits", "set", "--mcp-server", "mcp_000000000000000000000000", "--max-count", "1", "--window", "hour")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	res.one(t, "GET", adminBase+"/mcp/servers/mcp_000000000000000000000000")
	wantContains(t, res.err.Error(), "no MCP server of this organization has the id mcp_000000000000000000000000", "lumo mcp servers list")

	// A key that may not read MCP servers: the check cannot be made, which is
	// said, and the limit is created as it was written.
	res = fakeRun{answer: func(r recordedRequest) (int, string) {
		if r.Method == "GET" {
			return 403, `{"error":true,"message":"Insufficient scope","status":403}`
		}
		return 201, limitAnswer(t, `{"action":"mcp:`+testMcpID+`:*"}`)
	}}.run(t, "limits", "set", "--mcp-server", testMcpID, "--max-count", "1", "--window", "hour").ok(t)
	if len(res.reqs) != 2 || res.reqs[1].Method != "POST" {
		t.Fatalf("requests = %+v", res.reqs)
	}
	wantContains(t, res.stderr, "could not check that the MCP server "+testMcpID+" exists")
}

// ── set: change ─────────────────────────────────────────────────────────

func TestLimitsSetChangesTheNamedFieldsOnly(t *testing.T) {
	res := fakeRun{answer: limitServer(limitAnswer(t, ""), limitAnswer(t, `{"max_count":5,"description":"At most 5 uses of payments:refund per hour, per agent"}`))}.run(t,
		"limits", "set", testLimitID, "--max-count", "5", "-o", "table").ok(t)
	if len(res.reqs) != 2 || res.reqs[0].Method != "GET" || res.reqs[1].Method != "PATCH" || res.reqs[1].Path != limitsBase+"/"+testLimitID {
		t.Fatalf("requests = %+v", res.reqs)
	}
	wantJSONBody(t, res.reqs[1].Body, `{"max_count":5}`)
	wantContains(t, res.stdout, "Limit "+testLimitID+" changed. It is now: At most 5 uses", "max_count:  10 -> 5")
	// A stricter limit is no warning.
	if strings.Contains(res.stdout+res.stderr, "WEAKER") || strings.Contains(res.stderr, "Warning") {
		t.Errorf("a lower ceiling was marked as weaker:\n%s\n%s", res.stdout, res.stderr)
	}
}

// Every change that lets agents do more is marked, with the old and the new
// value, on the terminal and for a script.
func TestLimitsSetMarksAChangeThatWeakensALimit(t *testing.T) {
	cases := []struct {
		name   string
		before string
		args   []string
		body   string
		after  string
		want   []string
	}{
		{"a higher count", "", []string{"--max-count", "20"}, `{"max_count":20}`, `{"max_count":20}`,
			[]string{"max_count:  10 -> 20   WEAKER: more uses are allowed in one window"}},
		{"a higher amount", `{"max_amount":"50.00","currency":"USD"}`, []string{"--max-amount", "500"}, `{"max_amount":"500"}`,
			`{"max_amount":"500.00","currency":"USD"}`, []string{"max_amount: 50.00 -> 500.00   WEAKER: a higher total is allowed in one window"}},
		{"a removed count", `{"max_amount":"50.00","currency":"USD"}`, []string{"--no-max-count"}, `{"max_count":null}`,
			`{"max_count":null,"max_amount":"50.00","currency":"USD"}`, []string{"max_count:  10 -> none   WEAKER: the ceiling on the number of uses is removed"}},
		{"a removed amount", `{"max_amount":"50.00","currency":"USD"}`, []string{"--no-max-amount"}, `{"max_amount":null}`,
			`{"max_amount":null,"currency":null}`, []string{"max_amount: 50.00 -> none   WEAKER: the ceiling on the amount is removed"}},
		{"switched off", "", []string{"--disable"}, `{"enabled":false}`, `{"enabled":false}`,
			[]string{"enabled:    yes -> no   WEAKER: the rule is switched off and limits nothing"}},
		{"review in place of deny", "", []string{"--on-exceed", "review"}, `{"on_exceed":"review"}`, `{"on_exceed":"review"}`,
			[]string{"on_exceed:  deny -> review   WEAKER: a use above the ceiling goes to a person and is no longer refused"}},
		{"one agent in place of all", "", []string{"--agent", "agt_7308ffa843a90b77"}, `{"agent_id":"agt_7308ffa843a90b77"}`, `{"agent_id":"agt_7308ffa843a90b77"}`,
			[]string{"agent_id:   every agent -> agt_7308ffa843a90b77   WEAKER: the other agents are no longer limited by this rule", "starts again at zero"}},
		{"another action", "", []string{"--action", "payments:charge"}, `{"action":"payments:charge"}`, `{"action":"payments:charge"}`,
			[]string{"action:     payments:refund -> payments:charge   WEAKER: payments:refund is no longer limited by this rule", "starts again at zero"}},
		{"a shorter window", "", []string{"--window", "minute"}, `{"window":"minute"}`, `{"window":"minute"}`,
			[]string{"window:     hour -> minute   WEAKER: the same ceiling now applies to a shorter time", "starts again at zero"}},
		{"another currency", `{"max_amount":"50.00","currency":"USD"}`, []string{"--currency", "eur"}, `{"currency":"EUR"}`,
			`{"max_amount":"50.00","currency":"EUR"}`, []string{"currency:   USD -> EUR   WEAKER: amounts in USD are no longer counted by this rule"}},
		{"one counter for each agent", `{"scope":"organization"}`, []string{"--scope", "agent"}, `{"scope":"agent"}`, `{"scope":"agent"}`,
			[]string{"scope:      organization -> agent   WEAKER: all agents shared one counter, and now each agent has its own"}},
	}
	for _, tc := range cases {
		server := limitServer(limitAnswer(t, tc.before), limitAnswer(t, tc.after))

		// In a script a weaker limit needs --yes, and nothing is sent without it.
		res := fakeRun{answer: server}.run(t, append([]string{"limits", "set", testLimitID}, tc.args...)...)
		if res.err == nil || !strings.Contains(res.err.Error(), "refusing to weaken limit "+testLimitID) || !strings.Contains(res.err.Error(), "--yes") {
			t.Fatalf("%s: a weaker limit must need --yes in a script, got %v", tc.name, res.err)
		}
		for _, req := range res.reqs {
			if req.Method != "GET" {
				t.Fatalf("%s: sent %s %s without --yes", tc.name, req.Method, req.Path)
			}
		}

		res = fakeRun{answer: server}.run(t, append([]string{"limits", "set", testLimitID, "--yes", "-o", "table"}, tc.args...)...).ok(t)
		wantJSONBody(t, res.reqs[len(res.reqs)-1].Body, tc.body)
		wantContains(t, res.stdout+res.stderr, tc.want...)
		wantContains(t, res.stderr, "Warning: this change weakens limit "+testLimitID)

		// Piped: the same facts as members of the answer, and the warning on stderr.
		res = fakeRun{answer: server}.run(t, append([]string{"limits", "set", testLimitID, "--yes"}, tc.args...)...).ok(t)
		var parsed struct {
			Data     map[string]interface{} `json:"data"`
			Changes  []limitChange          `json:"changes"`
			Weakened bool                   `json:"weakened"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &parsed); err != nil {
			t.Fatalf("%s: not JSON: %v\n%s", tc.name, err, res.stdout)
		}
		if !parsed.Weakened || len(parsed.Changes) == 0 || parsed.Data["limit_id"] != testLimitID {
			t.Errorf("%s: answer = %s", tc.name, res.stdout)
		}
		weak := false
		for _, change := range parsed.Changes {
			weak = weak || (change.Weakens && change.Note != "")
		}
		if !weak {
			t.Errorf("%s: no change is marked: %s", tc.name, res.stdout)
		}
		wantContains(t, res.stderr, "Warning: this change weakens limit "+testLimitID)
	}
}

// The warning is not a note: --quiet does not hide it.
func TestLimitsSetWarnsAboutAWeakerLimitAlsoWithQuiet(t *testing.T) {
	res := fakeRun{answer: limitServer(limitAnswer(t, ""), limitAnswer(t, `{"enabled":false}`))}.run(t,
		"limits", "set", testLimitID, "--disable", "--yes", "--quiet").ok(t)
	wantContains(t, res.stderr, "Warning: this change weakens limit "+testLimitID+": enabled yes -> no (the rule is switched off and limits nothing).")
}

func TestLimitChangesThatDoNotWeaken(t *testing.T) {
	cases := []struct {
		name          string
		before, after string
		restarted     bool
	}{
		{"a lower count", "", `{"max_count":5}`, false},
		{"a lower amount", `{"max_amount":"500.00","currency":"USD"}`, `{"max_amount":"50.00","currency":"USD"}`, false},
		{"a new ceiling", "", `{"max_amount":"50.00","currency":"USD"}`, false},
		{"switched on", `{"enabled":false}`, "", false},
		{"deny in place of review", `{"on_exceed":"review"}`, "", false},
		{"every agent in place of one", `{"agent_id":"agt_7308ffa843a90b77"}`, "", true},
		{"a wider action", "", `{"action":"payments:*"}`, true},
		{"every action", "", `{"action":"*"}`, true},
		{"a longer window", "", `{"window":"day"}`, true},
		{"one counter for the organization", "", `{"scope":"organization"}`, true},
	}
	for _, tc := range cases {
		changes, restarted := limitChanges(limitRule(t, tc.before), limitRule(t, tc.after))
		if len(changes) == 0 {
			t.Errorf("%s: no change found", tc.name)
		}
		for _, change := range changes {
			if change.Weakens {
				t.Errorf("%s: %s is marked as weaker (%s)", tc.name, change.Field, change.Note)
			}
		}
		if restarted != tc.restarted {
			t.Errorf("%s: restarted = %v", tc.name, restarted)
		}
	}
}

// A window of a task is not a time by the clock: the CLI does not rank it,
// and it shows the change without a mark.
func TestLimitChangesToTheTaskWindowAreShownWithoutAMark(t *testing.T) {
	changes, restarted := limitChanges(limitRule(t, ""), limitRule(t, `{"window":"task"}`))
	if len(changes) != 1 || changes[0].Field != "window" || changes[0].Weakens || !restarted ||
		!strings.Contains(changes[0].Note, "cannot be compared") {
		t.Errorf("changes = %+v, restarted = %v", changes, restarted)
	}
	// One counter for each agent or one for each user: neither holds the other.
	changes, _ = limitChanges(limitRule(t, ""), limitRule(t, `{"scope":"user"}`))
	if len(changes) != 1 || changes[0].Weakens || !strings.Contains(changes[0].Note, "cannot be compared") {
		t.Errorf("changes = %+v", changes)
	}
}

func TestLimitsSetOnALimitThatAlreadyHasTheValues(t *testing.T) {
	res := fakeRun{answer: fixed(200, limitAnswer(t, ""))}.run(t, "limits", "set", testLimitID, "--max-count", "10", "--on-exceed", "deny", "-o", "table").ok(t)
	res.one(t, "GET", limitsBase+"/"+testLimitID)
	wantContains(t, res.stderr, "already has these values. Nothing was changed.")

	res = fakeRun{answer: fixed(200, limitAnswer(t, ""))}.run(t, "limits", "set", testLimitID, "--max-count", "10").ok(t)
	wantContains(t, res.stdout, `"changes": []`, `"weakened": false`)
}

func TestLimitsSetChecksAChangeBeforeItSendsIt(t *testing.T) {
	stored := fixed(200, limitAnswer(t, ""))
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{}, "name at least one field to change, for example: lumo limits set " + testLimitID + " --max-count 20"},
		{[]string{"--max-amount", "50"}, "--max-amount needs --currency"},
		{[]string{"--currency", "USD"}, "--currency needs --max-amount: this limit has no ceiling on an amount"},
		{[]string{"--max-count", "5", "--no-max-count"}, "--max-count and --no-max-count cannot be used together"},
		{[]string{"--window", "weekly"}, "--window weekly: use minute, hour, day, month, task"},
	} {
		res := fakeRun{answer: stored}.run(t, append([]string{"limits", "set", testLimitID}, tc.args...)...)
		if res.err == nil || !strings.Contains(res.err.Error(), tc.want) {
			t.Errorf("%v: error %v, want %q", tc.args, res.err, tc.want)
		}
		for _, req := range res.reqs {
			if req.Method != "GET" {
				t.Errorf("%v: sent %s %s", tc.args, req.Method, req.Path)
			}
		}
	}

	// A stored currency is enough for a new amount.
	res := fakeRun{answer: limitServer(limitAnswer(t, `{"max_amount":"50.00","currency":"USD"}`), limitAnswer(t, `{"max_amount":"20.00","currency":"USD"}`))}.run(t,
		"limits", "set", testLimitID, "--max-amount", "20").ok(t)
	wantJSONBody(t, res.reqs[1].Body, `{"max_amount":"20"}`)

	// The last ceiling cannot be removed: the server says so, and nothing is hidden.
	res = fakeRun{answer: func(r recordedRequest) (int, string) {
		if r.Method == "PATCH" {
			return 400, `{"error":true,"message":"A limit needs \"max_count\", \"max_amount\" or both.","status":400}`
		}
		return 200, limitAnswer(t, "")
	}}.run(t, "limits", "set", testLimitID, "--no-max-count", "--yes")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	wantContains(t, res.err.Error(), `A limit needs "max_count", "max_amount" or both.`)
}

func TestLimitsSetOnALimitThatDoesNotExist(t *testing.T) {
	res := fakeRun{answer: fixed(404, `{"error":true,"message":"Limit rule not found","status":404}`)}.run(t, "limits", "set", testLimitID, "--max-count", "5")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	res.one(t, "GET", limitsBase+"/"+testLimitID)
	wantContains(t, res.err.Error(), "Limit rule not found")
}

// ── remove ──────────────────────────────────────────────────────────────

// In a script the command needs --yes, and without it no request is sent:
// not the one that reads the limit either.
func TestLimitsRemoveNeedsYesInAScript(t *testing.T) {
	fakeRun{}.run(t, "limits", "remove", testLimitID).
		refusedLocally(t, "refusing to remove a limit without confirmation; re-run with --yes")
}

func TestLimitsRemoveWithYes(t *testing.T) {
	answer := func(r recordedRequest) (int, string) {
		if r.Method == "DELETE" {
			return 200, `{"message":"Limit rule deleted"}`
		}
		return 200, limitAnswer(t, "")
	}
	res := fakeRun{answer: answer}.run(t, "limits", "remove", testLimitID, "--yes", "-o", "table").ok(t)
	if len(res.reqs) != 2 || res.reqs[0].Method != "GET" || res.reqs[1].Method != "DELETE" || res.reqs[1].Path != limitsBase+"/"+testLimitID {
		t.Fatalf("requests = %+v", res.reqs)
	}
	wantContains(t, res.stdout, "Limit "+testLimitID+" removed: At most 10 uses of payments:refund per hour, per agent (for every agent)",
		"payments:refund is no longer limited by this rule")

	// Piped: the message of the server and the rule as it was.
	res = fakeRun{answer: answer}.run(t, "limits", "rm", testLimitID, "--yes").ok(t)
	wantContains(t, res.stdout, `"message": "Limit rule deleted"`, `"limit_id": "lim_4c9a1e7b2d6f8a03"`, `"max_count": 10`)
}

func TestLimitsRemoveOfALimitThatDoesNotExistDeletesNothing(t *testing.T) {
	res := fakeRun{answer: fixed(404, `{"error":true,"message":"Limit rule not found","status":404}`)}.run(t, "limits", "remove", testLimitID, "--yes")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	res.one(t, "GET", limitsBase+"/"+testLimitID)
}

// The question on a terminal names the limit: its id, what it says, whom it
// is for and the action that loses its limit.
func TestLimitRemoveQuestionNamesTheLimit(t *testing.T) {
	got := limitRemoveQuestion(testLimitID, limitRule(t, `{"agent_id":"agt_7308ffa843a90b77"}`))
	wantContains(t, got, "Remove limit "+testLimitID, `"At most 10 uses of payments:refund per hour, per agent"`,
		"for agt_7308ffa843a90b77", "The action payments:refund is then no longer limited by this rule.")
	wantContains(t, limitRemoveQuestion(testLimitID, limitRule(t, "")), "for every agent")
}

// ── the group ───────────────────────────────────────────────────────────

// The redeem routes take the just-in-time token or the agent's own
// credential, which an administrator does not hold. There is no such command.
func TestLimitsHasNoRedeem(t *testing.T) {
	var names []string
	for _, c := range limitsCmd.Commands() {
		names = append(names, c.Name())
	}
	if got := strings.Join(names, " "); got != "list remove set show" {
		t.Errorf("subcommands = %q", got)
	}
}

func TestLimitsCommandsShowTheMissingScope(t *testing.T) {
	res := fakeRun{answer: fixed(403, `{"error":true,"message":"Insufficient scope: this API key is missing a required scope","status":403,"details":{"required_scopes":["admin:agents:write"],"granted_scopes":["admin:agents:read"]}}`)}.run(t,
		"limits", "set", "--action", "payments:refund", "--max-count", "10", "--window", "hour")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	wantContains(t, errorHint(res.err), "admin:agents:write")
}
