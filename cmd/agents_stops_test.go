package cmd

import (
	"strings"
	"testing"
)

const stopsPath = adminBase + "/agent-stops"

func TestAgentsStopsList(t *testing.T) {
	answer := `{"data":[{"id":7,"agentId":"agt_1","agentName":"invoice-bot","stoppedAt":"2026-12-24T07:34:52+00:00","statusAfter":"suspended","cause":"rule","rule":"denials_in_a_row","resumedAt":null}]}`
	res := fakeRun{answer: fixed(200, answer)}.run(t, "agents", "stops", "list", "--agent", "agt_1", "--limit", "5", "-o", "table").ok(t)
	req := res.one(t, "GET", stopsPath)
	if req.Query.Get("agentId") != "agt_1" || req.Query.Get("limit") != "5" {
		t.Errorf("query = %v", req.Query)
	}
	wantContains(t, res.stdout, "invoice-bot", "denials_in_a_row")
	wantContains(t, res.stderr, "lumo agents stops show 7")
	fakeRun{}.run(t, "agents", "stops", "list", "--limit", "500").refusedLocally(t, "between 1 and 100")
}

func stopReport(admitted string) string {
	return `{"data":{"stop":{"id":7,"agent_id":"agt_1","agent_name":"invoice-bot","stopped_at":"2026-12-24T07:34:52+00:00","status_after":"suspended","cause":"manual","stopped_by":{"name":"Maya Chen"}},
	 "ended":{"total":3,"tokens":2,"jit":1,"vault":0,"approvals":0},
	 "enforcement_points":[{"type":"lumoauth","name":"LumoAuth API","state":"enforced"},{"type":"mcp_server","name":"Invoices","state":"until_token_expiry","token_expires_at":"2026-12-24T08:34:45+00:00"},{"type":"mcp_server","name":"Ledger","state":"confirmed","last_checked_at":"2026-12-24T07:35:10+00:00"}],
	 "worst_case":{"latest_token_expiry":"2026-12-24T08:34:45+00:00","seconds_after_stop":3593,"seconds_remaining":3387,"still_open":true},
	 "admitted_after_stop":` + admitted + `,"reported_after_stop":[],"refused_after_stop":[{"time":"2026-12-24T07:36:00+00:00","event":"mcp.token.refused","mcp_server":"mcp_1","server_name":"Ledger","reason":"subject_inactive","count":2}],
	 "records_waiting":0,"generated_at":"2026-12-24T07:38:18+00:00"}}`
}

func TestAgentsStopsShowPrintsTheContainmentReport(t *testing.T) {
	res := fakeRun{answer: fixed(200, stopReport(`[]`))}.run(t, "agents", "stops", "show", "7", "-o", "table").ok(t)
	res.one(t, "GET", stopsPath+"/7")
	wantContains(t, res.stdout,
		"Stop 7 of agent agt_1 (invoice-bot)", "Stopped by:    Maya Chen", "Ended by the stop: 3 in total",
		"holds (LumoAuth refuses the agent itself)", "open until 2026-12-24T08:34:45+00:00", "asked LumoAuth after the stop",
		"can accept a token of the agent until 2026-12-24T08:34:45+00:00", "Admitted by LumoAuth after the stop: 0", "subject_inactive x2")

	// A request that LumoAuth admitted after the stop is a failure of the stop.
	res = fakeRun{answer: fixed(200, stopReport(`[{"event":"token.issued"}]`))}.run(t, "agents", "stops", "show", "7", "-o", "table")
	if res.err == nil || !strings.Contains(res.err.Error(), "admitted 1 request") {
		t.Errorf("an admitted request must fail the command, got %v", res.err)
	}
	fakeRun{}.run(t, "agents", "stops", "show", "agt_1").refusedLocally(t, "is not a stop id")
}

func TestAgentsStopsRulesSetAsksBeforeItWeakensARule(t *testing.T) {
	rules := `{"data":[{"name":"denials_in_a_row","enabled":true,"threshold":10,"response":"suspend","windowSeconds":300,"bounds":{"min":3,"max":100}}]}`
	answer := fixed(200, rules)
	rulesPath := stopsPath + "/rules"

	// Stricter: no question, and only the named values are sent.
	res := fakeRun{answer: answer}.run(t, "agents", "stops", "rules", "set", "denials_in_a_row", "--threshold", "5", "-o", "table").ok(t)
	if len(res.reqs) != 2 || res.reqs[0].Method != "GET" || res.reqs[1].Method != "PUT" || res.reqs[1].Path != rulesPath {
		t.Fatalf("requests = %+v", res.reqs)
	}
	wantJSONBody(t, res.reqs[1].Body, `{"rules":{"denials_in_a_row":{"threshold":5}}}`)
	wantContains(t, res.stdout, "threshold 10 -> 5")

	// Weaker in each of the three ways: refused in a script without --yes.
	for _, args := range [][]string{{"--threshold", "50"}, {"--response", "alert"}, {"--enabled=false"}} {
		res := fakeRun{answer: answer}.run(t, append([]string{"agents", "stops", "rules", "set", "denials_in_a_row"}, args...)...)
		if res.err == nil || len(res.reqs) != 1 || !strings.Contains(res.err.Error(), "weaken") {
			t.Errorf("%v must need --yes: err=%v reqs=%d", args, res.err, len(res.reqs))
		}
	}
	res = fakeRun{answer: answer}.run(t, "agents", "stops", "rules", "set", "denials_in_a_row", "--response", "alert", "--yes").ok(t)
	wantJSONBody(t, res.reqs[1].Body, `{"rules":{"denials_in_a_row":{"response":"alert"}}}`)

	// The values that the rule has already: nothing is sent.
	res = fakeRun{answer: answer}.run(t, "agents", "stops", "rules", "set", "denials_in_a_row", "--threshold", "10").ok(t)
	if len(res.reqs) != 1 {
		t.Errorf("requests = %+v", res.reqs)
	}

	res = fakeRun{answer: answer}.run(t, "agents", "stops", "rules", "set", "no_such_rule", "--threshold", "5")
	if res.err == nil || !strings.Contains(res.err.Error(), "the rules are: denials_in_a_row") {
		t.Errorf("unknown rule: %v", res.err)
	}
	fakeRun{}.run(t, "agents", "stops", "rules", "set", "denials_in_a_row").refusedLocally(t, "nothing to change")
	fakeRun{}.run(t, "agents", "stops", "rules", "set", "denials_in_a_row", "--response", "delete").refusedLocally(t, "alert or suspend")
}

func TestKillSwitchTest(t *testing.T) {
	path := stopsPath + "/kill-switch-test"
	passed := `{"data":{"passed":true,"at":"2026-12-24T09:00:00+00:00","stop_ms":41,"stop_id":12,"steps":[{"step":"create_agent","ok":true,"detail":"created"},{"step":"token_refused","ok":true,"detail":"401"}]}}`
	res := fakeRun{answer: fixed(200, passed)}.run(t, "agents", "kill-switch", "test", "-o", "table").ok(t)
	res.one(t, "POST", path)
	wantContains(t, res.stdout, "✓ token_refused: 401", "Kill switch test passed (the stop took 41 ms)")
	wantContains(t, res.stderr, "lumo agents stops show 12")

	failed := `{"data":{"passed":false,"at":"2026-12-24T09:00:00+00:00","stop_ms":null,"steps":[{"step":"token_refused","ok":false,"detail":"the token was accepted"}]}}`
	res = fakeRun{answer: fixed(200, failed)}.run(t, "agents", "kill-switch", "test", "-o", "table")
	if res.err == nil {
		t.Fatal("a failed test must fail the command")
	}
	wantContains(t, res.stdout, "✗ token_refused: the token was accepted", "Kill switch test failed")

	res = fakeRun{answer: fixed(200, failed)}.run(t, "agents", "kill-switch", "test", "-o", "json")
	if res.err == nil {
		t.Error("a failed test must fail the command with -o json too")
	}

	res = fakeRun{answer: fixed(200, `{"data":null}`)}.run(t, "agents", "kill-switch", "test", "--last", "-o", "table").ok(t)
	res.one(t, "GET", path)
	wantContains(t, res.stderr, "No kill-switch test ran yet")
}
