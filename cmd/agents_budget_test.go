package cmd

import (
	"strings"
	"testing"
)

const agentPath = adminBase + "/agents/agt_1"

// budgetServer answers GET with the stored policy and PATCH with the policy
// that was sent, as the server does.
func budgetServer(stored string) func(recordedRequest) (int, string) {
	return func(r recordedRequest) (int, string) {
		if r.Method == "GET" {
			return 200, `{"data":{"id":"agt_1","name":"Support Triage Agent","budgetPolicy":` + stored + `}}`
		}
		sent := "{}"
		if policy, ok := r.Body["budgetPolicy"].(map[string]interface{}); ok && len(policy) > 0 {
			parts := []string{}
			for k, v := range policy {
				parts = append(parts, `"`+k+`":`+cellValue(v))
			}
			sent = "{" + strings.Join(parts, ",") + "}"
		}
		return 200, `{"data":{"id":"agt_1","budgetPolicy":` + sent + `}}`
	}
}

func TestAgentsBudgetShow(t *testing.T) {
	res := fakeRun{answer: budgetServer(`{"max_api_calls_per_hour":500,"max_cost_per_day_usd":12.5,"max_steps":20,"future_key":7}`)}.run(t,
		"agents", "budget", "show", "agt_1", "-o", "table").ok(t)
	res.one(t, "GET", agentPath)
	wantContains(t, res.stdout, "max_api_calls_per_hour", "500", "enforced", "max_cost_per_day_usd", "12.5",
		"max_steps", "for the agent's code", "future_key")
	if strings.Contains(res.stdout, "Support Triage Agent") {
		t.Error("show printed the whole agent, not the budget")
	}
}

// An agent without a budget has null, {} or (from PHP) [] there.
func TestAgentsBudgetShowWithoutABudget(t *testing.T) {
	for _, stored := range []string{"null", "{}", "[]"} {
		res := fakeRun{answer: budgetServer(stored)}.run(t, "agents", "budget", "show", "agt_1", "-o", "table").ok(t)
		wantContains(t, res.stderr, "has no budget")
	}
	for _, stored := range []string{"null", "[]"} {
		res := fakeRun{answer: budgetServer(stored)}.run(t, "agents", "budget", "show", "agt_1").ok(t)
		wantContains(t, res.stdout, `"budgetPolicy": {}`, `"agent_id": "agt_1"`)
	}
}

// Found on the dev server: a new agent has "budgetPolicy": null.
func TestAgentsBudgetSetOnAnAgentWithoutABudget(t *testing.T) {
	for _, stored := range []string{"null", "[]", "{}"} {
		res := fakeRun{answer: budgetServer(stored)}.run(t, "agents", "budget", "set", "agt_1", "--max-steps", "20").ok(t)
		if len(res.reqs) != 2 {
			t.Fatalf("%s: %d requests", stored, len(res.reqs))
		}
		wantJSONBody(t, res.reqs[1].Body, `{"budgetPolicy":{"max_steps":20}}`)
	}
}

// The server replaces the whole policy, so `set` sends the stored limits
// together with the new ones.
func TestAgentsBudgetSetKeepsTheOtherLimits(t *testing.T) {
	res := fakeRun{answer: budgetServer(`{"max_api_calls_per_day":1000,"max_steps":20}`)}.run(t,
		"agents", "budget", "set", "agt_1", "--max-api-calls-per-hour", "500", "--max-cost-per-day-usd", "12.50", "-o", "table").ok(t)
	if len(res.reqs) != 2 || res.reqs[0].Method != "GET" || res.reqs[1].Method != "PATCH" {
		t.Fatalf("want GET then PATCH, got %+v", res.reqs)
	}
	if res.reqs[0].Path != agentPath || res.reqs[1].Path != agentPath {
		t.Fatalf("paths: %s, %s", res.reqs[0].Path, res.reqs[1].Path)
	}
	wantJSONBody(t, res.reqs[1].Body, `{"budgetPolicy":{"max_api_calls_per_day":1000,"max_steps":20,"max_api_calls_per_hour":500,"max_cost_per_day_usd":12.5}}`)
	wantContains(t, res.stdout, "Budget of agent agt_1 saved", "max_api_calls_per_day", "1000", "max_api_calls_per_hour", "500")
}

func TestAgentsBudgetSetOverwritesOneLimitAndUnsetsAnother(t *testing.T) {
	res := fakeRun{answer: budgetServer(`{"max_api_calls_per_day":1000,"max_steps":20,"max_tokens_per_day":90000}`)}.run(t,
		"agents", "budget", "set", "agt_1", "--max-api-calls-per-day", "250", "--unset", "max_steps,max-tokens-per-day").ok(t)
	wantJSONBody(t, res.reqs[1].Body, `{"budgetPolicy":{"max_api_calls_per_day":250}}`)
}

func TestAgentsBudgetSetReplaceSendsOnlyTheFlags(t *testing.T) {
	res := fakeRun{answer: budgetServer(`{"max_api_calls_per_day":1000}`)}.run(t,
		"agents", "budget", "set", "agt_1", "--replace", "--timeout-seconds", "300", "--hard-limit", "40").ok(t)
	req := res.one(t, "PATCH", agentPath)
	wantJSONBody(t, req.Body, `{"budgetPolicy":{"timeout_seconds":300,"hard_limit":40}}`)
}

func TestAgentsBudgetSetHasOneFlagPerKeyOfThePolicy(t *testing.T) {
	// AgentBudgetPolicy::knownKeys() of the server.
	keys := []string{
		"max_api_calls_per_hour", "max_api_calls_per_day", "max_tokens_per_hour", "max_tokens_per_day",
		"max_cost_per_day_usd", "max_cost_per_month_usd", "hard_limit",
		"max_steps", "timeout_seconds", "max_cost_usd", "monthly_usd", "max_budget",
	}
	if len(budgetKeys) != len(keys) {
		t.Errorf("%d keys in the CLI, %d on the server", len(budgetKeys), len(keys))
	}
	for _, key := range keys {
		if agentsBudgetSetCmd.Flags().Lookup(strings.ReplaceAll(key, "_", "-")) == nil {
			t.Errorf("no flag for %s", key)
		}
	}
}

func TestAgentsBudgetSetRefusesBadInputBeforeAnyRequest(t *testing.T) {
	run := func(args ...string) fakeResult {
		return fakeRun{answer: budgetServer("{}")}.run(t, append([]string{"agents", "budget", "set", "agt_1"}, args...)...)
	}
	run().refusedLocally(t, "name at least one limit", "lumo agents budget clear")
	run("--max-api-calls-per-hour", "0").refusedLocally(t, "greater than zero", "--unset max_api_calls_per_hour")
	run("--max-cost-per-day-usd", "-1").refusedLocally(t, "amount in USD greater than zero")
	run("--unset", "max_everything").refusedLocally(t, "not a limit of the budget", "max_tokens_per_day")
	run("--max-steps", "5", "--unset", "max_steps").refusedLocally(t, "set and unset")
	run("--replace").refusedLocally(t, "name at least one limit")
	run("--replace", "--max-steps", "5", "--unset", "hard_limit").refusedLocally(t, "--unset has no meaning with --replace")
}

func TestAgentsBudgetSetStopsWhenTheAgentCannotBeRead(t *testing.T) {
	res := fakeRun{answer: fixed(404, `{"error":true,"message":"Agent not found","status":404}`)}.run(t,
		"agents", "budget", "set", "agt_1", "--max-steps", "5")
	if res.err == nil || len(res.reqs) != 1 || res.reqs[0].Method != "GET" {
		t.Fatalf("a budget was written without the stored one: err=%v reqs=%+v", res.err, res.reqs)
	}
	if exitCode(res.err) != ExitNotFound {
		t.Errorf("exit code %d", exitCode(res.err))
	}
}

func TestAgentsBudgetSetShowsTheServersRefusal(t *testing.T) {
	res := fakeRun{answer: func(r recordedRequest) (int, string) {
		if r.Method == "GET" {
			return 200, `{"data":{"budgetPolicy":{}}}`
		}
		return 403, `{"error":"feature_not_in_plan","message":"Feature \"agent_budgets\" is not included in the current plan","feature":"agent_budgets","upgrade":{"plan":"pro"},"status":403}`
	}}.run(t, "agents", "budget", "set", "agt_1", "--max-steps", "5")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	wantContains(t, errorHint(res.err), "plan does not include", "billing")
}

func TestAgentsBudgetClearAsksFirst(t *testing.T) {
	fakeRun{}.run(t, "agents", "budget", "clear", "agt_1").
		refusedLocally(t, "refusing to remove the budget without confirmation; re-run with --yes")

	res := fakeRun{answer: budgetServer(`{"max_steps":20}`)}.run(t, "agents", "budget", "clear", "agt_1", "--yes", "-o", "table").ok(t)
	req := res.one(t, "PATCH", agentPath)
	policy, ok := req.Body["budgetPolicy"].(map[string]interface{})
	if !ok || len(policy) != 0 || len(req.Body) != 1 {
		t.Errorf("body = %v, want {\"budgetPolicy\":{}}", req.Body)
	}
	wantContains(t, res.stdout, "Budget of agent agt_1 removed")
}
