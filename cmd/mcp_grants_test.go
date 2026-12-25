package cmd

import (
	"testing"
)

const grantsBase = adminBase + "/mcp/servers/mcp_tickets/grants"

func TestMcpGrantsListShowsAgentsAndTools(t *testing.T) {
	res := fakeRun{answer: fixed(200, `{"data":[
		{"agent_id":"agt_1","agent_name":"Support Triage Agent","all_tools":false,"tools":["read_ticket","search_tickets"]},
		{"agent_id":"agt_2","agent_name":"Ops Bot","all_tools":true,"tools":[]}],"server_id":"mcp_tickets"}`)}.run(t,
		"mcp", "grants", "list", "mcp_tickets", "--agent", "agt_1", "-o", "table").ok(t)
	req := res.one(t, "GET", grantsBase)
	if req.Query.Get("agent_id") != "agt_1" {
		t.Errorf("agent_id = %q", req.Query.Get("agent_id"))
	}
	if req.Header.Get("X-API-Key") != "lmk_test" {
		t.Error("the Admin API call went without the API key")
	}
	wantContains(t, res.stdout, "agt_1", "Support Triage Agent", "read_ticket, search_tickets", "Ops Bot", "yes")
}

func TestMcpGrantsListSaysThatNoGrantMeansRefused(t *testing.T) {
	res := fakeRun{answer: fixed(200, `{"data":[],"server_id":"mcp_tickets"}`)}.run(t,
		"mcp", "grants", "list", "mcp_tickets", "-o", "table").ok(t)
	wantContains(t, res.stderr, "every tool call is refused")
}

func TestMcpGrantsSetReplacesTheGrant(t *testing.T) {
	res := fakeRun{answer: fixed(200, `{"data":{"agent_id":"agt_1","server_id":"mcp_tickets","all_tools":false,
		"tools":["read_ticket","search_tickets"],"added":["search_tickets"],"removed":["close_ticket"]}}`)}.run(t,
		"mcp", "grants", "set", "mcp_tickets", "agt_1", "--tool", "search_tickets, read_ticket", "--tool", "read_ticket", "-o", "table").ok(t)
	req := res.one(t, "PUT", grantsBase+"/agt_1")
	// Both members always go out, sorted and without doubles: the server
	// replaces the grant with exactly this.
	wantJSONBody(t, req.Body, `{"tools":["read_ticket","search_tickets"],"all_tools":false}`)
	wantContains(t, res.stdout, "Agent agt_1 on mcp_tickets may now call: read_ticket, search_tickets",
		"added:   search_tickets", "removed: close_ticket")
}

func TestMcpGrantsSetAllTools(t *testing.T) {
	res := fakeRun{answer: fixed(200, `{"data":{"agent_id":"agt_1","server_id":"mcp_tickets","all_tools":true,"tools":[],"added":["*"],"removed":[]}}`)}.run(t,
		"mcp", "grants", "set", "mcp_tickets", "agt_1", "--all-tools", "-o", "table").ok(t)
	wantJSONBody(t, res.one(t, "PUT", grantsBase+"/agt_1").Body, `{"tools":[],"all_tools":true}`)
	wantContains(t, res.stdout, "every tool, also tools that the server adds later")
}

// The server refuses an empty PUT. The command says so first and names the
// command that removes a grant.
func TestMcpGrantsSetWithoutToolsIsRefusedWithTheRemoveCommand(t *testing.T) {
	fakeRun{}.run(t, "mcp", "grants", "set", "mcp_tickets", "agt_1").
		refusedLocally(t, "--tool", "--all-tools", "lumo mcp grants remove")
	fakeRun{}.run(t, "mcp", "grants", "set", "mcp_tickets", "agt_1", "--tool", " , ").
		refusedLocally(t, "lumo mcp grants remove")
	fakeRun{}.run(t, "mcp", "grants", "users", "set", "mcp_tickets", "4f0c7a1e-6d0b-4c57-9b50-0d6c6a3e2f11").
		refusedLocally(t, "lumo mcp grants users remove")
}

func TestMcpGrantsRemoveAsksFirst(t *testing.T) {
	fakeRun{}.run(t, "mcp", "grants", "remove", "mcp_tickets", "agt_1").
		refusedLocally(t, "refusing to remove grants without confirmation; re-run with --yes")

	res := fakeRun{answer: fixed(200, `{"data":{"agent_id":"agt_1","server_id":"mcp_tickets","all_tools":false,"tools":[],"added":[],"removed":["read_ticket"]}}`)}.run(t,
		"mcp", "grants", "remove", "mcp_tickets", "agt_1", "--yes", "-o", "table").ok(t)
	req := res.one(t, "DELETE", grantsBase+"/agt_1")
	if req.Body != nil {
		t.Errorf("DELETE sent a body: %v", req.Body)
	}
	wantContains(t, res.stdout, "may now call: no tool", "removed: read_ticket")
}

func TestMcpGrantsUsers(t *testing.T) {
	const user = "4f0c7a1e-6d0b-4c57-9b50-0d6c6a3e2f11"

	res := fakeRun{answer: fixed(200, `{"data":[{"user_id":"`+user+`","all_tools":false,"tools":["search_tickets"]}],"server_id":"mcp_tickets"}`)}.run(t,
		"mcp", "grants", "users", "list", "mcp_tickets", "-o", "table").ok(t)
	res.one(t, "GET", grantsBase+"/users")
	wantContains(t, res.stdout, user, "search_tickets", "USER ID")

	res = fakeRun{answer: fixed(200, `{"data":{"user_id":"`+user+`","server_id":"mcp_tickets","all_tools":false,"tools":["search_tickets"],"added":["search_tickets"],"removed":[]}}`)}.run(t,
		"mcp", "grants", "users", "set", "mcp_tickets", user, "--tool", "search_tickets", "-o", "table").ok(t)
	wantJSONBody(t, res.one(t, "PUT", grantsBase+"/users/"+user).Body, `{"tools":["search_tickets"],"all_tools":false}`)
	wantContains(t, res.stdout, "User "+user+" on mcp_tickets may now call: search_tickets")

	fakeRun{}.run(t, "mcp", "grants", "users", "remove", "mcp_tickets", user).refusedLocally(t, "re-run with --yes")
	res = fakeRun{answer: fixed(200, `{"data":{"user_id":"`+user+`","all_tools":false,"tools":[]}}`)}.run(t,
		"mcp", "grants", "users", "remove", "mcp_tickets", user, "-y").ok(t)
	res.one(t, "DELETE", grantsBase+"/users/"+user)
}

// Adding a grant needs a plan feature. The refusal carries what to buy.
func TestMcpGrantsSetShowsThePlanHint(t *testing.T) {
	res := fakeRun{answer: fixed(403, `{"error":"feature_not_in_plan","message":"Feature \"zanzibar\" is not included in the current plan","feature":"zanzibar","upgrade":{"plan":"pro"},"status":403}`)}.run(t,
		"mcp", "grants", "set", "mcp_tickets", "agt_1", "--tool", "read_ticket")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	hint := errorHint(res.err)
	wantContains(t, hint, "plan does not include", "billing")
	if exitCode(res.err) != ExitAuth {
		t.Errorf("exit code %d", exitCode(res.err))
	}
}

func TestMcpGrantsUsersSetShowsTheMissingPermission(t *testing.T) {
	res := fakeRun{answer: fixed(403, `{"error":true,"message":"Permission denied: removing a grant needs zanzibar.delete","status":403,"details":{"required_permissions":["zanzibar.delete"]}}`)}.run(t,
		"mcp", "grants", "users", "set", "mcp_tickets", "4f0c7a1e-6d0b-4c57-9b50-0d6c6a3e2f11", "--tool", "a")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	wantContains(t, res.err.Error(), "removing a grant needs zanzibar.delete")
}
