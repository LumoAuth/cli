package cmd

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/lumoauth/cli/internal/client"
	"github.com/lumoauth/cli/internal/config"
)

const jitBase = "/orgs/acme/api/v1/jit"

const pendingResponse = `{
  "pending_requests": [],
  "count": 2,
  "data": [
    {"request_id": "jit_0f0e0d0c0b0a09080706050403020100", "agent_id": "agt_c8ed16883d441af8",
     "agent_name": "Support Triage Agent", "task_id": "task_a1b2c3d4e5f60718",
     "authorization_details": {"type": "tickets", "actions": ["read", "close"]},
     "justification": "Close the duplicate ticket", "risk_level": "medium",
     "on_behalf_of": "maya.chen@northwind-labs.test", "requested_ttl": 900,
     "created_at": "2026-12-24T10:00:00+00:00", "expires_at": "2026-12-24T10:15:00+00:00"},
    {"request_id": "jit_ffffffffffffffffffffffffffffffff", "agent_id": "agt_2", "agent_name": "Deploy Bot",
     "task_id": "task_2", "authorization_details": [{"type": "deployments"}], "risk_level": "high",
     "on_behalf_of": null, "expires_at": "2026-12-24T10:20:00+00:00"}
  ],
  "pagination": {"total": 2}
}`

func TestApprovalsListShowsThePendingRequests(t *testing.T) {
	for _, args := range [][]string{{"approvals", "list", "-o", "table"}, {"approvals", "-o", "table"}} {
		res := fakeRun{login: true, answer: fixed(200, pendingResponse)}.run(t, args...).ok(t)
		req := res.one(t, "GET", jitBase+"/pending")
		if got := req.Header.Get("Authorization"); got != "Bearer at_test" {
			t.Errorf("Authorization = %q, want the login token", got)
		}
		if req.Header.Get("X-API-Key") != "" {
			t.Error("an API key was sent to a review route")
		}
		wantContains(t, res.stdout, "jit_0f0e0d0c0b0a09080706050403020100", "Support Triage Agent", "medium",
			"tickets: read, close", "maya.chen@northwind-labs.test", "deployments", "Deploy Bot")
	}
}

func TestApprovalsListJSONIsTheServerAnswer(t *testing.T) {
	res := fakeRun{login: true, answer: fixed(200, pendingResponse)}.run(t, "approvals", "list").ok(t)
	var parsed struct {
		Data []struct {
			RequestID string `json:"request_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &parsed); err != nil || len(parsed.Data) != 2 {
		t.Fatalf("piped output is not the list: %v\n%s", err, res.stdout)
	}
	// The example of 'approvals approve' reads .data[0].request_id.
	if parsed.Data[0].RequestID != "jit_0f0e0d0c0b0a09080706050403020100" {
		t.Errorf("data[0].request_id = %q", parsed.Data[0].RequestID)
	}
}

func TestApprovalsListSaysWhenNothingWaits(t *testing.T) {
	res := fakeRun{login: true, answer: fixed(200, `{"data":[],"count":0}`)}.run(t, "approvals", "list", "-o", "table").ok(t)
	wantContains(t, res.stderr, "No request waits for your review.")
}

// A review is a person's decision: the key is never sent to a review route,
// and the error names the sign-in to run.
func TestApprovalsRefuseAnAPIKeyBeforeAnyRequest(t *testing.T) {
	for _, args := range [][]string{
		{"approvals", "list"},
		{"approvals", "show", "jit_1"},
		{"approvals", "approve", "jit_1"},
		{"approvals", "deny", "jit_1"},
		{"jit", "task", "evaluate", "task_1"},
	} {
		res := fakeRun{}.run(t, args...)
		res.refusedLocally(t, "an API key cannot review",
			"lumo login --org acme --scope openid,profile,email,jit:approve")
		if !errors.Is(res.err, config.ErrNotAuthenticated) || exitCode(res.err) != ExitAuth {
			t.Errorf("%v: exit code %d, want %d", args, exitCode(res.err), ExitAuth)
		}
	}
}

const waitingRow = `{"request_id": "jit_1", "agent_id": "agt_c8ed16883d441af8", "agent_name": "Support Triage Agent",
  "task_id": "task_a1b2c3d4e5f60718", "authorization_details": {"type": "tickets", "actions": ["read", "close"]},
  "justification": "Close the duplicate ticket", "risk_level": "medium", "on_behalf_of": "maya.chen@northwind-labs.test",
  "can_decide": true, "reason": null, "reason_description": null, "expires_at": "2026-12-24T10:15:00+00:00"}`

const ownedRow = `{"request_id": "jit_1", "agent_id": "agt_2", "agent_name": "Deploy Bot", "risk_level": "high",
  "can_decide": false, "reason": "agent_owner",
  "reason_description": "You own this agent. The owner of an agent cannot decide that agent's requests; another reviewer with jit.approve is required.",
  "expires_at": "2026-12-24T10:20:00+00:00"}`

// jitFake answers the route for one request with row, and a decision with
// the given answer.
func jitFake(rowStatus int, row string, decisionStatus int, decision string) func(recordedRequest) (int, string) {
	return func(r recordedRequest) (int, string) {
		if r.Method == "GET" && strings.HasPrefix(r.Path, jitBase+"/pending/") {
			return rowStatus, row
		}
		return decisionStatus, decision
	}
}

func TestApprovalsShowReadsTheOneRequest(t *testing.T) {
	res := fakeRun{login: true, answer: jitFake(200, waitingRow, 500, `{}`)}.run(t, "approvals", "show", "jit_1").ok(t)
	res.one(t, "GET", jitBase+"/pending/jit_1")
	var parsed struct {
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &parsed); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, res.stdout)
	}
	if parsed.Data["justification"] != "Close the duplicate ticket" || parsed.Data["can_decide"] != true {
		t.Errorf("wrong request shown: %v", parsed.Data)
	}
}

func TestApprovalsShowSaysWhyThePersonCannotDecide(t *testing.T) {
	res := fakeRun{login: true, answer: jitFake(200, ownedRow, 500, `{}`)}.run(t, "approvals", "show", "jit_1", "-o", "table").ok(t)
	wantContains(t, res.stdout+res.stderr, "You cannot decide this request", "You own this agent", "Ask another person with the jit.approve permission")
}

// A server without the route for one request answers 404 without the code
// request_not_found. The command then reads the list, as it did before.
func TestApprovalsShowReadsTheListOnAServerWithoutTheRoute(t *testing.T) {
	answer := func(r recordedRequest) (int, string) {
		if r.Path == jitBase+"/pending" {
			return 200, pendingResponse
		}
		return 404, `{"error":true,"message":"No route found","status":404}`
	}
	res := fakeRun{login: true, answer: answer}.run(t, "approvals", "show", "jit_0f0e0d0c0b0a09080706050403020100").ok(t)
	if len(res.reqs) != 2 || res.reqs[1].Path != jitBase+"/pending" {
		t.Fatalf("requests: %+v", res.reqs)
	}
	if !strings.Contains(res.stdout, "Close the duplicate ticket") || strings.Contains(res.stdout, "Deploy Bot") {
		t.Errorf("wrong request shown:\n%s", res.stdout)
	}
	gone := fakeRun{login: true, answer: answer}.run(t, "approvals", "show", "jit_gone")
	if gone.err == nil || exitCode(gone.err) != ExitNotFound {
		t.Fatalf("err = %v", gone.err)
	}
	wantContains(t, gone.err.Error(), "jit_gone does not wait for your review", "lumo approvals list", "lumo logs list --search jit_gone")
}

func TestApprovalsSayWhatHappenedToARequestThatNoLongerWaits(t *testing.T) {
	for status, words := range map[string]string{
		"approved": "it was approved", "denied": "it was denied", "expired": "it expired",
		"used": "the agent has used the approval", "revoked": "it was revoked", "something_new": "it was decided or it expired",
	} {
		gone := `{"error":"request_not_pending","error_description":"The request no longer waits for a decision.","status":"` + status + `"}`
		for _, args := range [][]string{{"approvals", "show", "jit_1"}, {"approvals", "approve", "jit_1"}, {"approvals", "deny", "jit_1"}} {
			res := fakeRun{login: true, answer: jitFake(410, gone, 500, `{}`)}.run(t, args...)
			if res.err == nil {
				t.Fatalf("%v: expected an error", args)
			}
			res.one(t, "GET", jitBase+"/pending/jit_1")
			if f := failureFromError(res.err, ""); f.Status != 410 || f.Code != "request_not_pending" {
				t.Errorf("the refusal of the server is lost: %+v", f)
			}
			wantContains(t, res.err.Error(), "request jit_1 no longer waits for a decision", words, "lumo logs list --search jit_1")
		}
	}
}

func TestApprovalsListShowsWhoCanDecide(t *testing.T) {
	list := `{"data": [` + waitingRow + `,` + strings.Replace(ownedRow, "jit_1", "jit_2", 1) + `,` + strings.Replace(ownedRow, "jit_1", "jit_3", 1) + `]}`
	res := fakeRun{login: true, answer: fixed(200, list)}.run(t, "approvals", "list", "-o", "table").ok(t)
	wantContains(t, res.stdout, "YOU CAN DECIDE", "no: agent_owner")
	all := res.stdout + res.stderr
	if strings.Count(all, "You own this agent") != 1 {
		t.Errorf("the reason must be explained once:\n%s", all)
	}
	// A server that does not send can_decide: the column says nothing.
	old := fakeRun{login: true, answer: fixed(200, pendingResponse)}.run(t, "approvals", "list", "-o", "table").ok(t)
	if strings.Contains(old.stdout, "no:") || strings.Contains(old.stdout, " yes") {
		t.Errorf("without can_decide the column must not claim an answer:\n%s", old.stdout)
	}
}

// The server said that it would refuse this person's decision: the CLI
// sends none.
func TestApprovalsDoNotSendADecisionThatTheServerWillRefuse(t *testing.T) {
	for _, verb := range []string{"approve", "deny"} {
		res := fakeRun{login: true, answer: jitFake(200, ownedRow, 200, `{"status":"approved"}`)}.run(t, "approvals", verb, "jit_1")
		if res.err == nil {
			t.Fatalf("%s: expected a refusal", verb)
		}
		res.one(t, "GET", jitBase+"/pending/jit_1")
		wantContains(t, res.err.Error(), "you cannot "+verb+" request jit_1", "You own this agent", "Nothing was sent", "Ask another person with the jit.approve permission")
	}
	for reason, next := range map[string]string{
		"on_own_behalf": "Ask another person", "missing_permission": "Access management → Roles",
		"outside_agent_audience": "access setting", "account_inactive": "Ask an administrator", "a_new_reason": "Ask another reviewer",
	} {
		row := `{"request_id":"jit_1","can_decide":false,"reason":"` + reason + `","reason_description":null}`
		res := fakeRun{login: true, answer: jitFake(200, row, 200, `{}`)}.run(t, "approvals", "approve", "jit_1")
		if res.err == nil || len(res.reqs) != 1 {
			t.Fatalf("%s: err = %v, requests = %d", reason, res.err, len(res.reqs))
		}
		wantContains(t, res.err.Error(), "The server would refuse your decision", next)
	}
}

func TestApprovalsApproveSendsTheDecision(t *testing.T) {
	res := fakeRun{login: true, answer: jitFake(200, waitingRow, 200, `{"request_id":"jit_1","status":"approved","granted_ttl":600}`)}.run(t,
		"approvals", "approve", "jit_1", "--ttl", "600", "--notes", "Checked with the owner", "--agent-message", "Go ahead", "-o", "table").ok(t)
	if len(res.reqs) != 2 || res.reqs[0].Method != "GET" || res.reqs[0].Path != jitBase+"/pending/jit_1" || res.reqs[1].Method != "POST" || res.reqs[1].Path != jitBase+"/approve/jit_1" {
		t.Fatalf("requests: %+v", res.reqs)
	}
	wantJSONBody(t, res.reqs[1].Body, `{"ttl":600,"notes":"Checked with the owner","agent_message":"Go ahead"}`)
	wantContains(t, res.stdout, "Request jit_1 approved", "600 s")
}

// A server without the route for one request: the decision is sent, and the
// server decides, as before.
func TestApprovalsApproveWithoutFlagsSendsAnEmptyJSONObject(t *testing.T) {
	res := fakeRun{login: true, answer: jitFake(404, `{"error":true,"message":"No route found","status":404}`, 200, `{"request_id":"jit_1","status":"approved","granted_ttl":300}`)}.run(t,
		"approvals", "approve", "jit_1").ok(t)
	if len(res.reqs) != 2 {
		t.Fatalf("requests: %+v", res.reqs)
	}
	req := res.reqs[1]
	if req.Method != "POST" || req.Path != jitBase+"/approve/jit_1" || req.Body == nil || len(req.Body) != 0 {
		t.Errorf("%s %s body = %v, want {}", req.Method, req.Path, req.Body)
	}
	if !strings.HasPrefix(req.Header.Get("Content-Type"), "application/json") {
		t.Errorf("Content-Type = %q", req.Header.Get("Content-Type"))
	}
}

func TestApprovalsApproveRefusesABadTTL(t *testing.T) {
	fakeRun{login: true}.run(t, "approvals", "approve", "jit_1", "--ttl", "0").refusedLocally(t, "--ttl must be")
}

func TestApprovalsDenySendsTheReason(t *testing.T) {
	res := fakeRun{login: true, answer: jitFake(200, strings.Replace(waitingRow, "jit_1", "jit/1", 1), 200, `{"request_id":"jit/1","status":"denied"}`)}.run(t,
		"approvals", "deny", "jit/1", "--reason", "Outside the change window", "-o", "table").ok(t)
	// An id is one path segment: the slash goes out escaped (the test server
	// shows the decoded path).
	if len(res.reqs) != 2 || res.reqs[1].Method != "POST" || res.reqs[1].Path != jitBase+"/deny/jit/1" {
		t.Fatalf("requests: %+v", res.reqs)
	}
	wantJSONBody(t, res.reqs[1].Body, `{"reason":"Outside the change window"}`)
	wantContains(t, res.stdout, "denied")
}

func TestJitTaskEvaluateCallsTheReviewerRoute(t *testing.T) {
	res := fakeRun{login: true, answer: fixed(200, `{"task_id":"task_1","compliant":true}`)}.run(t,
		"jit", "task", "evaluate", "task_1").ok(t)
	res.one(t, "POST", jitBase+"/task/task_1/evaluate")
	wantContains(t, res.stdout, `"compliant": true`)
}

// The refusal is the server's. The CLI adds the step that gets past it by
// the right way: another scope, another permission, another person.
func TestApprovalRefusalsNameTheNextStep(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		args   []string
		want   []string
		exit   int
		// decision: the command reads the request first; check the refusal
		// of the decision route too.
		decision bool
	}{
		{
			name:   "the token lacks the scope",
			status: 403,
			body:   `{"error":true,"message":"Insufficient scope: this token is missing a required scope","status":403,"details":{"required_scopes":["jit:approve"],"granted_scopes":["openid","admin"]}}`,
			args:   []string{"approvals", "list"},
			want:   []string{"Insufficient scope", "lumo login --org acme --scope openid,profile,email,jit:approve", "allows the scope for the CLI"},
			exit:   ExitAuth,
		},
		{
			name:   "the server does not know the token",
			status: 401,
			body:   `{"error":"authentication_required"}`,
			args:   []string{"approvals", "list"},
			want:   []string{"lumo login --org acme --scope openid,profile,email,jit:approve"},
			exit:   ExitAuth,
		},
		{
			name:   "the account has no jit.approve",
			status: 403,
			body:   `{"error":"insufficient_permissions"}`,
			args:   []string{"approvals", "approve", "jit_1"},
			want:   []string{"jit.approve permission", "Access management → Roles"},
			exit:   ExitAuth, decision: true,
		},
		{
			name:   "the owner of the agent reviews",
			status: 400,
			body:   `{"error":"invalid_request","error_description":"The owner of an agent cannot approve that agent's requests; a different approver with jit.approve is required"}`,
			args:   []string{"approvals", "approve", "jit_1"},
			want:   []string{"The owner of an agent cannot approve", "Ask another person with the jit.approve permission"},
			exit:   ExitInput, decision: true,
		},
		{
			name:   "the request is gone",
			status: 404,
			body:   `{"error":"request_not_found"}`,
			args:   []string{"approvals", "deny", "jit_1"},
			want:   []string{"lumo approvals list"},
			exit:   ExitNotFound,
		},
		{
			name:   "the task is unknown",
			status: 404,
			body:   `{"error":"task_not_found"}`,
			args:   []string{"jit", "task", "evaluate", "task_x"},
			want:   []string{"Check the task id"},
			exit:   ExitNotFound,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := fakeRun{login: true, answer: fixed(tc.status, tc.body)}.run(t, tc.args...)
			if res.err == nil {
				t.Fatal("expected an error")
			}
			if len(res.reqs) != 1 {
				t.Errorf("the command retried or did not call: %d requests", len(res.reqs))
			}
			if tc.decision {
				// The same refusal from the decision route, after a read
				// that said the person can decide.
				res = fakeRun{login: true, answer: jitFake(200, waitingRow, tc.status, tc.body)}.run(t, tc.args...)
				if res.err == nil || len(res.reqs) != 2 {
					t.Fatalf("err = %v, requests = %d", res.err, len(res.reqs))
				}
			}
			wantContains(t, res.err.Error(), tc.want...)
			if exitCode(res.err) != tc.exit {
				t.Errorf("exit code %d, want %d", exitCode(res.err), tc.exit)
			}
			var apiErr *client.APIError
			if !errors.As(res.err, &apiErr) || apiErr.StatusCode != tc.status {
				t.Errorf("the HTTP status is lost: %v", res.err)
			}
		})
	}
}

// A refusal without a rule of its own is shown as the server sent it.
func TestApprovalRefusalWithoutAKnownCauseIsNotRewritten(t *testing.T) {
	res := fakeRun{login: true, answer: jitFake(200, waitingRow, 403, `{"error":"access_denied","error_description":"Your account is not permitted to approve requests for this agent."}`)}.run(t,
		"approvals", "approve", "jit_1")
	if res.err == nil || strings.Contains(res.err.Error(), "Next:") {
		t.Fatalf("err = %v", res.err)
	}
	wantContains(t, res.err.Error(), "not permitted to approve requests for this agent")
}
