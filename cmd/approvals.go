package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/lumoauth/cli/internal/client"
	"github.com/lumoauth/cli/internal/config"
	"github.com/spf13/cobra"
)

// `lumo approvals`: the review inbox for an agent's just-in-time (JIT)
// permission requests, on the organization API (not the Admin API):
//
//	GET  /orgs/{org}/api/v1/jit/pending
//	GET  /orgs/{org}/api/v1/jit/pending/{requestId}
//	POST /orgs/{org}/api/v1/jit/approve/{requestId}
//	POST /orgs/{org}/api/v1/jit/deny/{requestId}
//	POST /orgs/{org}/api/v1/jit/task/{taskId}/evaluate   (lumo jit task evaluate)
//
// The server decides who may review. The CLI calls it with the signed-in
// person's token and shows the answer; it has no rule of its own, except
// that it does not send an API key to routes that only accept a person.
// Each waiting request says whether this person's decision would be
// accepted (can_decide, with reason and reason_description). The CLI shows
// that, and it does not send an approval or a denial that the server has
// just said it will refuse. The server checks again on every decision.

const jitReviewScope = "jit:approve"

const approvalsWhoNote = `Who may review is decided by the server:
  - You are signed in with 'lumo login' and the token carries the scope
    jit:approve. An API key cannot review: a review is a person's decision.
  - Your account holds the jit.approve permission. Without it you see only
    the requests that wait for your own consent to a delegation.
  - The owner of an agent cannot review that agent's requests. Another
    person with jit.approve must decide them.`

var approvalsCmd = &cobra.Command{
	Use:     "approvals",
	Aliases: []string{"approval"},
	Short:   "Review the permission requests of agents that wait for a person",
	Long: `List, show, approve and deny the just-in-time (JIT) permission requests of
agents that wait for a person. Without a subcommand, list them (same as
'lumo approvals list').

` + approvalsWhoNote + `

Sign in for reviews with:
  lumo login --scope openid,profile,email,jit:approve

That token can review and nothing else. Add admin to the list to keep the
other commands of the CLI; the blanket admin scope alone does not include
jit:approve. An administrator allows the scope jit:approve for the CLI
once, in the portal: Applications → Provided by LumoAuth → LumoAuth CLI
(first-party) → Configuration → Allowed scopes.

Approvals that an agent asks of a person with POST /agents/me/approvals are
answered in the portal, in the LumoAuth app or in a chat channel. They are
not in this list.`,
	Example: `  lumo approvals list`,
	Args:    cobra.NoArgs,
	RunE:    runApprovalsList,
}

var approvalsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the requests that wait for your review",
	Long: `List the JIT permission requests that wait for a person, newest first (at
most 50).

The column "You can decide" says whether the server would accept your
decision. A reviewer sees every waiting request of the agents that the
reviewer may see. That includes the requests of an agent that the reviewer
owns, and another reviewer has to decide those. For such a row the column
holds "no" and the reason, and a line under the table explains the reason.
In JSON the members are can_decide, reason and reason_description.

` + approvalsWhoNote,
	Example: `  lumo approvals list`,
	Args:    cobra.NoArgs,
	RunE:    runApprovalsList,
}

func runApprovalsList(cmd *cobra.Command, args []string) error {
	c, err := jitReviewClient()
	if err != nil {
		return err
	}
	p := getPrinter()
	resp, err := c.Request("GET", orgAPIPath(c, "/jit/pending"), nil, nil)
	if err != nil {
		return jitReviewError(c, err)
	}
	if !p.IsTable() {
		p.PrintResult(resp)
		return nil
	}
	rows, err := listRows(resp)
	if err != nil {
		return err
	}
	table := make([][]string, len(rows))
	// Why this person cannot decide some of the rows: one sentence for each
	// reason, in the order of the list.
	var reasons []string
	said := map[string]bool{}
	for i, r := range rows {
		decide := "yes"
		if refused, code, sentence := jitCannotDecide(r); refused {
			decide = "no"
			if code != "" {
				decide = "no: " + code
			}
			if !said[code] {
				said[code] = true
				reasons = append(reasons, strings.TrimSpace(code+": "+sentence))
			}
		} else if _, known := r["can_decide"]; !known {
			decide = "-"
		}
		table[i] = []string{
			cell(r, "request_id"),
			truncate(cell(r, "agent_name"), 28),
			cell(r, "risk_level"),
			truncate(jitActionsSummary(r["authorization_details"]), 44),
			truncate(cell(r, "on_behalf_of"), 40),
			cell(r, "expires_at"),
			decide,
		}
	}
	p.PrintTable([]string{"Request ID", "Agent", "Risk", "Asks for", "On behalf of", "Expires", "You can decide"}, table)
	if len(rows) == 0 {
		p.PrintNote("No request waits for your review.")
	}
	for _, reason := range reasons {
		p.PrintNote(reason)
	}
	return nil
}

// jitCannotDecide reads can_decide of a waiting request. It reports true
// only when the server said that this person's decision would be refused;
// a row without the member (an earlier server) reports false, and the
// server decides when the decision is sent.
func jitCannotDecide(row map[string]interface{}) (refused bool, code, sentence string) {
	can, known := row["can_decide"].(bool)
	if !known || can {
		return false, "", ""
	}
	code, _ = row["reason"].(string)
	sentence, _ = row["reason_description"].(string)
	if sentence == "" {
		sentence = "The server would refuse your decision on this request."
	}
	return true, code, sentence
}

// jitDecisionNextStep says who can decide a request that this person
// cannot.
func jitDecisionNextStep(code string) string {
	switch code {
	case "agent_owner", "on_own_behalf":
		return "Ask another person with the jit.approve permission to decide this request."
	case "missing_permission":
		return "Your account needs the jit.approve permission in this organization. An administrator adds it to one of your roles (portal: Access management → Roles)."
	case "outside_agent_audience":
		return "Ask a reviewer whom the agent's access setting includes, or an administrator who can change that setting."
	case "account_inactive":
		return "Ask an administrator of the organization about your account."
	}
	return "Ask another reviewer of the organization to decide this request."
}

// fetchWaitingJitRequest reads one waiting request
// (GET /jit/pending/{requestId}). found is false, without an error, when
// the server has no such route (a server before the route existed): the
// caller then works as it did before.
func fetchWaitingJitRequest(c *client.Client, requestID string) (row map[string]interface{}, found bool, err error) {
	resp, err := c.Request("GET", orgAPIPath(c, "/jit/pending/"+pathID(requestID)), nil, nil)
	if err != nil {
		var apiErr *client.APIError
		if errors.As(err, &apiErr) && (apiErr.StatusCode == 404 || apiErr.StatusCode == 405) && apiErr.Code != "request_not_found" {
			return nil, false, nil
		}
		return nil, false, jitReviewError(c, err)
	}
	if err := json.Unmarshal(resp, &row); err != nil || row["request_id"] == nil {
		return nil, false, fmt.Errorf("unexpected answer for request %s", requestID)
	}
	return row, true, nil
}

// jitActionsSummary shows what a request asks for: one "type: action, action"
// per authorization detail.
func jitActionsSummary(v interface{}) string {
	// The server sends one RFC 9396 object; a list of them is read too.
	details, ok := v.([]interface{})
	if obj, single := v.(map[string]interface{}); single {
		details, ok = []interface{}{obj}, true
	}
	if !ok || len(details) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(details))
	for _, d := range details {
		obj, ok := d.(map[string]interface{})
		if !ok {
			continue
		}
		typ, _ := obj["type"].(string)
		var actions []string
		if list, ok := obj["actions"].([]interface{}); ok {
			for _, a := range list {
				if s, ok := a.(string); ok {
					actions = append(actions, s)
				}
			}
		}
		if len(actions) > 0 {
			parts = append(parts, typ+": "+strings.Join(actions, ", "))
		} else {
			parts = append(parts, typ)
		}
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, "; ")
}

var approvalsShowCmd = &cobra.Command{
	Use:   "show <request-id>",
	Short: "Show one request that waits for a decision",
	Long: `Show one waiting request in full: the agent, what it asks for, its
justification, the risk assessment and the person that it acts for.

The answer also says whether your decision would be accepted (can_decide).
When it would not, reason and reason_description say why, and the command
names who can decide.

A request that was decided, that was cancelled or that expired no longer
waits. The command then says which of these happened.`,
	Example: `  lumo approvals show "$(lumo approvals list -o json | jq -r '.data[0].request_id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := jitReviewClient()
		if err != nil {
			return err
		}
		id := strings.TrimSpace(args[0])
		row, found, err := fetchWaitingJitRequest(c, id)
		if err != nil {
			return err
		}
		p := getPrinter()
		if !found {
			// A server without the route for one request: read the list.
			resp, err := c.Request("GET", orgAPIPath(c, "/jit/pending"), nil, nil)
			if err != nil {
				return jitReviewError(c, err)
			}
			rows, err := listRows(resp)
			if err != nil {
				return err
			}
			for _, r := range rows {
				if r["request_id"] == id {
					row = r
				}
			}
			if row == nil {
				return withNextStep(&client.APIError{
					StatusCode: 404,
					Code:       "request_not_found",
					Message:    fmt.Sprintf("Request %s does not wait for your review: it was decided, it expired, or you may not review it", id),
					Auth:       c.AuthMethod(),
					BaseURL:    c.Config().BaseURL,
					OrgID:      c.Config().OrgID,
				}, "List the waiting requests with 'lumo approvals list'. The audit log holds decided requests: lumo logs list --search "+id)
			}
		}
		p.PrintResult(map[string]interface{}{"data": row})
		if !p.IsTable() {
			return nil
		}
		if refused, code, sentence := jitCannotDecide(row); refused {
			p.PrintNote("You cannot decide this request. " + sentence + " " + jitDecisionNextStep(code))
		}
		return nil
	},
}

var approvalsApproveCmd = &cobra.Command{
	Use:   "approve <request-id>",
	Short: "Approve a waiting request",
	Long: `Approve a JIT permission request. The agent can then redeem the approval
for a short-lived token for exactly what it asked for.

--ttl shortens or sets the lifetime of that token in seconds. --notes is a
note for other reviewers and for the audit log; the agent never reads it.
--agent-message is a message that the agent may read.

The command first reads the request. When the server says that it would
refuse your decision (can_decide is false), the command sends nothing and
names the reason and who can decide. When the request no longer waits, it
says what happened to it.

` + approvalsWhoNote,
	Example: `  lumo approvals approve "$(lumo approvals list -o json | jq -r '.data[0].request_id')" --notes "Checked with the ticket owner"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body := map[string]interface{}{}
		if cmd.Flags().Changed("ttl") {
			ttl, _ := cmd.Flags().GetInt("ttl")
			if ttl < 1 {
				return fmt.Errorf("--ttl must be a number of seconds greater than zero")
			}
			body["ttl"] = ttl
		}
		if v, _ := cmd.Flags().GetString("notes"); v != "" {
			body["notes"] = v
		}
		if v, _ := cmd.Flags().GetString("agent-message"); v != "" {
			body["agent_message"] = v
		}
		return decideJitRequest(args[0], "approve", body)
	},
}

var approvalsDenyCmd = &cobra.Command{
	Use:   "deny <request-id>",
	Short: "Deny a waiting request",
	Long: `Deny a JIT permission request. The agent gets no token for it.

--reason is kept for other reviewers and for the audit log; the agent never
reads it. --agent-message is a message that the agent may read.

Like approve, the command first reads the request, and it sends nothing
when the server says that it would refuse your decision.

` + approvalsWhoNote,
	Example: `  lumo approvals deny "$(lumo approvals list -o json | jq -r '.data[0].request_id')" --reason "Outside the change window"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body := map[string]interface{}{}
		if v, _ := cmd.Flags().GetString("reason"); v != "" {
			body["reason"] = v
		}
		if v, _ := cmd.Flags().GetString("agent-message"); v != "" {
			body["agent_message"] = v
		}
		return decideJitRequest(args[0], "deny", body)
	},
}

func decideJitRequest(requestID, verb string, body map[string]interface{}) error {
	c, err := jitReviewClient()
	if err != nil {
		return err
	}
	// Ask first whether the server would accept this person's decision. A
	// decision that it has just said it will refuse is not sent: the person
	// gets the reason and the next step in place of a refusal, and the
	// audit log gets no refused attempt. The server checks again when the
	// decision arrives; this read decides nothing.
	requestID = strings.TrimSpace(requestID)
	row, found, err := fetchWaitingJitRequest(c, requestID)
	if err != nil {
		return err
	}
	if found {
		if refused, code, sentence := jitCannotDecide(row); refused {
			return withNextStep(fmt.Errorf("you cannot %s request %s. %s Nothing was sent", verb, requestID, strings.TrimRight(sentence, " ")), jitDecisionNextStep(code))
		}
	}
	// Always a JSON body: the routes read one, and a JSON content type is
	// what the server asks of a caller that writes.
	resp, err := c.Request("POST", orgAPIPath(c, "/jit/"+verb+"/"+pathID(requestID)), nil, body)
	if err != nil {
		return jitReviewError(c, err)
	}
	p := getPrinter()
	if !p.IsTable() {
		p.PrintResult(resp)
		return nil
	}
	var result struct {
		Status     string `json:"status"`
		GrantedTTL int    `json:"granted_ttl"`
	}
	_ = json.Unmarshal(resp, &result)
	done := fmt.Sprintf("Request %s %s", requestID, orDash(result.Status))
	if result.GrantedTTL > 0 {
		done += fmt.Sprintf(" (token lifetime %d s)", result.GrantedTTL)
	}
	p.PrintSuccess(done)
	return nil
}

// pathLast is the last segment of a request path: the id that it named.
func pathLast(path string) string {
	path = strings.TrimRight(path, "/")
	if i := strings.LastIndex(path, "/"); i >= 0 {
		return path[i+1:]
	}
	return path
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// jitReviewClient is the client for the review routes. They accept a
// person's sign-in only, so an API key is not sent there: the server would
// answer 401, and the hint for a rejected key would send the person the
// wrong way.
func jitReviewClient() (*client.Client, error) {
	c, err := getClient()
	if err != nil {
		return nil, err
	}
	if c.AuthMethod() == client.AuthAPIKey {
		return nil, fmt.Errorf("%w for a review: an API key cannot review the requests of agents, because a review is a person's decision.\n  Next: %s",
			config.ErrNotAuthenticated, jitLoginStep(c))
	}
	return c, nil
}

func jitLoginStep(c *client.Client) string {
	return fmt.Sprintf("Sign in as the reviewer with 'lumo login --org %s --scope openid,profile,email,%s' (add admin to the list to keep the other commands). If the sign-in answers invalid_scope, an administrator first allows the scope for the CLI; the error names the portal page.",
		orDefaultOrg(c.Config().OrgID), jitReviewScope)
}

func orDefaultOrg(org string) string {
	if org == "" {
		return "<org>"
	}
	return org
}

// jitReviewError adds the next step to a refusal of a review route. The
// refusal itself is the server's; nothing is decided here.
func jitReviewError(c *client.Client, err error) error {
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	missingScope := false
	for _, s := range apiErr.RequiredScopes() {
		if s == jitReviewScope {
			missingScope = true
		}
	}
	description := strings.ToLower(apiErr.ErrorDescription + " " + apiErr.Message)
	switch {
	case missingScope:
		return withNextStep(err, jitLoginStep(c))
	case apiErr.StatusCode == 401:
		return withNextStep(err, jitLoginStep(c))
	case apiErr.Code == "insufficient_permissions":
		return withNextStep(err, "Your account needs the jit.approve permission in this organization. An administrator adds it to one of your roles (portal: Access management → Roles). Without it you can decide only the requests that wait for your own consent.")
	case strings.Contains(description, "owner of an agent"):
		return withNextStep(err, "Ask another person with the jit.approve permission to decide this request. The owner of an agent never reviews that agent's requests.")
	case apiErr.Code == "request_not_pending":
		// 410: the request exists and no longer waits. `status` names its state.
		happened := "it was decided or it expired"
		switch apiErr.State {
		case "approved":
			happened = "it was approved"
		case "denied":
			happened = "it was denied"
		case "expired":
			happened = "it expired"
		case "used":
			happened = "it was approved, and the agent has used the approval"
		case "revoked":
			happened = "it was revoked"
		}
		return withNextStep(&saidOtherwise{fmt.Sprintf("request %s no longer waits for a decision: %s", pathLast(apiErr.Path), happened), apiErr},
			"List the waiting requests with 'lumo approvals list'. The audit log holds what happened to this one: lumo logs list --search "+pathLast(apiErr.Path))
	case apiErr.Code == "request_not_found":
		return withNextStep(err, "List the waiting requests with 'lumo approvals list'.")
	case apiErr.Code == "task_not_found":
		return withNextStep(err, "Check the task id. The agent gets it from POST /jit/task, and a request in 'lumo approvals list -o json' names it as task_id.")
	}
	return err
}

// ── lumo jit ────────────────────────────────────────────────────────────

var jitCmd = &cobra.Command{
	Use:   "jit",
	Short: "Work with just-in-time (JIT) permissions of agents",
	Long: `Commands for the just-in-time (JIT) permissions of agents.

The requests that wait for a person are under 'lumo approvals'.
'lumo jit task evaluate' checks a running task again.

An agent creates tasks and requests with its own credential
(POST /jit/task, POST /jit/request). The CLI has no command for those calls,
because it never holds an agent's credential.`,
}

var jitTaskCmd = &cobra.Command{
	Use:   "task",
	Short: "Check a running JIT task of an agent",
}

var jitTaskEvaluateCmd = &cobra.Command{
	Use:   "evaluate <task-id>",
	Short: "Run the continuous access evaluation of a task now",
	Long: `Run the continuous access evaluation of one JIT task now
(POST /jit/task/{taskId}/evaluate). The server runs the same check by itself
after every request of the task. When the task breaks a rule, the server
suspends it and revokes its JIT permissions.

Only a person with the jit.approve permission may run it, signed in with a
token that carries the scope jit:approve.`,
	Example: `  lumo jit task evaluate "$(lumo approvals list -o json | jq -r '.data[0].task_id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := jitReviewClient()
		if err != nil {
			return err
		}
		resp, err := c.Request("POST", orgAPIPath(c, "/jit/task/"+pathID(args[0])+"/evaluate"), nil, map[string]interface{}{})
		if err != nil {
			return jitReviewError(c, err)
		}
		getPrinter().PrintResult(resp)
		return nil
	},
}

func init() {
	approvalsApproveCmd.Flags().Int("ttl", 0, "Lifetime of the agent's token for this request, in seconds (default: what the agent asked for, within the server's limits)")
	approvalsApproveCmd.Flags().String("notes", "", "Note for reviewers and the audit log (the agent never reads it)")
	approvalsApproveCmd.Flags().String("agent-message", "", "Message that the agent may read")
	approvalsDenyCmd.Flags().String("reason", "", "Reason for reviewers and the audit log (the agent never reads it)")
	approvalsDenyCmd.Flags().String("agent-message", "", "Message that the agent may read")

	approvalsCmd.AddCommand(approvalsListCmd, approvalsShowCmd, approvalsApproveCmd, approvalsDenyCmd)
	rootCmd.AddCommand(approvalsCmd)

	jitTaskCmd.AddCommand(jitTaskEvaluateCmd)
	jitCmd.AddCommand(jitTaskCmd)
	rootCmd.AddCommand(jitCmd)
}
