package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/lumoauth/cli/internal/client"
	"github.com/spf13/cobra"
)

// `lumo limits`: the limit rules for agent actions. Admin API,
// /agent-limits: how often an agent may do an action, and how much the
// amounts of its calls may add up to, per agent, user, task or organization.
//
// A limit protects money and actions. `remove` therefore asks before it
// acts, and `set` on an existing limit prints every changed field with its
// old and its new value and marks each change that weakens the limit.

var limitsCmd = &cobra.Command{
	Use:     "limits",
	Aliases: []string{"limit"},
	Short:   "Manage the limits on how often and how much agents may act",
	Long: `Manage limit rules. A limit rule says how often an agent may do an action
in one window of time, how much the amounts of its calls may add up to, or
both. LumoAuth counts each use that it allows, and it rejects the use that
would go above the ceiling.

  list    the limits of the organization, with what each has counted
  show    one limit
  set     create a limit, or change one when you give its id
  remove  delete a limit

A limit covers the calls that go through LumoAuth: the Ask API,
just-in-time requests and tokens, approval requests, tool calls on a
registered MCP server and the redeem endpoints. LumoAuth cannot count a
call that an agent makes without asking first.

An API key needs the scope admin:agents:read to read and
admin:agents:write to change something.`,
}

var limitIDRe = regexp.MustCompile(`^lim_[0-9a-f]{16}$`)

func limitID(arg string) (string, error) {
	id := strings.TrimSpace(arg)
	if !limitIDRe.MatchString(id) {
		return "", fmt.Errorf("%q is not a limit id. A limit id is lim_ followed by 16 hexadecimal characters; 'lumo limits list' shows the ids", arg)
	}
	return id, nil
}

// The fixed lists of the server (AgentActionLimit::SCOPES, WINDOWS and
// ON_EXCEED, and ActionLimitRules::MAX_COUNT).
var (
	limitScopes   = []string{"agent", "user", "task", "organization"}
	limitWindows  = []string{"minute", "hour", "day", "month", "task"}
	limitOnExceed = []string{"deny", "review"}
)

const limitMaxCount = 1_000_000

var (
	limitAmountRe   = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
	limitCurrencyRe = regexp.MustCompile(`^[A-Z]{3}$`)
)

// limitFields are the fields of a limit rule that a person sets, in the
// order in which a change is printed.
var limitFields = []string{"action", "agent_id", "scope", "window", "max_count", "max_amount", "currency", "on_exceed", "enabled"}

// limitUsed reads a counter of a rule; a rule that counted nothing shows 0.
func limitUsed(rule map[string]interface{}, key string) string {
	if rule[key] == nil {
		return "0"
	}
	return cell(rule, key)
}

// ── Reading ─────────────────────────────────────────────────────────────

var limitsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the limits of the organization",
	Long: `List every limit rule of the organization, oldest first. Each row has the
rule as a sentence and what it has counted in the window that is running
now.

--agent lists only the limits that were written for that agent. A limit
without an agent applies to every agent and is not in that list.`,
	Example: `  lumo limits list`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		q := url.Values{}
		if agent, _ := cmd.Flags().GetString("agent"); agent != "" {
			q.Set("agent_id", agent)
		}
		resp, err := c.Get("/agent-limits", q)
		if err != nil {
			return err
		}
		p := getPrinter()
		if !p.IsTable() {
			p.PrintResult(resp)
			return nil
		}
		rows, err := listRows(resp)
		if err != nil {
			return err
		}
		table := make([][]string, len(rows))
		for i, rule := range rows {
			table[i] = []string{
				cell(rule, "limit_id"),
				truncate(cell(rule, "description"), 64),
				limitAgentText(rule["agent_id"]),
				cell(rule, "on_exceed"),
				cell(rule, "enabled"),
				limitUsedText(rule),
				cell(rule, "window_ends_at"),
			}
		}
		p.PrintTable([]string{"Limit ID", "Rule", "Agent", "On exceed", "Enabled", "Used", "Window ends"}, table)
		switch agent := q.Get("agent_id"); {
		case len(rows) > 0:
		case agent != "":
			p.PrintNote("No limit was written for agent " + agent + " alone. A limit for every agent applies to it too; 'lumo limits list' shows all limits.")
		default:
			p.PrintNote("No limit rule: nothing limits how often or how much an agent may act. 'lumo limits set' creates one.")
		}
		return nil
	},
}

func limitAgentText(v interface{}) string {
	if id, _ := v.(string); id != "" {
		return id
	}
	return "every agent"
}

// limitUsedText says what a rule has counted: "3 of 10; 120.00 of 500.00 USD".
func limitUsedText(rule map[string]interface{}) string {
	var parts []string
	if rule["max_count"] != nil {
		parts = append(parts, fmt.Sprintf("%s of %s", limitUsed(rule, "used_count"), cell(rule, "max_count")))
	}
	if rule["max_amount"] != nil {
		parts = append(parts, fmt.Sprintf("%s of %s %s", limitUsed(rule, "used_amount"), cell(rule, "max_amount"), cell(rule, "currency")))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, "; ")
}

var limitsShowCmd = &cobra.Command{
	Use:     "show <limit-id>",
	Aliases: []string{"get"},
	Short:   "Show one limit",
	Long: `Show one limit rule: the action, the agent, what gets its own counter, the
window, the ceilings, what happens above a ceiling, and what the rule has
counted in the window that is running now. For a rule with several
counters, for example one per user, the numbers show the fullest counter.`,
	Example: `  lumo limits show "$(lumo limits list -o json | jq -r '.data[0].limit_id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id, err := limitID(args[0])
		if err != nil {
			return err
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get(fmt.Sprintf("/agent-limits/%s", pathID(id)), nil)
		if err != nil {
			return err
		}
		p := getPrinter()
		if !p.IsTable() {
			p.PrintResult(resp)
			return nil
		}
		rule, err := dataObject(resp)
		if err != nil {
			return err
		}
		limitPrint(rule)
		return nil
	},
}

// limitPrint prints one limit rule for a person.
func limitPrint(rule map[string]interface{}) {
	line := func(label, text string) { fmt.Printf("  %-18s %s\n", label+":", text) }
	fmt.Printf("Limit %s\n", cell(rule, "limit_id"))
	line("Rule", cell(rule, "description"))
	line("Action", cell(rule, "action"))
	if id, _ := rule["agent_id"].(string); id != "" {
		line("Agent", id)
	} else {
		line("Agent", "every agent of the organization")
	}
	switch scope := cell(rule, "scope"); scope {
	case "agent":
		line("Counted for", "each agent (scope agent)")
	case "user":
		line("Counted for", "each user whom the agent acts for (scope user)")
	case "task":
		line("Counted for", "each just-in-time task (scope task)")
	case "organization":
		line("Counted for", "all agents of the organization together (scope organization)")
	default:
		line("Counted for", scope)
	}
	line("Window", cell(rule, "window"))
	if rule["max_count"] != nil {
		line("Most uses", fmt.Sprintf("%s in one window (%s used now)", cell(rule, "max_count"), limitUsed(rule, "used_count")))
	}
	if rule["max_amount"] != nil {
		line("Most in total", fmt.Sprintf("%s %s in one window (%s used now)", cell(rule, "max_amount"), cell(rule, "currency"), limitUsed(rule, "used_amount")))
	}
	switch onExceed := cell(rule, "on_exceed"); onExceed {
	case "deny":
		line("Above the ceiling", "the use is refused (deny)")
	case "review":
		line("Above the ceiling", "the use goes to a person (review)")
	default:
		line("Above the ceiling", onExceed)
	}
	if rule["enabled"] == false {
		line("Enabled", "no: the rule limits nothing until you enable it")
	} else {
		line("Enabled", "yes")
	}
	if ends := cell(rule, "window_ends_at"); ends != "-" {
		line("Window ends", ends)
	}
}

// ── Writing ─────────────────────────────────────────────────────────────

var limitsSetCmd = &cobra.Command{
	Use:   "set [limit-id]",
	Short: "Create a limit, or change one when you give its id",
	Long: `Create a limit rule, or change one.

Without a limit id the command creates a limit. It needs the action, the
window and at least one ceiling:

  lumo limits set --action payments:refund --max-count 10 --window hour
  lumo limits set --action payments:refund --max-amount 50 --currency USD --window day --on-exceed deny

With a limit id the command changes the fields that you name; the others
keep their value:

  lumo limits set lim_4c9a1e7b2d6f8a03 --max-count 20

  --action      the action, written <resource>:<action>. refunds:* covers
                every action of the resource. * covers every action and
                takes --max-count only
  --mcp-server  with --tool: a tool call on a registered MCP server. The
                two flags build the action mcp:<server id>:<tool>.
                --mcp-server alone builds mcp:<server id>:*, every tool of
                that server. A "." in a tool name is written ":"
  --agent       the agent that the limit is for. Without it the limit
                applies to every agent of the organization
  --scope       what gets its own counter: agent (default), user, task or
                organization
  --window      minute, hour, day, month (by the clock in UTC) or task
  --max-count   the most uses in one window, 1 to 1,000,000
  --max-amount  the most that the amounts may add up to in one window, with
                --currency. A call for such an action must state its amount
  --on-exceed   deny (default): the use above the ceiling is refused.
                review: it goes to a person

A change prints each changed field with its old and its new value. A change
that weakens the limit is marked WEAKER: a higher or removed ceiling, a
shorter window, a rule that is switched off, review in place of deny, or an
action or agent that the rule no longer covers. Such a change asks for
confirmation on a terminal and needs --yes in a script. A change of the
action, the agent, the scope, the window or the currency starts the count
of the rule again.`,
	Example: `  lumo limits set --action payments:refund --max-count 10 --window hour`,
	Args:    cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return limitsCreate(cmd)
		}
		id, err := limitID(args[0])
		if err != nil {
			return withNextStep(err, "To create a limit, name the action with --action and leave the id out.")
		}
		return limitsChange(cmd, id)
	},
}

// limitFixedFlag reads a flag whose values are a fixed list of the server.
func limitFixedFlag(cmd *cobra.Command, name string, allowed []string) (string, bool, error) {
	if !cmd.Flags().Changed(name) {
		return "", false, nil
	}
	value, _ := cmd.Flags().GetString(name)
	if !tetherKnown(allowed, value) {
		return "", false, fmt.Errorf("--%s %s: use %s", name, value, strings.Join(allowed, ", "))
	}
	return value, true, nil
}

// limitMcpAction builds the action of a tool call on a registered MCP
// server for a limit rule: mcp:<server id>:<tool>, or mcp:<server id>:* for
// every tool of the server (McpToolRules::limitAction() of the server).
// The server refuses a "." in an action and compares a "." in a tool name
// like a ":", so a dot in the tool name is written as a colon here.
func limitMcpAction(server, tool string) (string, error) {
	server = strings.TrimSpace(server)
	if server == "" || strings.ContainsAny(server, ":.* \t") {
		return "", fmt.Errorf("--mcp-server %q is not the id of an MCP server. 'lumo mcp servers list -o json' shows it as server_id", server)
	}
	tool = strings.TrimSpace(tool)
	if tool == "" || tool == "*" {
		return "mcp:" + server + ":*", nil
	}
	if strings.ContainsAny(tool, "* \t") {
		return "", fmt.Errorf("--tool %q is not the name of one tool. Leave --tool out to limit every tool of the server", tool)
	}
	tool = strings.Trim(strings.ReplaceAll(tool, ".", ":"), ":")
	if tool == "" {
		return "", fmt.Errorf("--tool is empty. Leave --tool out to limit every tool of the server")
	}
	return "mcp:" + server + ":" + tool, nil
}

// limitBody builds the request body from the flags. current is the stored
// rule for a change, and nil for a new limit. mcpServer is the id of the
// MCP server when the action was built from --mcp-server.
func limitBody(cmd *cobra.Command, current map[string]interface{}) (body map[string]interface{}, mcpServer string, err error) {
	creating := current == nil
	f := cmd.Flags()
	body = map[string]interface{}{}

	if f.Changed("tool") && !f.Changed("mcp-server") {
		return nil, "", fmt.Errorf("--tool needs --mcp-server: the action of a tool call is mcp:<server id>:<tool>")
	}
	if f.Changed("action") && f.Changed("mcp-server") {
		return nil, "", fmt.Errorf("--action cannot be used with --mcp-server: --mcp-server and --tool build the action themselves, as mcp:<server id>:<tool>")
	}
	switch {
	case f.Changed("mcp-server"):
		server, _ := f.GetString("mcp-server")
		tool, _ := f.GetString("tool")
		action, err := limitMcpAction(server, tool)
		if err != nil {
			return nil, "", err
		}
		body["action"] = action
		mcpServer = strings.TrimSpace(server)
	case f.Changed("action"):
		action, _ := f.GetString("action")
		if strings.TrimSpace(action) == "" {
			return nil, "", fmt.Errorf("--action is empty. Name the action that the limit is for, for example --action payments:refund")
		}
		body["action"] = strings.TrimSpace(action)
	}

	everyAgent, _ := f.GetBool("every-agent")
	switch {
	case f.Changed("agent") && everyAgent:
		return nil, "", fmt.Errorf("--agent and --every-agent cannot be used together")
	case f.Changed("agent"):
		agent, _ := f.GetString("agent")
		if strings.TrimSpace(agent) == "" {
			return nil, "", fmt.Errorf("--agent is empty. Give an agent id, or use --every-agent for a limit on every agent")
		}
		body["agent_id"] = strings.TrimSpace(agent)
	case everyAgent:
		body["agent_id"] = nil
	}

	for _, fixed := range []struct {
		flag, field string
		values      []string
	}{{"scope", "scope", limitScopes}, {"window", "window", limitWindows}, {"on-exceed", "on_exceed", limitOnExceed}} {
		value, given, err := limitFixedFlag(cmd, fixed.flag, fixed.values)
		if err != nil {
			return nil, "", err
		}
		if given {
			body[fixed.field] = value
		}
	}

	noCount, _ := f.GetBool("no-max-count")
	noAmount, _ := f.GetBool("no-max-amount")
	if creating && (noCount || noAmount) {
		return nil, "", fmt.Errorf("--no-max-count and --no-max-amount remove a ceiling of a limit that exists. Give the id of that limit first; 'lumo limits list' shows the ids")
	}
	switch {
	case f.Changed("max-count") && noCount:
		return nil, "", fmt.Errorf("--max-count and --no-max-count cannot be used together")
	case f.Changed("max-count"):
		count, _ := f.GetInt("max-count")
		if count < 1 || count > limitMaxCount {
			return nil, "", fmt.Errorf("--max-count must be a whole number from 1 to 1,000,000")
		}
		body["max_count"] = count
	case noCount:
		body["max_count"] = nil
	}

	if f.Changed("currency") {
		currency, _ := f.GetString("currency")
		currency = strings.ToUpper(strings.TrimSpace(currency))
		if !limitCurrencyRe.MatchString(currency) {
			return nil, "", fmt.Errorf("--currency must be an ISO 4217 code of three letters, for example USD")
		}
		body["currency"] = currency
	}
	switch {
	case f.Changed("max-amount") && noAmount:
		return nil, "", fmt.Errorf("--max-amount and --no-max-amount cannot be used together")
	case f.Changed("max-amount"):
		amount, _ := f.GetString("max-amount")
		amount = strings.TrimSpace(amount)
		if !limitAmountRe.MatchString(amount) {
			return nil, "", fmt.Errorf("--max-amount must be a decimal number such as 50 or 50.00: digits only, no sign and no separators")
		}
		// The server takes the amount as text, so that no digit is lost.
		body["max_amount"] = amount
		storedCurrency := ""
		if !creating {
			storedCurrency, _ = current["currency"].(string)
		}
		if body["currency"] == nil && storedCurrency == "" {
			return nil, "", fmt.Errorf("--max-amount needs --currency, for example --max-amount %s --currency USD", amount)
		}
	case noAmount:
		if f.Changed("currency") {
			return nil, "", fmt.Errorf("--currency has no meaning with --no-max-amount")
		}
		body["max_amount"] = nil
	case f.Changed("currency") && creating:
		return nil, "", fmt.Errorf("--currency needs --max-amount, for example --max-amount 50 --currency %s", body["currency"])
	case f.Changed("currency") && current["max_amount"] == nil:
		return nil, "", fmt.Errorf("--currency needs --max-amount: this limit has no ceiling on an amount")
	}

	enable, _ := f.GetBool("enable")
	disable, _ := f.GetBool("disable")
	switch {
	case enable && disable:
		return nil, "", fmt.Errorf("--enable and --disable cannot be used together")
	case enable:
		body["enabled"] = true
	case disable:
		body["enabled"] = false
	}
	return body, mcpServer, nil
}

// limitCheckMcpServer makes sure that a limit for tool calls names an MCP
// server of the organization. The server stores any action, so a mistyped
// id would give a limit that never counts a call. A 404 stops the command.
// Any other failure, for example a key without the scope to read MCP
// servers, is reported and does not stop it.
func limitCheckMcpServer(c *client.Client, serverID string) error {
	if serverID == "" {
		return nil
	}
	_, err := c.Get(fmt.Sprintf("/mcp/servers/%s", pathID(serverID)), nil)
	if err == nil {
		return nil
	}
	var apiErr *client.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == 404 {
		return fmt.Errorf("no MCP server of this organization has the id %s, so a limit for it would never count a call.\n  Next: 'lumo mcp servers list -o json' shows the ids as server_id", serverID)
	}
	fmt.Fprintf(os.Stderr, "Note: the CLI could not check that the MCP server %s exists (%v). The limit is saved as you wrote it.\n", serverID, err)
	return nil
}

func limitsCreate(cmd *cobra.Command) error {
	body, mcpServer, err := limitBody(cmd, nil)
	if err != nil {
		return err
	}
	var missing []string
	if body["action"] == nil {
		missing = append(missing, "--action (or --mcp-server)")
	}
	if body["window"] == nil {
		missing = append(missing, "--window")
	}
	if body["max_count"] == nil && body["max_amount"] == nil {
		missing = append(missing, "a ceiling (--max-count, or --max-amount with --currency)")
	}
	if len(missing) > 0 {
		return fmt.Errorf("a new limit needs %s, for example: lumo limits set --action payments:refund --max-count 10 --window hour\n  To change a limit that exists, give its id first; 'lumo limits list' shows the ids", strings.Join(missing, ", "))
	}
	c, err := getClient()
	if err != nil {
		return err
	}
	if err := limitCheckMcpServer(c, mcpServer); err != nil {
		return err
	}
	resp, err := c.Post("/agent-limits", body)
	if err != nil {
		return err
	}
	rule, err := dataObject(resp)
	if err != nil {
		return err
	}
	p := getPrinter()
	if mcpServer != "" {
		p.PrintNote(fmt.Sprintf("Built the action %s from --mcp-server and --tool.", cell(rule, "action")))
	}
	if !p.IsTable() {
		p.PrintResult(resp)
		return nil
	}
	p.PrintSuccess(fmt.Sprintf("Limit %s created: %s", cell(rule, "limit_id"), cell(rule, "description")))
	limitPrint(rule)
	if rule["agent_id"] == nil {
		p.PrintNote("The limit applies to every agent of the organization, also to agents that you register later.")
	}
	return nil
}

// limitChange is one changed field of a limit rule.
type limitChange struct {
	Field string      `json:"field"`
	Old   interface{} `json:"old"`
	New   interface{} `json:"new"`
	// Weakens says that the change lets agents do more than before.
	Weakens bool   `json:"weakens"`
	Note    string `json:"note,omitempty"`
}

func limitSameValue(a, b interface{}) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return cellValue(a) == cellValue(b)
}

// limitActionCovers reports whether the action of a rule covers another
// action: the same action, * or <resource>:*.
func limitActionCovers(rule, action string) bool {
	rule, action = strings.ToLower(rule), strings.ToLower(action)
	return rule == action || rule == "*" || (strings.HasSuffix(rule, ":*") && strings.HasPrefix(action, strings.TrimSuffix(rule, "*")))
}

var limitWindowOrder = map[string]int{"minute": 1, "hour": 2, "day": 3, "month": 4}

// limitChanges compares a rule before and after a change. It returns every
// changed field, marks the changes that weaken the limit, and says whether
// the count of the rule started again (the server restarts it when the
// action, the agent, the scope, the window or the currency changes).
func limitChanges(before, after map[string]interface{}) (changes []limitChange, restarted bool) {
	text := func(m map[string]interface{}, key string) string { s, _ := m[key].(string); return s }
	sameCurrency := limitSameValue(before["currency"], after["currency"])
	for _, field := range limitFields {
		was, now := before[field], after[field]
		if limitSameValue(was, now) {
			continue
		}
		change := limitChange{Field: field, Old: was, New: now}
		switch field {
		case "action":
			restarted = true
			if !limitActionCovers(text(after, field), text(before, field)) {
				change.Weakens = true
				change.Note = text(before, field) + " is no longer limited by this rule"
			}
		case "agent_id":
			restarted = true
			switch {
			case now == nil:
				change.Note = "the rule now applies to every agent"
			case was == nil:
				change.Weakens = true
				change.Note = "the other agents are no longer limited by this rule"
			default:
				change.Weakens = true
				change.Note = "agent " + cellValue(was) + " is no longer limited by this rule"
			}
		case "scope":
			restarted = true
			switch {
			case text(before, field) == "organization":
				change.Weakens = true
				change.Note = "all agents shared one counter, and now each " + text(after, field) + " has its own"
			case text(after, field) != "organization":
				change.Note = "the uses are counted in another way, so the two limits cannot be compared"
			}
		case "window":
			restarted = true
			a, b := limitWindowOrder[text(before, field)], limitWindowOrder[text(after, field)]
			switch {
			case a == 0 || b == 0:
				// The window of a task is not a time by the clock.
				change.Note = "a task is not a time by the clock, so the two limits cannot be compared"
			case b < a:
				change.Weakens = true
				change.Note = "the same ceiling now applies to a shorter time"
			}
		case "max_count":
			switch {
			case now == nil:
				change.Weakens = true
				change.Note = "the ceiling on the number of uses is removed"
			case was == nil:
			default:
				a, _ := was.(float64)
				b, _ := now.(float64)
				if b > a {
					change.Weakens = true
					change.Note = "more uses are allowed in one window"
				}
			}
		case "max_amount":
			switch {
			case now == nil:
				change.Weakens = true
				change.Note = "the ceiling on the amount is removed"
			case was == nil:
			case !sameCurrency:
				change.Note = "in another currency, so the two amounts cannot be compared"
			default:
				a, okA := new(big.Rat).SetString(cellValue(was))
				b, okB := new(big.Rat).SetString(cellValue(now))
				if okA && okB && b.Cmp(a) > 0 {
					change.Weakens = true
					change.Note = "a higher total is allowed in one window"
				}
			}
		case "currency":
			if was != nil && now != nil {
				restarted = true
				change.Weakens = true
				change.Note = "amounts in " + cellValue(was) + " are no longer counted by this rule"
			}
		case "on_exceed":
			if text(before, field) == "deny" {
				change.Weakens = true
				change.Note = "a use above the ceiling goes to a person and is no longer refused"
			}
		case "enabled":
			if now == false {
				change.Weakens = true
				change.Note = "the rule is switched off and limits nothing"
			}
		}
		changes = append(changes, change)
	}
	return changes, restarted
}

// limitValueText shows a field value in a change line.
func limitValueText(field string, v interface{}) string {
	if v == nil {
		if field == "agent_id" {
			return "every agent"
		}
		return "none"
	}
	return cellValue(v)
}

func limitsChange(cmd *cobra.Command, id string) error {
	c, err := getClient()
	if err != nil {
		return err
	}
	stored, err := c.Get(fmt.Sprintf("/agent-limits/%s", pathID(id)), nil)
	if err != nil {
		return err
	}
	before, err := dataObject(stored)
	if err != nil {
		return err
	}
	body, mcpServer, err := limitBody(cmd, before)
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return fmt.Errorf("name at least one field to change, for example: lumo limits set %s --max-count 20", id)
	}
	p := getPrinter()
	unchanged := true
	for field, value := range body {
		if !limitSameValue(value, before[field]) {
			unchanged = false
		}
	}
	if unchanged {
		// Nothing to send: the stored rule already has every named value.
		if !p.IsTable() {
			p.PrintResult(map[string]interface{}{"data": before, "changes": []limitChange{}, "weakened": false, "count_restarted": false})
			return nil
		}
		p.PrintNote("Limit " + id + " already has these values. Nothing was changed.")
		limitPrint(before)
		return nil
	}
	if err := limitCheckMcpServer(c, mcpServer); err != nil {
		return err
	}
	// A change that lets agents do more is a person's decision: ask on a
	// terminal, and need --yes in a script. The comparison uses the stored
	// rule with the named values put in.
	planned := map[string]interface{}{}
	for field, value := range before {
		planned[field] = value
	}
	for field, value := range body {
		planned[field] = value
	}
	// Through JSON, so that a planned value has the type of a stored one.
	if raw, err := json.Marshal(planned); err == nil {
		planned = map[string]interface{}{}
		_ = json.Unmarshal(raw, &planned)
	}
	plannedChanges, _ := limitChanges(before, planned)
	var weaker []string
	for _, change := range plannedChanges {
		if change.Weakens {
			weaker = append(weaker, fmt.Sprintf("%s %s -> %s (%s)", change.Field, limitValueText(change.Field, change.Old), limitValueText(change.Field, change.New), change.Note))
		}
	}
	if len(weaker) > 0 {
		ok, err := confirmAction(cmd,
			fmt.Sprintf("This change weakens limit %s (%s): %s. Change it?", id, cell(before, "description"), strings.Join(weaker, "; ")),
			fmt.Sprintf("refusing to weaken limit %s (%s)", id, strings.Join(weaker, "; ")))
		if err != nil || !ok {
			return err
		}
	}
	resp, err := c.Patch(fmt.Sprintf("/agent-limits/%s", pathID(id)), body)
	if err != nil {
		return err
	}
	after, err := dataObject(resp)
	if err != nil {
		return err
	}
	changes, restarted := limitChanges(before, after)
	weakened := false
	for _, change := range changes {
		weakened = weakened || change.Weakens
	}
	if changes == nil {
		changes = []limitChange{}
	}
	if mcpServer != "" {
		p.PrintNote(fmt.Sprintf("Built the action %s from --mcp-server and --tool.", cell(after, "action")))
	}
	if !p.IsTable() {
		var answer map[string]interface{}
		if json.Unmarshal(resp, &answer) != nil || answer == nil {
			answer = map[string]interface{}{"data": after}
		}
		answer["changes"] = changes
		answer["weakened"] = weakened
		answer["count_restarted"] = restarted
		p.PrintResult(answer)
	} else {
		if len(changes) == 0 {
			p.PrintNote("Limit " + id + " already has these values. Nothing was changed.")
		} else {
			p.PrintSuccess(fmt.Sprintf("Limit %s changed. It is now: %s", id, cell(after, "description")))
		}
		for _, change := range changes {
			line := fmt.Sprintf("  %-11s %s -> %s", change.Field+":", limitValueText(change.Field, change.Old), limitValueText(change.Field, change.New))
			switch {
			case change.Weakens:
				line += "   WEAKER: " + change.Note
			case change.Note != "":
				line += "   (" + change.Note + ")"
			}
			fmt.Println(line)
		}
	}
	// On stderr in every format, and never left out with --quiet: a person
	// must see that a limit lets agents do more than before.
	if weakened {
		var fields []string
		for _, change := range changes {
			if change.Weakens {
				fields = append(fields, fmt.Sprintf("%s %s -> %s (%s)", change.Field, limitValueText(change.Field, change.Old), limitValueText(change.Field, change.New), change.Note))
			}
		}
		fmt.Fprintf(os.Stderr, "Warning: this change weakens limit %s: %s.\n", id, strings.Join(fields, "; "))
	}
	if restarted {
		fmt.Fprintf(os.Stderr, "Note: the count of limit %s starts again at zero, because its action, agent, scope, window or currency changed.\n", id)
	}
	return nil
}

// limitRemoveQuestion is the question before a limit is deleted. It names
// the limit, so that a person sees which one they are about to delete.
func limitRemoveQuestion(id string, rule map[string]interface{}) string {
	return fmt.Sprintf("Remove limit %s (%q, for %s)? The action %s is then no longer limited by this rule.",
		id, cell(rule, "description"), limitAgentText(rule["agent_id"]), cell(rule, "action"))
}

var limitsRemoveCmd = &cobra.Command{
	Use:     "remove <limit-id>",
	Aliases: []string{"delete", "rm"},
	Short:   "Delete a limit",
	Long: `Delete a limit rule and its counters. From the next decision on, the action
is no longer limited by this rule.

The command reads the limit first and names it in its question. On a
terminal it asks before it deletes. In a script it needs --yes.

To stop a limit for a while and keep it, use
'lumo limits set' with the limit id and --disable.`,
	Example: `  lumo limits remove "$(lumo limits list -o json | jq -r 'first(.data[] | select(.action == "payments:refund")).limit_id')" --yes`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id, err := limitID(args[0])
		if err != nil {
			return err
		}
		const refusal = "refusing to remove a limit"
		if yes, _ := cmd.Flags().GetBool("yes"); !yes && !isInteractive() {
			// Before any request: a script without --yes changes nothing.
			return fmt.Errorf("%s without confirmation; re-run with --yes", refusal)
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		stored, err := c.Get(fmt.Sprintf("/agent-limits/%s", pathID(id)), nil)
		if err != nil {
			return err
		}
		rule, err := dataObject(stored)
		if err != nil {
			return err
		}
		ok, err := confirmAction(cmd, limitRemoveQuestion(id, rule), refusal)
		if err != nil || !ok {
			return err
		}
		resp, err := c.Delete(fmt.Sprintf("/agent-limits/%s", pathID(id)))
		if err != nil {
			return err
		}
		p := getPrinter()
		if !p.IsTable() {
			var answer map[string]interface{}
			if json.Unmarshal(resp, &answer) != nil || answer == nil {
				answer = map[string]interface{}{}
			}
			// The rule as it was, so that a script can log what it removed.
			answer["data"] = rule
			p.PrintResult(answer)
			return nil
		}
		p.PrintSuccess(fmt.Sprintf("Limit %s removed: %s (for %s). The action %s is no longer limited by this rule.",
			id, cell(rule, "description"), limitAgentText(rule["agent_id"]), cell(rule, "action")))
		return nil
	},
}

func init() {
	limitsListCmd.Flags().String("agent", "", "Only the limits that were written for this agent id")

	f := limitsSetCmd.Flags()
	f.String("action", "", "The action that the limit is for, for example payments:refund or payments:*")
	f.String("mcp-server", "", "Id of a registered MCP server: limits tool calls on it, as the action mcp:<server id>:<tool>")
	f.String("tool", "", "With --mcp-server: the one tool that the limit is for (default: every tool of the server)")
	f.String("agent", "", "Agent id that the limit is for (default: every agent of the organization)")
	f.Bool("every-agent", false, "Make a limit that was for one agent apply to every agent")
	f.String("scope", "", "What gets its own counter: agent, user, task, organization (default agent)")
	f.String("window", "", "Time over which the limit counts: minute, hour, day, month, task")
	f.Int("max-count", 0, "Most uses in one window (1 to 1,000,000)")
	f.Bool("no-max-count", false, "Remove the ceiling on the number of uses (the limit keeps its ceiling on the amount)")
	f.String("max-amount", "", "Most that the amounts may add up to in one window, for example 500.00 (needs --currency)")
	f.Bool("no-max-amount", false, "Remove the ceiling on the amount (the limit keeps its ceiling on the number of uses)")
	f.String("currency", "", "ISO 4217 code of --max-amount, for example USD")
	f.String("on-exceed", "", "Above the ceiling: deny (refuse the use) or review (send it to a person); default deny")
	f.Bool("enable", false, "Switch the limit on")
	f.Bool("disable", false, "Switch the limit off and keep it")

	addYesFlag(limitsRemoveCmd, "Remove the limit")
	addYesFlag(limitsSetCmd, "Weaken a limit")

	limitsCmd.AddCommand(limitsListCmd, limitsShowCmd, limitsSetCmd, limitsRemoveCmd)
	rootCmd.AddCommand(limitsCmd)
}
