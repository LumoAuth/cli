package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/lumoauth/cli/internal/client"
	"github.com/lumoauth/cli/internal/output"
	"github.com/spf13/cobra"
)

// `lumo mcp tools`, `lumo mcp servers key` and `lumo mcp grants preset`:
// the tool inventory of an MCP server (which tool definitions an
// administrator approved), the server key with which the MCP server asks
// LumoAuth as itself, and the named rule sets for kinds of tools.
//
// Routes: GET /mcp/servers/{id}/tools, POST …/tools/approve,
// POST …/tools/kind, POST|DELETE …/server-key, PATCH /mcp/servers/{id}.

// envMcpServerKey is where the MCP packages read the server key.
const envMcpServerKey = "LUMOAUTH_MCP_SERVER_KEY"

var toolHashRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// visibleText makes text from a tool definition safe to print. A tool
// definition comes from the MCP server, so it is untrusted: it can hold
// terminal control sequences and characters that a person does not see.
// Each such character is shown as its code point, [U+XXXX], as the portal
// shows it. Line breaks and tabs stay when multiline is true.
func visibleText(s string, multiline bool) (string, bool) {
	var b strings.Builder
	hidden := false
	for _, r := range s {
		switch {
		case (r == '\n' || r == '\t') && multiline:
			b.WriteRune(r)
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r),
			unicode.Is(unicode.Co, r), r >= 0xFE00 && r <= 0xFE0F, r >= 0xE0100 && r <= 0xE01EF, r == unicode.ReplacementChar:
			fmt.Fprintf(&b, "[U+%04X]", r)
			hidden = true
		default:
			b.WriteRune(r)
		}
	}
	return b.String(), hidden
}

func shortHash(v interface{}) string {
	s, _ := v.(string)
	if s == "" {
		return "-"
	}
	if len(s) > 19 {
		return s[:19] + "…"
	}
	return s
}

// mcpToolList is the answer of GET /mcp/servers/{id}/tools.
type mcpToolList struct {
	raw            json.RawMessage
	Tools          []map[string]interface{} `json:"data"`
	PinningMode    string                   `json:"pinning_mode"`
	ReportedAt     string                   `json:"reported_at"`
	WaitingVersion string                   `json:"waiting_version"`
	// ToolPolicyEnabled is nil when the server does not send the member.
	ToolPolicyEnabled *bool `json:"tool_policy_enabled"`
	// Kinds are the kinds of tools as the server knows them, each with the
	// rule that it has on this server now.
	Kinds []struct {
		Kind string `json:"kind"`
		Rule string `json:"rule"`
	} `json:"kinds"`
}

// kindOrder gives the position of each kind: from the answer of the server
// when it sends its kinds, else from the list of the CLI.
func (l *mcpToolList) kindOrder() ([]string, map[string]int) {
	names := make([]string, 0, len(l.Kinds))
	for _, kind := range l.Kinds {
		if kind.Kind != "" {
			names = append(names, kind.Kind)
		}
	}
	if len(names) == 0 {
		names = toolKindNames()
	}
	order := make(map[string]int, len(names))
	for i, name := range names {
		order[name] = i
	}
	return names, order
}

// kindRule is the rule that a kind has on this server now ("" when the
// server did not say).
func (l *mcpToolList) kindRule(kind string) string {
	for _, k := range l.Kinds {
		if k.Kind == kind {
			return k.Rule
		}
	}
	return ""
}

// notGrantable are the tools whose names can never be granted. Such a tool
// cannot be approved, and no rule or grant can allow it.
func (l *mcpToolList) notGrantable() []map[string]interface{} {
	var out []map[string]interface{}
	for _, tool := range l.Tools {
		if grantable, known := tool["grantable"].(bool); (known && !grantable) || tool["effect"] == "not_grantable" {
			out = append(out, tool)
		}
	}
	return out
}

// printNotGrantable says, for each tool that can never be granted, why, in
// the words of the server.
func printNotGrantable(p *output.Printer, tools []map[string]interface{}) {
	for _, tool := range tools {
		name, _ := visibleText(cell(tool, "name"), false)
		message, _ := tool["not_grantable_message"].(string)
		if message == "" {
			message = "Its name can never be granted or checked. Rename the tool in the MCP server."
		}
		message, _ = visibleText(message, false)
		p.PrintNote(fmt.Sprintf("Tool %q cannot be granted or approved. %s", name, message))
	}
}

func (l *mcpToolList) waiting() []map[string]interface{} {
	var out []map[string]interface{}
	for _, tool := range l.Tools {
		if grantable, known := tool["grantable"].(bool); known && !grantable {
			continue
		}
		if h, _ := tool["waiting_hash"].(string); h != "" {
			out = append(out, tool)
		}
	}
	return out
}

func fetchMcpTools(c *client.Client, serverID, state string, definitions bool) (*mcpToolList, error) {
	q := url.Values{}
	if state != "" {
		q.Set("state", state)
	}
	if definitions {
		q.Set("include", "definitions")
	}
	resp, err := c.Get(fmt.Sprintf("/mcp/servers/%s/tools", pathID(serverID)), q)
	if err != nil {
		return nil, err
	}
	list := &mcpToolList{raw: resp}
	if err := json.Unmarshal(resp, list); err != nil {
		return nil, fmt.Errorf("unexpected answer of the tool list: %w", err)
	}
	return list, nil
}

func pinningModeSentence(mode string) string {
	switch mode {
	case "enforce":
		return "A new or changed tool is withheld from callers until an administrator approves it."
	case "record":
		return "New and changed tools stay available; the change is recorded only."
	}
	return ""
}

// printToolDefinition prints one definition as indented JSON, with hidden
// characters made visible.
func printToolDefinition(label string, def interface{}) bool {
	if def == nil {
		return false
	}
	pretty, err := json.MarshalIndent(def, "      ", "  ")
	if err != nil {
		return false
	}
	text, hidden := visibleText(string(pretty), true)
	fmt.Printf("    %s:\n      %s\n", label, text)
	return hidden
}

// changedMembers names the top-level members in which two definitions differ.
func changedMembers(approved, waiting interface{}) []string {
	a, _ := approved.(map[string]interface{})
	w, _ := waiting.(map[string]interface{})
	if a == nil || w == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, side := range []map[string]interface{}{a, w} {
		for key := range side {
			if seen[key] {
				continue
			}
			seen[key] = true
			left, _ := json.Marshal(a[key])
			right, _ := json.Marshal(w[key])
			if string(left) != string(right) {
				name, _ := visibleText(key, false)
				out = append(out, name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// printToolsForReview prints the waiting tools with their full definitions:
// what an administrator reads before an approval.
func printToolsForReview(tools []map[string]interface{}) {
	for _, tool := range tools {
		name, hidden := visibleText(cell(tool, "name"), false)
		fmt.Printf("  %s  (%s, kind %s)  %s\n", name, cell(tool, "state"), cell(tool, "kind"), cell(tool, "waiting_hash"))
		if members := changedMembers(tool["approved_definition"], tool["waiting_definition"]); len(members) > 0 {
			fmt.Printf("    Changed against the approved definition: %s\n", strings.Join(members, ", "))
		}
		if printToolDefinition("Definition that waits", tool["waiting_definition"]) {
			hidden = true
		}
		if hidden {
			fmt.Println("    Hidden characters: this definition holds characters that a person does not see. They are shown as [U+XXXX].")
		}
	}
}

var mcpToolsCmd = &cobra.Command{
	Use:   "tools",
	Short: "Review and approve the tool definitions of an MCP server",
	Long: `An MCP server reports its tools to LumoAuth. LumoAuth keeps the definition
of each tool that an administrator approved (the pin). A tool that is new,
or whose definition changed, waits for an approval.

'lumo mcp tools list' shows the tools and their state. 'lumo mcp tools
approve' approves the definitions that you reviewed. 'lumo mcp tools kind'
sets the kind of a tool, which decides the rule that applies to it.`,
}

var mcpToolsListCmd = &cobra.Command{
	Use:   "list <server-id>",
	Short: "List the tools that an MCP server reported, with their state",
	Long: `Lists the tools that the MCP server reported. Each tool is in one state:

  approved   the definition is the one that an administrator approved
  new        the tool was never approved
  changed    a definition that differs from the approved one waits

--state shows the tools in one state; --state waiting shows new and changed
tools. --definitions adds the approved and the waiting definition of each
tool. Characters that a person does not see are shown as [U+XXXX].

With -o json the answer holds the full hash of each waiting definition
(waiting_hash) and waiting_version, one hash over everything that waits.
'lumo mcp tools approve' takes them.`,
	Example: `  lumo mcp tools list "$(lumo mcp servers list -o json | jq -r '.data[0].server_id')" --state waiting --definitions`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		state, _ := cmd.Flags().GetString("state")
		switch state {
		case "", "approved", "new", "changed", "waiting":
		default:
			return fmt.Errorf("--state must be approved, new, changed or waiting")
		}
		definitions, _ := cmd.Flags().GetBool("definitions")
		c, err := getClient()
		if err != nil {
			return err
		}
		list, err := fetchMcpTools(c, args[0], state, definitions)
		if err != nil {
			return err
		}
		p := getPrinter()
		if !p.IsTable() {
			p.PrintResult(list.raw)
			return nil
		}
		if len(list.Tools) == 0 {
			if list.ReportedAt == "" {
				p.PrintNote("The MCP server has not reported its tools yet. It reports them when it runs with its server key (lumo mcp servers key create " + args[0] + ").")
			} else {
				p.PrintNote("No tool matches.")
			}
			return nil
		}
		table := make([][]string, 0, len(list.Tools))
		for _, tool := range list.Tools {
			name, _ := visibleText(cell(tool, "name"), false)
			table = append(table, []string{name, cell(tool, "state"), cell(tool, "kind"), cell(tool, "effect"), cell(tool, "rule_effect"), cell(tool, "present"), shortHash(tool["approved_hash"]), shortHash(tool["waiting_hash"])})
		}
		p.PrintTable([]string{"TOOL", "STATE", "KIND", "A CALL MEETS", "RULE OF THE KIND", "REPORTED", "APPROVED", "WAITING"}, table)
		if definitions {
			for _, tool := range list.Tools {
				name, hidden := visibleText(cell(tool, "name"), false)
				fmt.Printf("\n  %s\n", name)
				if members := changedMembers(tool["approved_definition"], tool["waiting_definition"]); len(members) > 0 {
					fmt.Printf("    Changed against the approved definition: %s\n", strings.Join(members, ", "))
				}
				a := printToolDefinition("Approved definition", tool["approved_definition"])
				w := printToolDefinition("Definition that waits", tool["waiting_definition"])
				if hidden || a || w {
					fmt.Println("    Hidden characters: this definition holds characters that a person does not see. They are shown as [U+XXXX].")
				}
			}
			fmt.Println()
		}
		if list.ToolPolicyEnabled != nil && !*list.ToolPolicyEnabled {
			p.PrintNote("Per-tool grants are off for this server, so the rules of the kinds are not applied yet. Switch them on: lumo mcp servers update " + args[0] + " --per-tool-grants")
		}
		if sentence := pinningModeSentence(list.PinningMode); sentence != "" {
			p.PrintNote("Mode " + list.PinningMode + ": " + sentence)
		}
		printNotGrantable(p, list.notGrantable())
		if n := len(list.waiting()); n > 0 {
			p.PrintNote(fmt.Sprintf("%s for approval. Review and approve: lumo mcp tools approve %s", definitionsWait(n), args[0]))
		}
		return nil
	},
}

var mcpToolsApproveCmd = &cobra.Command{
	Use:   "approve <server-id>",
	Short: "Approve the tool definitions that you reviewed",
	Long: `Makes a waiting definition the approved one. An approval is always bound
to what you reviewed, so that a definition that the MCP server reports in
the meantime is never approved unseen.

On a terminal, without flags, the command prints every waiting definition
and asks. It then approves exactly the list that it printed.

In a script, name what was reviewed in one of three ways:

  --tool <name>=<hash>     one tool with the hash of its waiting definition
                           (waiting_hash of 'lumo mcp tools list -o json');
                           repeat the flag for more tools
  --reviewed <file>        a tool list that you saved with
                           'lumo mcp tools list <server-id> --state waiting
                           --definitions -o json' and reviewed; the command
                           approves the waiting definitions in the file
  --all --waiting-version <hash>
                           everything that waits, with waiting_version of
                           the list that you reviewed

When the MCP server reported another definition since your review, LumoAuth
approves nothing. The command then shows what waits now. On a terminal it
asks again, and in a script it exits with an error.`,
	Example: `  lumo mcp tools approve "$(lumo mcp servers list -o json | jq -r '.data[0].server_id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		serverID := args[0]
		f := cmd.Flags()
		pairs, _ := f.GetStringArray("tool")
		reviewed, _ := f.GetString("reviewed")
		all, _ := f.GetBool("all")
		version, _ := f.GetString("waiting-version")

		var body map[string]interface{}
		switch {
		case all:
			if len(pairs) > 0 || reviewed != "" {
				return fmt.Errorf("use --all with --waiting-version, or --tool, or --reviewed: not more than one of them")
			}
			if !toolHashRe.MatchString(version) {
				return fmt.Errorf("--all needs --waiting-version: the value waiting_version of the tool list that you reviewed (lumo mcp tools list %s -o json)", serverID)
			}
			body = map[string]interface{}{"all": true, "waiting_version": version}
		case version != "":
			return fmt.Errorf("--waiting-version belongs to --all")
		case len(pairs) > 0 && reviewed != "":
			return fmt.Errorf("use --tool or --reviewed, not both")
		case len(pairs) > 0:
			tools := make([]map[string]string, 0, len(pairs))
			for _, pair := range pairs {
				i := strings.LastIndex(pair, "=")
				if i < 1 || !toolHashRe.MatchString(pair[i+1:]) {
					return fmt.Errorf("--tool %q: write <name>=<hash>, with the hash that 'lumo mcp tools list %s -o json' shows as waiting_hash (sha256: and 64 hexadecimal characters)", pair, serverID)
				}
				tools = append(tools, map[string]string{"name": pair[:i], "hash": pair[i+1:]})
			}
			body = map[string]interface{}{"tools": tools}
		case reviewed != "":
			tools, err := reviewedTools(reviewed)
			if err != nil {
				return err
			}
			body = map[string]interface{}{"tools": tools}
		}

		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()
		if body == nil {
			if !isInteractive() {
				return fmt.Errorf("nothing names what was reviewed: pass --tool <name>=<hash>, --reviewed <file>, or --all with --waiting-version (see 'lumo mcp tools approve --help')")
			}
			return reviewAndApproveTools(c, serverID, "")
		}
		resp, err := c.Post(fmt.Sprintf("/mcp/servers/%s/tools/approve", pathID(serverID)), body)
		if err != nil {
			var apiErr *client.APIError
			if errors.As(err, &apiErr) && apiErr.StatusCode == 409 {
				note := approvalConflictNote(apiErr)
				// No second question for a tool that can never be approved:
				// a new review would end with the same refusal.
				if reason, _ := apiErr.Details["reason"].(string); reason == "not_grantable" {
					return withNextStep(&saidOtherwise{note + " Nothing was approved", apiErr}, notGrantableNextStep(serverID))
				}
				if isInteractive() {
					return reviewAndApproveTools(c, serverID, note)
				}
				return withNextStep(&saidOtherwise{note + " Nothing was approved", apiErr}, "review what waits now: lumo mcp tools list "+serverID+" --state waiting --definitions")
			}
			return err
		}
		printApproved(p, resp)
		return nil
	},
}

// reviewedTools reads a saved tool list and returns the waiting definitions
// in it, each with the hash that the file holds.
func reviewedTools(path string) ([]map[string]string, error) {
	doc, err := readJSONObject(path)
	if err != nil {
		return nil, err
	}
	rows, _ := doc["data"].([]interface{})
	var tools []map[string]string
	for _, raw := range rows {
		row, _ := raw.(map[string]interface{})
		name, _ := row["name"].(string)
		hash, _ := row["waiting_hash"].(string)
		if name == "" || hash == "" {
			continue
		}
		if !toolHashRe.MatchString(hash) {
			return nil, fmt.Errorf("%s: the waiting_hash of tool %q is not a hash", path, name)
		}
		tools = append(tools, map[string]string{"name": name, "hash": hash})
	}
	if len(tools) == 0 {
		return nil, fmt.Errorf("%s holds no waiting definition: save the list with 'lumo mcp tools list <server-id> --state waiting --definitions -o json'", path)
	}
	return tools, nil
}

// approvalConflictNote says why LumoAuth refused an approval.
func approvalConflictNote(e *client.APIError) string {
	reason, _ := e.Details["reason"].(string)
	tool, _ := e.Details["tool"].(string)
	tool, _ = visibleText(tool, false)
	switch reason {
	case "unknown_tool":
		return fmt.Sprintf("The MCP server reports no tool %q.", tool)
	case "definition_changed":
		return fmt.Sprintf("The definition of %q that waits now is not the one that you reviewed.", tool)
	case "inventory_changed":
		return "The definitions that wait now are not the list that you reviewed: the MCP server reported a change."
	case "not_grantable":
		return fmt.Sprintf("Tool %q cannot be approved: its name can never be granted or checked.", tool)
	}
	if e.Message != "" {
		return e.Message
	}
	return "LumoAuth refused the approval."
}

func notGrantableNextStep(serverID string) string {
	return "Rename the tool in the MCP server; 'lumo mcp tools list " + serverID + "' says what is wrong with the name. Approve the other definitions without it: lumo mcp tools approve " + serverID
}

// reviewAndApproveTools prints what waits, asks, and approves exactly the
// list that it printed (by its waiting_version). When the list changed
// between the print and the approval, it prints the new list and asks
// again; it never approves a list that was not on the screen.
func reviewAndApproveTools(c *client.Client, serverID, note string) error {
	p := getPrinter()
	for attempt := 0; attempt < 3; attempt++ {
		if note != "" {
			fmt.Fprintln(os.Stderr, note+" Nothing was approved.")
		}
		list, err := fetchMcpTools(c, serverID, "waiting", true)
		if err != nil {
			return err
		}
		waiting := list.waiting()
		// Tools that can never be approved are named and never offered.
		printNotGrantable(p, list.notGrantable())
		if len(waiting) == 0 {
			p.PrintNote("No definition waits for approval.")
			return nil
		}
		if !toolHashRe.MatchString(list.WaitingVersion) {
			return fmt.Errorf("the tool list carries no waiting_version, so an approval cannot be bound to it")
		}
		fmt.Printf("%s for approval on %s:\n\n", definitionsWait(len(waiting)), serverID)
		printToolsForReview(waiting)
		fmt.Println()
		if !isYes(promptString(fmt.Sprintf("Approve what is shown above (%s)? [y/N]: ", definitionCount(len(waiting))))) {
			fmt.Fprintln(os.Stderr, "Aborted. Nothing was approved.")
			return nil
		}
		resp, err := c.Post(fmt.Sprintf("/mcp/servers/%s/tools/approve", pathID(serverID)),
			map[string]interface{}{"all": true, "waiting_version": list.WaitingVersion})
		if err == nil {
			printApproved(p, resp)
			return nil
		}
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != 409 {
			return err
		}
		note = approvalConflictNote(apiErr)
		if reason, _ := apiErr.Details["reason"].(string); reason == "not_grantable" {
			return withNextStep(&saidOtherwise{note + " Nothing was approved", apiErr}, notGrantableNextStep(serverID))
		}
	}
	return fmt.Errorf("the MCP server changed its tools three times during the review; nothing was approved. Find out why the server reports changing definitions before you approve one")
}

func printApproved(p *output.Printer, resp json.RawMessage) {
	if !p.IsTable() {
		p.PrintResult(resp)
		return
	}
	data, _ := dataObject(resp)
	names, _ := data["approved"].([]interface{})
	shown := make([]string, 0, len(names))
	for _, n := range names {
		name, _ := visibleText(fmt.Sprint(n), false)
		shown = append(shown, name)
	}
	p.PrintSuccess(fmt.Sprintf("Approved %s: %s", definitionCount(len(shown)), strings.Join(shown, ", ")))
}

var mcpToolsKindCmd = &cobra.Command{
	Use:   "kind <server-id> <tool>",
	Short: "Set the kind of a tool, which decides the rule that applies to it",
	Long: `Sets the kind of one tool. The kind decides which rule of the per-tool
grants applies to the tool. The kinds are:

` + toolKindsHelp() + `

By default LumoAuth takes the kind from the name and the definition of the
tool. 'lumo mcp tools list -o json' shows that kind as suggested_kind.

--kind is ` + wordList(toolKindNames(), "or") + `. --kind default
gives the kind back to LumoAuth.

A kind that comes earlier in the list above, or whose rule on this server
lets more calls through, can open the tool to more callers. The command
then asks for confirmation on a terminal and needs --yes in a script.`,
	Example: `  lumo mcp tools kind "$(lumo mcp servers list -o json | jq -r '.data[0].server_id')" send_invoice --kind destructive`,
	Args:    cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		serverID, tool := args[0], args[1]
		kind, _ := cmd.Flags().GetString("kind")
		var value interface{}
		if kind != "default" {
			known := false
			for _, name := range toolKindNames() {
				known = known || name == kind
			}
			if !known {
				return fmt.Errorf("--kind must be %s, or default", wordList(toolKindNames(), "or"))
			}
			value = kind
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		list, err := fetchMcpTools(c, serverID, "", false)
		if err != nil {
			return err
		}
		kinds, order := list.kindOrder()
		var current map[string]interface{}
		for _, row := range list.Tools {
			if name, _ := row["name"].(string); name == tool {
				current = row
			}
		}
		if current == nil {
			return fmt.Errorf("the MCP server reports no tool %q; 'lumo mcp tools list %s' shows the names", tool, serverID)
		}
		was := cell(current, "kind")
		setByAdmin, _ := current["kind_set_by_administrator"].(bool)
		if value == nil && !setByAdmin {
			getPrinter().PrintNote(fmt.Sprintf("No administrator set the kind of %s: it has the kind that LumoAuth gives it (%s). Nothing was changed.", tool, was))
			return nil
		}
		if setByAdmin && kind == was {
			getPrinter().PrintNote(fmt.Sprintf("An administrator already set the kind of %s to %s. Nothing was changed.", tool, was))
			return nil
		}
		// Less strict: the new kind comes earlier in the order of the kinds,
		// or its rule on this server lets more calls through. Giving the
		// kind back to LumoAuth can also lower it: ask then, too. A current
		// kind that the list does not know counts as the strictest.
		wasAt, wasKnown := order[was]
		if !wasKnown {
			wasAt = len(kinds)
		}
		kindAt, kindKnown := order[kind]
		weaker := value == nil || !kindKnown || kindAt < wasAt
		if newRule, oldRule := list.kindRule(kind), list.kindRule(was); value != nil && newRule != "" && oldRule != "" && mcpRuleRank[newRule] < mcpRuleRank[oldRule] {
			weaker = true
		}
		if weaker && kind != was {
			ok, err := confirmAction(cmd,
				fmt.Sprintf("Tool %s on %s counts as %s now. Set its kind to %s? A less strict kind can open the tool to more callers.", tool, serverID, was, kind),
				"refusing to set a less strict kind")
			if err != nil || !ok {
				return err
			}
		}
		resp, err := c.Post(fmt.Sprintf("/mcp/servers/%s/tools/kind", pathID(serverID)), map[string]interface{}{"name": tool, "kind": value})
		if err != nil {
			return err
		}
		switch {
		case value == nil:
			printChanged(getPrinter(), resp, fmt.Sprintf("Tool %s has the kind that LumoAuth gives it again (it counted as %s)", tool, was))
		case kind == was:
			printChanged(getPrinter(), resp, fmt.Sprintf("Tool %s stays %s, also when its definition changes", tool, kind))
		default:
			printChanged(getPrinter(), resp, fmt.Sprintf("Kind of %s: %s -> %s", tool, was, kind))
		}
		return nil
	},
}

// ── server key ─────────────────────────────────────────────────────────

var mcpServersKeyCmd = &cobra.Command{
	Use:   "key",
	Short: "Create or remove the server key of an MCP server",
	Long: `The server key is the credential with which the MCP server asks LumoAuth
as itself: before a tool runs, for per-tool decisions, and to report its
tools. The per-tool grants, the tool approvals and the stop of an agent are
applied by the MCP server, so they work only where the server runs with its
key.

LumoAuth shows the key once and keeps only its public half.`,
}

var mcpServersKeyCreateCmd = &cobra.Command{
	Use:   "create <server-id>",
	Short: "Create the server key of an MCP server, or replace it",
	Long: `Creates the server key of an MCP server and prints it once, as the line to
set where the MCP server runs (` + envMcpServerKey + `). LumoAuth does not
show the key again, and the CLI stores it nowhere.

A key that this command replaces stays valid for 24 hours, so that you can
deploy the new key without a gap.

--public-key registers the public half of an Ed25519 key pair that you
created yourself (the base64url form of its 32 bytes). LumoAuth then
returns no private key.

With a 'lumo login' token the server asks for a recent sign-in: pass an
approved step-up challenge with --mfa-challenge.`,
	Example: `  lumo mcp servers key create "$(lumo mcp servers list -o json | jq -r '.data[0].server_id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body := map[string]interface{}{}
		if publicKey, _ := cmd.Flags().GetString("public-key"); publicKey != "" {
			body["public_key"] = publicKey
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := withStepUp(cmd, c).Post(fmt.Sprintf("/mcp/servers/%s/server-key", pathID(args[0])), body)
		if err != nil {
			return err
		}
		p := getPrinter()
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		data, err := dataObject(resp)
		if err != nil {
			return err
		}
		key, _ := data["server_key"].(string)
		keys, _ := data["keys"].([]interface{})
		if key == "" {
			p.PrintSuccess(fmt.Sprintf("Public key registered for %s (key id %s)", args[0], cell(data, "kid")))
		} else {
			// Everything but the line itself goes to standard error.
			fmt.Fprintf(os.Stderr, "✓ Server key created for %s (key id %s)\n", args[0], cell(data, "kid"))
			printServerKeyOnce(key)
		}
		if len(keys) > 1 {
			p.PrintNote("The key that this one replaces stays valid for 24 hours.")
		}
		return nil
	},
}

func definitionCount(n int) string {
	if n == 1 {
		return "1 definition"
	}
	return fmt.Sprintf("%d definitions", n)
}

func definitionsWait(n int) string {
	if n == 1 {
		return "1 definition waits"
	}
	return fmt.Sprintf("%d definitions wait", n)
}

// printServerKeyOnce prints the line that sets the server key. The key goes
// to standard output and the explanation to standard error, so that a
// redirection captures the line alone.
func printServerKeyOnce(key string) {
	fmt.Fprintln(os.Stderr, "Set this where the MCP server runs. LumoAuth shows the key only now:")
	fmt.Fprintln(os.Stderr)
	fmt.Printf("export %s=%s\n", envMcpServerKey, key)
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "Keep it out of the repository: put it in the secret store of the place where the server runs.")
}

var mcpServersKeyDeleteCmd = &cobra.Command{
	Use:   "delete <server-id>",
	Short: "Remove every server key of an MCP server",
	Long: `Removes every server key of an MCP server. After this the MCP server can no
longer ask LumoAuth as itself. A server that still runs with a removed key
refuses tool calls until you deploy a new key.

To replace a key without a gap, run 'lumo mcp servers key create': the old
key then stays valid for 24 hours.

The command asks for confirmation on a terminal and needs --yes in a script.`,
	Example: `  lumo mcp servers key delete "$(lumo mcp servers list -o json | jq -r '.data[0].server_id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ok, err := confirmAction(cmd,
			fmt.Sprintf("Remove every server key of MCP server %s? A server that runs with one of them then refuses tool calls.", args[0]),
			"refusing to remove the server keys of "+args[0])
		if err != nil || !ok {
			return err
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Delete(fmt.Sprintf("/mcp/servers/%s/server-key", pathID(args[0])))
		if err != nil {
			return err
		}
		printChanged(getPrinter(), resp, "Server keys of "+args[0]+" removed")
		return nil
	},
}

// ── rule presets ───────────────────────────────────────────────────────

var mcpGrantsPresetCmd = &cobra.Command{
	Use:     "preset",
	Aliases: []string{"presets"},
	Short:   "Use the named rule sets for kinds of tools",
	Long: `Every tool of an MCP server is of one kind:

` + toolKindsHelp() + `

Each kind has one rule. Without a preset every kind needs a grant, so
nothing is allowed until somebody grants it. The kinds execute, external
and admin use the rule for write while they have no rule of their own.

A preset is a name for a change of these rules:

` + toolPresetsHelp() + `

A later preset in this list wins over an earlier one for the same kind.

The rules apply where the MCP server asks LumoAuth with its server key and
per-tool grants are on for the server.`,
}

var mcpGrantsPresetListCmd = &cobra.Command{
	Use:     "list <server-id>",
	Short:   "Show the presets and the rule for each kind of tool",
	Long:    `Shows which presets are on for the MCP server, and the rule that applies to each kind of tool.`,
	Example: `  lumo mcp grants preset list "$(lumo mcp servers list -o json | jq -r '.data[0].server_id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get(fmt.Sprintf("/mcp/servers/%s", pathID(args[0])), nil)
		if err != nil {
			return err
		}
		server, err := dataObject(resp)
		if err != nil {
			return err
		}
		p := getPrinter()
		printToolPolicyWarnings(server)
		on := serverToolPresets(server)
		rules := serverToolRules(server)
		if !p.IsTable() {
			presets := make([]map[string]interface{}, 0, len(mcpToolPresets))
			for _, preset := range mcpToolPresets {
				presets = append(presets, map[string]interface{}{"name": preset.Name, "on": on[preset.Name], "rules": preset.Rules, "meaning": preset.Meaning})
			}
			p.PrintResult(map[string]interface{}{
				"server_id": args[0], "tool_policy_enabled": server["tool_policy_enabled"],
				"presets": presets, "rules": rules, "check_in_state": server["check_in_state"],
				"rules_following_write": server["tool_policy_rules_following_write"],
			})
			return nil
		}
		table := make([][]string, 0, len(mcpToolPresets))
		for _, preset := range mcpToolPresets {
			table = append(table, []string{preset.Name, cellValue(on[preset.Name]), preset.Meaning})
		}
		p.PrintTable([]string{"PRESET", "ON", "MEANING"}, table)
		fmt.Println()
		following := kindsFollowingWrite(server)
		for _, kind := range mcpToolKinds {
			sentence := ruleSentence(rules[kind.Name])
			if following[kind.Name] {
				sentence += " (the rule for write)"
			}
			fmt.Printf("  %-12s %s\n", kind.Name+":", sentence)
		}
		if enabled, _ := server["tool_policy_enabled"].(bool); !enabled {
			p.PrintNote("Per-tool grants are off for this server, so these rules are not applied. Switch them on: lumo mcp servers update " + args[0] + " --per-tool-grants")
		} else if note := mcpEnforcementNote(server); note.Problem {
			p.PrintNote(note.Text + " " + note.Fix)
		}
		return nil
	},
}

// changePresets is the shared body of `preset apply` and `preset remove`.
func changePresets(cmd *cobra.Command, serverID string, names []string, add bool) error {
	for _, name := range names {
		if !knownToolPreset(name) {
			return fmt.Errorf("unknown preset %q; the presets are %s", name, wordList(toolPresetNames(), "and"))
		}
	}
	c, err := getClient()
	if err != nil {
		return err
	}
	resp, err := c.Get(fmt.Sprintf("/mcp/servers/%s", pathID(serverID)), nil)
	if err != nil {
		return err
	}
	server, err := dataObject(resp)
	if err != nil {
		return err
	}
	on := serverToolPresets(server)
	before := serverToolRules(server)
	// A server can hold rules that no set of presets stands for. Sending
	// presets replaces them, so say it before anything changes.
	custom := false
	for kind, effect := range rulesOfPresets(on) {
		if before[kind] != effect {
			custom = true
		}
	}
	for _, name := range names {
		on[name] = add
	}
	after := rulesOfPresets(on)
	var changes, opens []string
	for _, kind := range toolKindNames() {
		if before[kind] != after[kind] {
			changes = append(changes, fmt.Sprintf("%s: %s -> %s", kind, before[kind], after[kind]))
			// More callers than before: a kind that was closed or needed a
			// grant or an approval becomes open, or a block is lifted.
			if mcpRuleRank[after[kind]] < mcpRuleRank[before[kind]] {
				opens = append(opens, fmt.Sprintf("%s tools: %s", kind, ruleSentence(after[kind])))
			}
		}
	}
	p := getPrinter()
	if len(changes) == 0 {
		p.PrintNote("The rules of " + serverID + " already are what these presets give. Nothing was changed.")
		return nil
	}
	if len(opens) > 0 || custom {
		question := fmt.Sprintf("Change the tool rules of %s (%s)?", serverID, strings.Join(changes, "; "))
		if len(opens) > 0 {
			question += " This lets more calls through: " + strings.Join(opens, "; ") + "."
		}
		if custom {
			question += " The server has rules that no preset stands for, and this replaces them."
		}
		ok, err := confirmAction(cmd, question, "refusing to loosen the tool rules of "+serverID)
		if err != nil || !ok {
			return err
		}
	}
	list := make([]string, 0, len(on))
	for _, preset := range mcpToolPresets {
		if on[preset.Name] {
			list = append(list, preset.Name)
		}
	}
	patched, err := c.Patch(fmt.Sprintf("/mcp/servers/%s", pathID(serverID)), map[string]interface{}{"tool_policy_presets": list})
	if err != nil {
		return err
	}
	// The rules are stored now, so a warning is about the new rules.
	if changed, err := dataObject(patched); err == nil {
		printToolPolicyWarnings(changed)
	}
	if !p.IsTable() {
		p.PrintResult(json.RawMessage(patched))
		return nil
	}
	p.PrintSuccess(fmt.Sprintf("Tool rules of %s changed: %s", serverID, strings.Join(changes, "; ")))
	if enabled, _ := server["tool_policy_enabled"].(bool); !enabled {
		p.PrintNote("Per-tool grants are off for this server, so the rules are not applied yet. Switch them on: lumo mcp servers update " + serverID + " --per-tool-grants")
	} else if note := mcpEnforcementNote(server); note.Problem {
		p.PrintNote(note.Text + " " + note.Fix)
	}
	return nil
}

var mcpGrantsPresetApplyCmd = &cobra.Command{
	Use:   "apply <server-id> <preset>...",
	Short: "Switch presets on for an MCP server",
	Long: `Switches one or more presets on for an MCP server and keeps the presets
that are on already. The command prints the rule of each kind of tool
before and after.

A preset that lets more calls through, such as read_everyone, asks for
confirmation on a terminal and needs --yes in a script.`,
	Example: `  lumo mcp grants preset apply "$(lumo mcp servers list -o json | jq -r '.data[0].server_id')" writes_ask block_destructive`,
	Args:    cobra.MinimumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return changePresets(cmd, args[0], args[1:], true)
	},
}

var mcpGrantsPresetRemoveCmd = &cobra.Command{
	Use:   "remove <server-id> <preset>...",
	Short: "Switch presets off for an MCP server",
	Long: `Switches one or more presets off for an MCP server. A kind of tool that no
preset covers needs a grant again.

Removing block_destructive, block_admin or writes_ask lets more calls
through, so the command asks for confirmation on a terminal and needs --yes in a script.`,
	Example: `  lumo mcp grants preset remove "$(lumo mcp servers list -o json | jq -r '.data[0].server_id')" read_everyone`,
	Args:    cobra.MinimumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return changePresets(cmd, args[0], args[1:], false)
	},
}

// printToolPolicyWarnings prints the tool_policy_warnings of a server on
// standard error. The server stores a rule although it warns about it, for
// example "ask a person" where nobody can approve a call. The warning is
// therefore printed for every output format, and also with --quiet.
func printToolPolicyWarnings(server map[string]interface{}) {
	warnings, _ := server["tool_policy_warnings"].([]interface{})
	for _, item := range warnings {
		warning, _ := item.(map[string]interface{})
		message, _ := warning["message"].(string)
		if message == "" {
			continue
		}
		var kinds []string
		list, _ := warning["kinds"].([]interface{})
		for _, kind := range list {
			if name, _ := kind.(string); name != "" {
				kinds = append(kinds, name)
			}
		}
		if len(kinds) > 0 {
			message += " Kinds with this rule: " + strings.Join(kinds, ", ") + "."
		}
		fmt.Fprintln(os.Stderr, "Warning: "+message)
	}
}

// ── does the MCP server apply what LumoAuth holds? ─────────────────────

type enforcementNote struct {
	// Problem is true when a protection is switched on in LumoAuth and the
	// MCP server is not known to apply it.
	Problem bool
	// Unknown is true when the CLI cannot tell.
	Unknown bool
	Text    string
	Fix     string
}

// mcpEnforcementNote says whether the per-tool grants and tool approvals
// of a registered server are applied. They are applied by the MCP server,
// when it asks LumoAuth with its server key. A server that never asked
// applies none of them, whatever is switched on in LumoAuth.
func mcpEnforcementNote(server map[string]interface{}) enforcementNote {
	id := cell(server, "server_id")
	state, _ := server["check_in_state"].(string)
	grants, _ := server["tool_policy_enabled"].(bool)
	pinning, _ := server["tool_pinning_mode"].(string)
	var protections []string
	if grants {
		protections = append(protections, "per-tool grants")
	}
	if pinning == "enforce" {
		protections = append(protections, "tool approvals")
	}
	protections = append(protections, "the stop of an agent")
	what := strings.Join(protections[:len(protections)-1], ", ")
	if what != "" {
		what += " and "
	}
	what += protections[len(protections)-1]
	// A LumoAuth MCP package refuses tool calls when it has no key. Any
	// other server runs them, so the note cannot promise either.
	const open = "Unless the server runs a LumoAuth MCP package of version 2.1.0 or later, which refuses tool calls without the key, every tool runs for every caller with a valid token."
	keyFix := fmt.Sprintf("Create the key and set it where the server runs: lumo mcp servers key create %s", id)
	switch state {
	case "recent":
		return enforcementNote{Text: fmt.Sprintf("The MCP server asked LumoAuth with its server key at %s, so it applies %s.", cell(server, "runtime_seen_at"), what)}
	case "stale":
		return enforcementNote{Problem: true, Text: fmt.Sprintf("The MCP server last asked LumoAuth at %s, more than a day ago. Whether it still applies %s is not known.", cell(server, "runtime_seen_at"), what),
			Fix: "Check that the server runs with " + envMcpServerKey + " and can reach LumoAuth."}
	case "never":
		return enforcementNote{Problem: true, Text: fmt.Sprintf("Not enforced yet: the MCP server has a server key, and it has never asked LumoAuth with it. Nothing shows that the server applies %s. %s", what, open),
			Fix: "Set " + envMcpServerKey + " where the server runs. If the key is lost, create a new one: lumo mcp servers key create " + id}
	case "no_key":
		authorizers, _ := server["tool_authorizer_client_ids"].([]interface{})
		if len(authorizers) > 0 {
			return enforcementNote{Problem: true, Unknown: true, Text: "The MCP server has no server key. It can ask about tools with its own OAuth client, and LumoAuth cannot tell whether it does. The tool approvals and the stop of an agent need the server key.", Fix: keyFix}
		}
		return enforcementNote{Problem: true, Text: fmt.Sprintf("Not enforced yet: the MCP server has no server key, so it cannot ask LumoAuth about %s. %s", what, open), Fix: keyFix}
	}
	return enforcementNote{}
}

func init() {
	mcpToolsListCmd.Flags().String("state", "", "Only tools in this state: approved, new, changed or waiting (new or changed)")
	mcpToolsListCmd.Flags().Bool("definitions", false, "Add the approved and the waiting definition of each tool")

	mcpToolsApproveCmd.Flags().StringArray("tool", nil, "Tool and the hash of the definition that you reviewed, as <name>=<hash>; repeat for more tools")
	mcpToolsApproveCmd.Flags().String("reviewed", "", "Tool list that you saved with -o json and reviewed ('-' reads standard input)")
	mcpToolsApproveCmd.Flags().Bool("all", false, "Approve everything that waits; needs --waiting-version")
	mcpToolsApproveCmd.Flags().String("waiting-version", "", "With --all: waiting_version of the tool list that you reviewed")

	mcpToolsKindCmd.Flags().String("kind", "", strings.Join(toolKindNames(), ", ")+", or default (the kind that LumoAuth gives the tool)")
	addYesFlag(mcpToolsKindCmd, "Set a less strict kind")

	mcpServersKeyCreateCmd.Flags().String("public-key", "", "Register this Ed25519 public key (base64url of its 32 bytes) in place of a key that LumoAuth creates")
	addStepUpFlag(mcpServersKeyCreateCmd)
	addYesFlag(mcpServersKeyDeleteCmd, "Remove the server keys")

	addYesFlag(mcpGrantsPresetApplyCmd, "Loosen the rules")
	addYesFlag(mcpGrantsPresetRemoveCmd, "Loosen the rules")

	mcpToolsCmd.AddCommand(mcpToolsListCmd, mcpToolsApproveCmd, mcpToolsKindCmd)
	mcpCmd.AddCommand(mcpToolsCmd)
	mcpServersKeyCmd.AddCommand(mcpServersKeyCreateCmd, mcpServersKeyDeleteCmd)
	mcpServersCmd.AddCommand(mcpServersKeyCmd)
	mcpGrantsPresetCmd.AddCommand(mcpGrantsPresetListCmd, mcpGrantsPresetApplyCmd, mcpGrantsPresetRemoveCmd)
	mcpGrantsCmd.AddCommand(mcpGrantsPresetCmd)
}
