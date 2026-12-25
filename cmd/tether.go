package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/lumoauth/cli/internal/client"
	"github.com/spf13/cobra"
)

// `lumo tether`: Lumo Tether for an administrator. Admin API, /tether/*:
// the computers, the rules for coding agents, the enrollment tokens, the
// settings, and the recorded sessions and events.

var tetherCmd = &cobra.Command{
	Use:   "tether",
	Short: "Manage Lumo Tether: computers, rules, enrollment tokens and records",
	Long: `Manage Lumo Tether, which records what coding agents do on the computers of
an organization and can stop an action with a rule.

  mode               whether rules block actions now or only record them
  devices            the enrolled computers: list, show, inventory, approve, revoke
  rules              the rules that allow, deny or ask about actions of coding agents
  enrollment-tokens  the tokens with which a computer enrolls
  settings           device approval and how long records are kept
  sessions, events   what the coding agents did

Every plan records what coding agents do, and you can write rules on every
plan. An organization is in one of two modes. In the mode record, a Deny or
Ask rule records what it would have done and the action runs. In the mode
enforce, a Deny rule blocks the action and an Ask rule holds it for a
person. The mode enforce needs the Pro or Business plan and one device seat
for each enrolled computer. 'lumo tether mode' shows the mode, its reason
and what would change it.

An API key needs the scope admin:tether:read to read and admin:tether:write
to change something.`,
}

// ── Computers ───────────────────────────────────────────────────────────

var tetherDeviceIDRe = regexp.MustCompile(`^tdv_[0-9a-f]{32}$`)

func tetherDeviceID(arg string) (string, error) {
	id := strings.TrimSpace(arg)
	if !tetherDeviceIDRe.MatchString(id) {
		return "", fmt.Errorf("%q is not a device id. A device id is tdv_ followed by 32 hexadecimal characters; 'lumo tether devices list' shows the ids", arg)
	}
	return id, nil
}

func positiveID(arg, what, listCommand string) (string, error) {
	id := strings.TrimSpace(arg)
	if n, err := strconv.ParseInt(id, 10, 64); err != nil || n < 1 {
		return "", fmt.Errorf("%q is not %s id. The id is a number; '%s' shows the ids", arg, what, listCommand)
	}
	return id, nil
}

func addPageFlags(cmd *cobra.Command) {
	cmd.Flags().Int("page", 1, "Page number")
	cmd.Flags().Int("limit", 25, "Rows per page (1 to 100)")
}

func pageQuery(cmd *cobra.Command, q url.Values) {
	if cmd.Flags().Changed("page") {
		page, _ := cmd.Flags().GetInt("page")
		q.Set("page", strconv.Itoa(page))
	}
	if cmd.Flags().Changed("limit") {
		limit, _ := cmd.Flags().GetInt("limit")
		q.Set("limit", strconv.Itoa(limit))
	}
}

// setQuery copies string flags that were given into the query, flag name =
// parameter name.
func setQuery(cmd *cobra.Command, q url.Values, flags ...string) {
	for _, name := range flags {
		if v, _ := cmd.Flags().GetString(name); v != "" {
			q.Set(name, v)
		}
	}
}

var tetherDevicesCmd = &cobra.Command{
	Use:     "devices",
	Aliases: []string{"device", "computers"},
	Short:   "Manage the computers that are enrolled in Lumo Tether",
}

var tetherDevicesListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the enrolled computers",
	Long: `List the computers of the organization, with their state, their health and
the version of the rules that each one runs.

--status pending shows the computers that wait for an administrator's
approval.`,
	Example: `  lumo tether devices list --status pending`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		status, _ := cmd.Flags().GetString("status")
		switch status {
		case "", "all", "active", "pending", "revoked":
		default:
			return fmt.Errorf("--status %s: use all, active, pending or revoked", status)
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		q := url.Values{}
		setQuery(cmd, q, "status", "search")
		pageQuery(cmd, q)
		resp, err := c.Get("/tether/devices", q)
		if err != nil {
			return err
		}
		_, err = printRows(getPrinter(), resp,
			[]string{"Device ID", "Host name", "OS", "Status", "Health", "Assigned to", "Agent", "Last seen"},
			[]string{"id", "hostname", "os", "status", "health", "assigned_to", "agent_version", "last_seen_at"},
			map[string]int{"hostname": 28, "assigned_to": 36})
		return err
	},
}

var tetherDevicesShowCmd = &cobra.Command{
	Use:     "show <device-id>",
	Aliases: []string{"get"},
	Short:   "Show one computer",
	Long: `Show one computer: its system, its state, the people that use it, the coding
tools that were found on it and the version of the rules that it runs.`,
	Example: `  lumo tether devices show "$(lumo tether devices list -o json | jq -r '.data[0].id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id, err := tetherDeviceID(args[0])
		if err != nil {
			return err
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get(fmt.Sprintf("/tether/devices/%s", pathID(id)), nil)
		if err != nil {
			return err
		}
		getPrinter().PrintResult(resp)
		return nil
	},
}

var tetherDevicesApproveCmd = &cobra.Command{
	Use:   "approve <device-id>",
	Short: "Approve a computer that waits for approval",
	Long: `Approve a computer that enrolled while the organization asks for an
administrator's approval. The computer then sends its records at its next
sync.

The server answers 409 when the computer does not wait for approval, or when
the organization may have no more computers. The message then says how many
computers the organization may have and how to get more; 'lumo tether mode'
shows the same numbers.`,
	Example: `  lumo tether devices approve "$(lumo tether devices list --status pending -o json | jq -r '.data[0].id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id, err := tetherDeviceID(args[0])
		if err != nil {
			return err
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Post(fmt.Sprintf("/tether/devices/%s/approve", pathID(id)), nil)
		if err != nil {
			return err
		}
		printChanged(getPrinter(), resp, "Computer "+id+" approved")
		return nil
	},
}

var tetherDevicesRevokeCmd = &cobra.Command{
	Use:   "revoke <device-id>",
	Short: "Revoke a computer",
	Long: `Revoke a computer. The server rejects every later request of that computer,
and another computer can enroll in its place. The records that the computer
sent stay.

A revoked computer does not come back by itself: it must enroll again with an
enrollment token.`,
	Example: `  lumo tether devices revoke "$(lumo tether devices list --search build-mac-07 -o json | jq -r '.data[0].id')" --yes`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id, err := tetherDeviceID(args[0])
		if err != nil {
			return err
		}
		ok, err := confirmAction(cmd, "Revoke computer "+id+"? It must enroll again to come back.", "refusing to revoke a computer")
		if err != nil || !ok {
			return err
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Post(fmt.Sprintf("/tether/devices/%s/revoke", pathID(id)), nil)
		if err != nil {
			return err
		}
		printChanged(getPrinter(), resp, "Computer "+id+" revoked")
		return nil
	},
}

// ── Rules ───────────────────────────────────────────────────────────────

var tetherRulesCmd = &cobra.Command{
	Use:   "rules",
	Short: "Show and replace the rules for coding agents",
	Long: `Show and replace the rules for the actions of coding agents. A rule has one
of three effects: allow, deny, or ask (the action waits until a person
answers).

The first enabled rule that matches an action is used. An action that no
rule matches goes on to the coding tool's own permission check. 'fail' says
what a computer does when it cannot read its rules: open (the action runs)
or closed (the action is stopped).

You can write every rule on every plan. Whether a Deny or Ask rule blocks an
action depends on the mode of the organization; see 'lumo tether mode'.`,
}

var tetherRulesShowCmd = &cobra.Command{
	Use:     "show",
	Aliases: []string{"get"},
	Short:   "Show the rules",
	Long: `Show the rules in their order, with the mode of the rule set and of each
Deny and Ask rule. With -o json the answer is the document that
'lumo tether rules set' takes: save its "data" member to a file, change it,
and send it back.

The mode of the rule set is your own choice: enforce or monitor. Whether a
rule blocks an action also depends on the mode of the organization. When
the organization only records, the table output says so in its last line.`,
	Example: `  lumo tether rules show -o json | jq .data > tether-rules.json`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get("/tether/rules", nil)
		if err != nil {
			return err
		}
		return printTetherRules(c, resp, "")
	},
}

// tetherTrialText says how long a rule set or a rule stays in monitor mode:
// "enforce", "monitor" or "monitor until 2027-01-23".
func tetherTrialText(setOrRule map[string]interface{}) string {
	mode := cell(setOrRule, "mode")
	if until := cell(setOrRule, "monitor_until"); mode == "monitor" && until != "-" {
		return "monitor until " + until
	}
	return mode
}

func printTetherRules(c *client.Client, resp json.RawMessage, done string) error {
	p := getPrinter()
	if !p.IsTable() {
		p.PrintResult(resp)
		return nil
	}
	data, err := dataObject(resp)
	if err != nil {
		return err
	}
	if done != "" {
		p.PrintSuccess(done)
	}
	fmt.Printf("Version: %s\n", cell(data, "version"))
	switch mode := tetherTrialText(data); {
	case mode == "-":
	case strings.HasPrefix(mode, "monitor"):
		fmt.Printf("Mode of the rule set: %s (every rule records what it would have done, and no rule blocks an action)\n", mode)
	default:
		fmt.Printf("Mode of the rule set: %s\n", mode)
	}
	fmt.Printf("When a computer cannot read its rules: %s\n", cell(data, "fail"))
	if seconds := cell(data, "ask_seconds"); seconds != "-" {
		fmt.Printf("An Ask rule waits for a person: %s seconds\n", seconds)
	}
	if msg := cell(data, "message"); msg != "-" {
		fmt.Printf("Message for a stopped action: %s\n", msg)
	}
	list, _ := data["list"].([]interface{})
	rows := make([][]string, 0, len(list))
	blocking := false
	for i, item := range list {
		rule, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		mode := "-"
		if effect := cell(rule, "effect"); effect != "allow" {
			mode = tetherTrialText(rule)
			blocking = blocking || rule["enabled"] != false
		}
		rows = append(rows, []string{
			strconv.Itoa(i + 1),
			cell(rule, "id"),
			truncate(cell(rule, "name"), 36),
			cell(rule, "effect"),
			cell(rule, "enabled"),
			mode,
			truncate(tetherMatchSummary(rule["match"]), 60),
		})
	}
	p.PrintTable([]string{"#", "Rule ID", "Name", "Effect", "Enabled", "Mode", "Matches"}, rows)
	if len(rows) == 0 {
		p.PrintNote("No rule: every action goes on to the coding tool's own permission check, and it is recorded.")
	}
	if blocking {
		if note := tetherRecordNote(c); note != "" {
			p.PrintNote(note)
		}
	}
	return nil
}

// tetherRecordNote is one sentence for a person who reads or saves Deny or
// Ask rules while the organization only records. It is empty in the mode
// enforce, and also when the settings cannot be read: the note is a help,
// and the command that asks for it has already done its work.
func tetherRecordNote(c *client.Client) string {
	if c == nil {
		return ""
	}
	resp, err := c.Get("/tether/settings", nil)
	if err != nil {
		return ""
	}
	data, err := dataObject(resp)
	if err != nil || data["mode"] != "record" {
		return ""
	}
	return fmt.Sprintf("The organization is in the mode record (reason: %s). No rule blocks an action now: a Deny or Ask rule records what it would have done. 'lumo tether mode' says what would change the mode.",
		cell(data, "mode_reason"))
}

// tetherMatchSummary shows the conditions of a rule: "tools: cursor; paths: ~/.ssh/**".
func tetherMatchSummary(v interface{}) string {
	match, ok := v.(map[string]interface{})
	if !ok {
		return "-"
	}
	var parts []string
	for _, member := range []string{"tools", "capabilities", "risks", "commands", "paths", "mcp_servers", "repos"} {
		if s := cell(match, member); s != "-" {
			parts = append(parts, member+": "+s)
		}
	}
	if len(parts) == 0 {
		return "every action"
	}
	return strings.Join(parts, "; ")
}

// The members and values of a rules document that the server knows
// (TetherRuleSet and AdminTetherController::replaceRules of the server).
var (
	tetherSetMembers      = []string{"version", "fail", "message", "mode", "monitor_until", "ask_seconds", "list"}
	tetherRuleMembers     = []string{"id", "name", "effect", "enabled", "severity", "mode", "monitor_until", "approver", "match", "message"}
	tetherMatchMembers    = []string{"tools", "capabilities", "risks", "commands", "paths", "mcp_servers", "repos"}
	tetherApproverMembers = []string{"type", "user_id"}

	tetherFailValues     = []string{"open", "closed"}
	tetherModeValues     = []string{"enforce", "monitor"}
	tetherEffectValues   = []string{"allow", "deny", "ask"}
	tetherSeverityValues = []string{"low", "medium", "high"}
	tetherApproverTypes  = []string{"admins", "user", "self"}
)

// tetherEditDistance counts the single-character changes between two words:
// one inserted, removed or replaced character, or two neighbours swapped.
func tetherEditDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	d := make([][]int, len(ra)+1)
	for i := range d {
		d[i] = make([]int, len(rb)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(ra); i++ {
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(ra)][len(rb)]
}

// tetherTypingMistake returns the known word that word is a typing mistake
// for, or "". A word counts as a mistake when it differs from a known word
// only in upper and lower case, or by one change (two for a word of six or
// more characters). A word that is far from every known word is no mistake
// here: it can be a member that a later server knows.
func tetherTypingMistake(word string, known []string) string {
	lower := strings.ToLower(strings.TrimSpace(word))
	best, bestDistance := "", 3
	for _, k := range known {
		limit := 1
		if len(k) >= 6 {
			limit = 2
		}
		if distance := tetherEditDistance(lower, k); distance <= limit && distance < bestDistance {
			best, bestDistance = k, distance
		}
	}
	return best
}

// tetherKnown reports whether s is one of the known words.
func tetherKnown(known []string, s string) bool {
	for _, word := range known {
		if word == s {
			return true
		}
	}
	return false
}

// tetherRulesCheck collects what the local check of a rules document finds.
type tetherRulesCheck struct {
	path string
	// unknown names the members that this version of the CLI does not know
	// and that are no typing mistake of a known member. They are sent, and
	// the server decides about them.
	unknown []string
}

// members refuses a member of obj that is a typing mistake of a known
// member, and notes the other unknown members.
func (c *tetherRulesCheck) members(where string, obj map[string]interface{}, known []string) error {
	keys := make([]string, 0, len(obj))
	for key := range obj {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if tetherKnown(known, key) {
			continue
		}
		if meant := tetherTypingMistake(key, known); meant != "" {
			return fmt.Errorf("%s: %s has the unknown member %q. Did you mean %q?", c.path, where, key, meant)
		}
		c.unknown = append(c.unknown, where+": "+key)
	}
	return nil
}

// value refuses a text value that is a typing mistake of a known value. Any
// other value is the server's decision.
func (c *tetherRulesCheck) value(where, member string, obj map[string]interface{}, known []string) error {
	text, isText := obj[member].(string)
	if !isText || tetherKnown(known, text) {
		return nil
	}
	if meant := tetherTypingMistake(text, known); meant != "" {
		return fmt.Errorf("%s: %s: %s is %q. Did you mean %q? The values are %s", c.path, where, member, text, meant, strings.Join(known, ", "))
	}
	return nil
}

// tetherRulesDocument reads and checks a rules file before anything is sent.
//
// The check knows the members and the fixed values that the server knows. A
// known one passes. An unknown one that is a typing mistake of a known one
// ("efect", "Deny") is refused here, with the name that was meant. Any other
// unknown member or value is sent as it is, and the server decides: it
// refuses what it does not know and names it. A document that a later
// server prints with a new member therefore still goes back through this
// version of the CLI.
func tetherRulesDocument(path string) (map[string]interface{}, *tetherRulesCheck, error) {
	doc, err := readJSONObject(path)
	if err != nil {
		return nil, nil, err
	}
	// The answer of 'rules show -o json' as it is: take its "data" member.
	if inner, ok := doc["data"].(map[string]interface{}); ok && doc["list"] == nil {
		doc = inner
	}
	if path == "-" {
		// In a message, "-" alone does not say where the document came from.
		path = "stdin"
	}
	check := &tetherRulesCheck{path: path}
	if err := check.members("the rules document", doc, tetherSetMembers); err != nil {
		return nil, nil, err
	}
	list, ok := doc["list"].([]interface{})
	if !ok {
		return nil, nil, fmt.Errorf("%s: \"list\" is missing or not a list. It holds the whole list of rules; send \"list\": [] to remove every rule", path)
	}
	if v, given := doc["version"]; given {
		if n, isNumber := v.(float64); !isNumber || n != float64(int64(n)) {
			return nil, nil, fmt.Errorf("%s: version must be a whole number, as 'lumo tether rules show -o json' prints it", path)
		}
	}
	if err := check.value("the rules document", "fail", doc, tetherFailValues); err != nil {
		return nil, nil, err
	}
	if err := check.value("the rules document", "mode", doc, tetherModeValues); err != nil {
		return nil, nil, err
	}
	for i, item := range list {
		rule, ok := item.(map[string]interface{})
		if !ok {
			return nil, nil, fmt.Errorf("%s: rule %d is not a JSON object", path, i+1)
		}
		where := fmt.Sprintf("rule %d", i+1)
		if name, _ := rule["name"].(string); name != "" {
			where += " (" + truncate(name, 40) + ")"
		}
		if err := check.members(where, rule, tetherRuleMembers); err != nil {
			return nil, nil, err
		}
		for _, fixed := range []struct {
			member string
			values []string
		}{{"effect", tetherEffectValues}, {"mode", tetherModeValues}, {"severity", tetherSeverityValues}} {
			if err := check.value(where, fixed.member, rule, fixed.values); err != nil {
				return nil, nil, err
			}
		}
		if match, ok := rule["match"].(map[string]interface{}); ok {
			if err := check.members(where+", match", match, tetherMatchMembers); err != nil {
				return nil, nil, err
			}
		}
		if approver, ok := rule["approver"].(map[string]interface{}); ok {
			if err := check.members(where+", approver", approver, tetherApproverMembers); err != nil {
				return nil, nil, err
			}
			if err := check.value(where+", approver", "type", approver, tetherApproverTypes); err != nil {
				return nil, nil, err
			}
		}
	}
	return doc, check, nil
}

var tetherRulesSetCmd = &cobra.Command{
	Use:   "set --file <rules.json>",
	Short: "Replace the rules with the rules of a JSON file",
	Long: `Replace the whole set of rules with the document of a JSON file ("-" reads
stdin). The document is what 'lumo tether rules show -o json' prints under
"data", so you can read the rules, change them and send them back:

  {
    "version": 7,
    "fail": "open",
    "message": "Blocked by your organization's Lumo Tether policy.",
    "mode": "enforce",
    "monitor_until": null,
    "ask_seconds": 120,
    "list": [
      {"name": "No SSH keys", "effect": "deny", "enabled": true,
       "match": {"paths": ["~/.ssh/**"]}},
      {"name": "Ask before a destroy", "effect": "ask",
       "match": {"commands": ["terraform destroy*"]}}
    ]
  }

The effect of a rule is allow, deny or ask. "mode" is enforce or monitor: in
monitor mode a rule records what it would have done. "monitor_until" is the
day on which monitor mode ends, and "ask_seconds" is how long an Ask rule
waits for a person.

The server REPLACES the list: a rule that is not in "list" is deleted. Keep
the "id" of a rule that stays, so that its history stays with it. The other
members keep their stored value when you leave them out. When "version" is
in the file and the stored rules changed since you read them, the server
changes nothing and answers 409.

The file is checked before anything is sent. A JSON error and a typing
mistake in the name of a member or in a fixed value are refused here, with
the name that was meant. A member that is not in this version of the CLI
is sent, and the server checks it.

You can save every rule on every plan. While the organization is in the
mode record, a Deny or Ask rule records what it would have done and the
action runs. 'lumo tether mode' shows the mode.`,
	Example: `  lumo tether rules show -o json | jq '.data | .fail = "closed"' | lumo tether rules set --file -`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		path, _ := cmd.Flags().GetString("file")
		if path == "" {
			return fmt.Errorf("--file is required: a JSON file with the rules, or - for stdin")
		}
		doc, check, err := tetherRulesDocument(path)
		if err != nil {
			return err
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Put("/tether/rules", doc)
		if err != nil {
			var apiErr *client.APIError
			switch {
			case !errors.As(err, &apiErr):
			case apiErr.StatusCode == 409:
				return withNextStep(err, "Read the rules again with 'lumo tether rules show -o json', make your change in that document and send it again.")
			case apiErr.StatusCode == 422 && len(check.unknown) > 0:
				return withNextStep(err, fmt.Sprintf("These members are not in this version of the CLI, which sent them as they are: %s. The rules document has %s. A rule has %s. \"match\" has %s.",
					strings.Join(check.unknown, "; "), strings.Join(tetherSetMembers, ", "), strings.Join(tetherRuleMembers, ", "), strings.Join(tetherMatchMembers, ", ")))
			}
			return err
		}
		return printTetherRules(c, resp, "Rules saved")
	},
}

// ── Enrollment tokens ───────────────────────────────────────────────────

var tetherTokensCmd = &cobra.Command{
	Use:     "enrollment-tokens",
	Aliases: []string{"enrollment-token", "tokens"},
	Short:   "Manage the tokens with which computers enroll",
	Long: `Manage enrollment tokens. A computer enrolls with 'lumo-tether enroll' and
such a token; a device management system can install the token on many
computers.`,
}

var tetherTokensListCmd = &cobra.Command{
	Use:     "list",
	Short:   "List the enrollment tokens",
	Long:    "List the enrollment tokens with their state and use. The value of a token is never shown here; only its first characters are.",
	Example: `  lumo tether enrollment-tokens list`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		q := url.Values{}
		pageQuery(cmd, q)
		resp, err := c.Get("/tether/enrollment-tokens", q)
		if err != nil {
			return err
		}
		_, err = printRows(getPrinter(), resp,
			[]string{"ID", "Name", "Prefix", "State", "Used", "Max uses", "Expires", "Last used"},
			[]string{"id", "name", "token_prefix", "state", "used_count", "max_uses", "expires_at", "last_used_at"},
			map[string]int{"name": 32})
		return err
	},
}

var tetherTokensCreateCmd = &cobra.Command{
	Use:   "create --name <name>",
	Short: "Create an enrollment token (its value is shown once)",
	Long: `Create an enrollment token. The answer holds the value of the token. The
server shows it this one time only, so store it at once in your device
management system or secret store. The CLI prints it on stdout and writes it
nowhere else.

--expires-in-days sets how long computers can enroll with it (default 30).
--max-uses limits how many computers can enroll with it.

With a 'lumo login' token the server asks for a recent sign-in: pass an
approved step-up challenge with --mfa-challenge. An API key needs the scope
admin:tether:write.`,
	Example: `  lumo tether enrollment-tokens create --name "Engineering laptops" --expires-in-days 14 --max-uses 50`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		name, _ := cmd.Flags().GetString("name")
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("--name is required, for example --name \"Engineering laptops\"")
		}
		body := map[string]interface{}{"name": name}
		if cmd.Flags().Changed("expires-in-days") {
			days, _ := cmd.Flags().GetInt("expires-in-days")
			if days < 1 {
				return fmt.Errorf("--expires-in-days must be 1 or more")
			}
			body["expires_in_days"] = days
		}
		if cmd.Flags().Changed("max-uses") {
			uses, _ := cmd.Flags().GetInt("max-uses")
			if uses < 1 {
				return fmt.Errorf("--max-uses must be 1 or more; leave it out for no limit")
			}
			body["max_uses"] = uses
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		c = withStepUp(cmd, c)
		resp, err := c.Post("/tether/enrollment-tokens", body)
		if err != nil {
			return err
		}
		p := getPrinter()
		if !p.IsTable() {
			p.PrintResult(resp)
			return nil
		}
		data, err := dataObject(resp)
		if err != nil {
			return err
		}
		token, _ := data["token"].(string)
		if token == "" {
			return fmt.Errorf("the server answered without the value of the token; revoke token %s and create another one", cell(data, "id"))
		}
		p.PrintSuccess(fmt.Sprintf("Enrollment token %s created (id %s)", cell(data, "name"), cell(data, "id")))
		fmt.Println()
		fmt.Println("  " + token)
		fmt.Println()
		fmt.Printf("  Expires:  %s\n", cell(data, "expires_at"))
		fmt.Printf("  Max uses: %s\n", strings.Replace(cell(data, "max_uses"), "-", "no limit", 1))
		fmt.Println("  This value is shown once and cannot be read again. Store it now.")
		fmt.Printf("  A computer enrolls with: lumo-tether enroll --url %s/orgs/%s --token <the value>\n", strings.TrimRight(c.Config().BaseURL, "/"), c.Config().OrgID)
		return nil
	},
}

var tetherTokensRevokeCmd = &cobra.Command{
	Use:   "revoke <token-id>",
	Short: "Revoke an enrollment token",
	Long: `Revoke an enrollment token. No more computers can enroll with it. The
computers that it enrolled stay enrolled; revoke those with
'lumo tether devices revoke'.`,
	Example: `  lumo tether enrollment-tokens revoke "$(lumo tether enrollment-tokens list -o json | jq -r '.data[0].id')" --yes`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id, err := positiveID(args[0], "an enrollment token", "lumo tether enrollment-tokens list")
		if err != nil {
			return err
		}
		ok, err := confirmAction(cmd, "Revoke enrollment token "+id+"?", "refusing to revoke an enrollment token")
		if err != nil || !ok {
			return err
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Post(fmt.Sprintf("/tether/enrollment-tokens/%s/revoke", pathID(id)), nil)
		if err != nil {
			return err
		}
		printChanged(getPrinter(), resp, "Enrollment token "+id+" revoked")
		return nil
	},
}

// ── Settings ────────────────────────────────────────────────────────────

var tetherSettingsCmd = &cobra.Command{
	Use:   "settings",
	Short: "Show the Lumo Tether settings",
}

var tetherSettingsShowCmd = &cobra.Command{
	Use:     "show",
	Aliases: []string{"get"},
	Short:   "Show device approval and how long records are kept",
	Long: `Show the settings of Lumo Tether as the server returns them: whether a new
computer waits for an administrator's approval, and for how many days
records are kept. effective_retention_days is the number that applies after
the plan's limit.

The answer also holds the mode and the device numbers (mode, mode_reason,
device_seats, devices, device_allowance, free_devices). 'lumo tether mode'
explains these in sentences.`,
	Example: `  lumo tether settings show`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get("/tether/settings", nil)
		if err != nil {
			return err
		}
		getPrinter().PrintResult(resp)
		return nil
	},
}

// ── Mode ────────────────────────────────────────────────────────────────

// tetherModeMembers are the members of the settings answer that say whether
// rules block now, and the device numbers behind that.
var tetherModeMembers = []string{"mode", "mode_reason", "device_seats", "devices", "device_allowance", "free_devices"}

var tetherModeCmd = &cobra.Command{
	Use:   "mode",
	Short: "Show whether rules block actions now or only record them",
	Long: `Show the mode of the organization, the reason for it and the device numbers
behind it.

  record   Lumo Tether records what coding agents do. A Deny or Ask rule
           that matches records what it would have done, and the action
           runs.
  enforce  A Deny rule blocks the action, and an Ask rule holds it until a
           person answers.

The mode follows the plan, the device seats and the mode of the rule set,
so this command only shows it. The output says what would change it: the
Pro or Business plan, one device seat for each enrolled computer, or the
end of monitor mode in the rules.

With -o json the answer holds mode, mode_reason (plan, seats or trial; null
with enforce), device_seats, devices, device_allowance (null: no limit) and
free_devices.`,
	Example: `  lumo tether mode`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get("/tether/settings", nil)
		if err != nil {
			return err
		}
		data, err := dataObject(resp)
		if err != nil {
			return err
		}
		if _, known := data["mode"].(string); !known {
			return fmt.Errorf("the server answered without a mode. This server does not report the mode of Lumo Tether; 'lumo tether settings show' prints what it returns")
		}
		p := getPrinter()
		if !p.IsTable() {
			only := map[string]interface{}{}
			for _, member := range tetherModeMembers {
				only[member] = data[member]
			}
			p.PrintResult(map[string]interface{}{"data": only})
			return nil
		}
		for _, line := range tetherModeLines(data) {
			fmt.Println(line)
		}
		return nil
	},
}

// tetherWholeNumber reads a JSON number that is a whole number.
func tetherWholeNumber(v interface{}) (int, bool) {
	n, ok := v.(float64)
	if !ok || n != float64(int64(n)) {
		return 0, false
	}
	return int(n), true
}

// tetherCounted writes a number with its noun: "1 computer", "5 computers".
func tetherCounted(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// tetherModeLines explains the mode members of the settings answer in
// sentences: what the mode means for Deny and Ask rules, why the
// organization is in it, the device numbers, and what would change it.
func tetherModeLines(data map[string]interface{}) []string {
	mode, _ := data["mode"].(string)
	reason, _ := data["mode_reason"].(string)
	seats, haveSeats := tetherWholeNumber(data["device_seats"])
	devices, haveDevices := tetherWholeNumber(data["devices"])
	allowance, limited := tetherWholeNumber(data["device_allowance"])
	free, haveFree := tetherWholeNumber(data["free_devices"])

	lines := []string{"Mode: " + mode}
	switch mode {
	case "record":
		lines = append(lines,
			"  Lumo Tether records what coding agents do. No rule blocks an action now.",
			"  A Deny or Ask rule that matches records what it would have done, and the action runs.")
	case "enforce":
		lines = append(lines,
			"  A Deny rule blocks the action, and an Ask rule holds it until a person answers.",
			"  A rule that is in monitor mode itself still only records.")
	default:
		lines = append(lines, "  This mode is not in this version of the CLI. Update the CLI, or read the Lumo Tether page of the docs.")
	}

	if mode == "record" {
		lines = append(lines, "", "Reason: "+cellValue(reason))
		switch reason {
		case "plan":
			lines = append(lines, "  The plan of the organization records only. Rules block actions on the Pro or Business plan.")
		case "seats":
			switch {
			case haveSeats && seats == 0:
				lines = append(lines, "  The organization holds no device seat. Rules block actions while each enrolled computer has a seat.")
			case haveSeats && haveDevices:
				lines = append(lines, fmt.Sprintf("  The organization holds %s and has %s. Rules block actions while each enrolled computer has a seat.",
					tetherCounted(seats, "device seat", "device seats"), tetherCounted(devices, "enrolled computer", "enrolled computers")))
			default:
				lines = append(lines, "  The organization holds fewer device seats than enrolled computers.")
			}
		case "trial":
			lines = append(lines, "  The rule set is in monitor mode. The plan and the device seats allow rules to block.")
		default:
			lines = append(lines, "  This reason is not in this version of the CLI.")
		}
	}

	lines = append(lines, "", "Computers:")
	if haveDevices {
		lines = append(lines, fmt.Sprintf("  Enrolled now:          %d (active computers, and waiting computers while device approval is on)", devices))
	}
	if haveSeats {
		lines = append(lines, fmt.Sprintf("  Device seats:          %d", seats))
	}
	switch {
	case limited && haveDevices && allowance > devices:
		lines = append(lines, fmt.Sprintf("  Allowed:               %d (%s can enroll)", allowance, tetherCounted(allowance-devices, "more computer", "more computers")))
	case limited && haveDevices:
		lines = append(lines, fmt.Sprintf("  Allowed:               %d (no more computers can enroll)", allowance))
	case limited:
		lines = append(lines, fmt.Sprintf("  Allowed:               %d", allowance))
	default:
		lines = append(lines, "  Allowed:               no limit")
	}
	if haveFree {
		lines = append(lines, fmt.Sprintf("  Recorded at no charge: %d on every plan", free))
	}

	lines = append(lines, "")
	switch {
	case mode == "record" && reason == "plan":
		lines = append(lines, "To make rules block: move the organization to the Pro or Business plan and add one device seat for each enrolled computer, on the Billing page of the portal.")
	case mode == "record" && reason == "seats":
		add := "add device seats"
		if haveSeats && haveDevices && devices > seats {
			add = "add " + tetherCounted(devices-seats, "device seat", "device seats")
		}
		lines = append(lines, fmt.Sprintf("To make rules block: %s on the Billing page of the portal, or revoke computers that are no longer used with 'lumo tether devices revoke'.", add))
	case mode == "record" && reason == "trial":
		lines = append(lines,
			"To make rules block: end monitor mode of the rule set. It also ends by itself on the day in \"monitor_until\", when the rules have one.",
			"  lumo tether rules show -o json | jq '.data | .mode = \"enforce\" | del(.monitor_until)' | lumo tether rules set --file -")
	case mode == "enforce" && limited:
		lines = append(lines, "The mode becomes record when the organization has more enrolled computers than device seats, when it leaves the Pro or Business plan, or when you put the rule set in monitor mode.")
	case mode == "enforce":
		lines = append(lines, "The mode becomes record when you put the rule set in monitor mode.")
	default:
		lines = lines[:len(lines)-1]
	}
	return lines
}

// ── Records ─────────────────────────────────────────────────────────────

var tetherSessionsCmd = &cobra.Command{
	Use:     "sessions",
	Aliases: []string{"session"},
	Short:   "List the recorded sessions of coding agents",
}

var tetherSessionsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the recorded sessions",
	Long: `List the sessions of coding agents, newest first. A session is one run of a
coding tool on one computer.

The column "Would deny" counts the actions of the session that a Deny rule
would have blocked while it only recorded. To see those actions, use
'lumo tether events list --outcome would_block'.

--from and --to are days in the form 2026-12-24 (UTC); --to is included.`,
	Example: `  lumo tether sessions list --tool claude-code --repo github.com/acme/app --from 2026-12-01`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		q := url.Values{}
		setQuery(cmd, q, "person", "computer", "repo", "tool", "from", "to")
		pageQuery(cmd, q)
		resp, err := c.Get("/tether/sessions", q)
		if err != nil {
			return err
		}
		_, err = printRows(getPrinter(), resp,
			[]string{"Session", "Tool", "Person", "Computer", "Repository", "Started", "Events", "Failed", "Would deny"},
			[]string{"id", "tool", "person", "hostname", "repo", "started_at", "event_count", "failed_count", "would_deny_count"},
			map[string]int{"person": 36, "hostname": 22, "repo": 34})
		return err
	},
}

var tetherEventsCmd = &cobra.Command{
	Use:     "events",
	Aliases: []string{"event"},
	Short:   "List the recorded events of coding agents",
}

var tetherEventsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List recorded events, of one session or of the organization",
	Long: `List what coding agents did, newest first: prompts, tool calls, commands,
file changes and the decisions of rules. Without --from the list starts 30
days ago.

--session shows the events of one session ('lumo tether sessions list' shows
the ids). Without it the list covers the organization and takes the filters
below.

--outcome takes one of these values:

  succeeded, failed, denied  how the action ended
  blocked      a rule stopped the action
  would_block  a Deny rule matched while it only recorded; the action ran
  would_ask    an Ask rule matched while it only recorded; nobody was asked
  asked        an Ask rule put the action to a person or to the developer

The column "Decision" says what the rules did with an action: allow, deny,
ask, would_deny or would_ask. With would_deny and would_ask the action was
not stopped. The filter value for the decision would_deny is would_block;
the CLI also takes would_deny and sends would_block. The column "Asked"
says how the question of an Ask rule ended.

The list never holds the content of prompts or files. An answer has at most
--limit rows; --cursor continues after the last row of the previous answer.`,
	Example: `  lumo tether events list --session "$(lumo tether sessions list -o json | jq -r '.data[0].id')"`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		q := url.Values{}
		setQuery(cmd, q, "cursor")
		filters := []string{"person", "computer", "repo", "tool", "kind", "category", "risk", "outcome", "from", "to"}
		session, _ := cmd.Flags().GetString("session")
		outcome, _ := cmd.Flags().GetString("outcome")
		if outcome != "" && !tetherKnown(tetherOutcomes, outcome) {
			if outcome == "would_deny" {
				// The name of the decision; the filter calls it would_block.
				outcome = "would_block"
			} else if meant := tetherTypingMistake(outcome, tetherOutcomes); meant != "" {
				return fmt.Errorf("--outcome %s: did you mean %s? The outcomes are %s", outcome, meant, strings.Join(tetherOutcomes, ", "))
			}
		}

		c, err := getClient()
		if err != nil {
			return err
		}
		var resp json.RawMessage
		if session != "" {
			id, err := positiveID(session, "a session", "lumo tether sessions list")
			if err != nil {
				return err
			}
			for _, name := range append(filters, "limit") {
				if cmd.Flags().Changed(name) {
					return fmt.Errorf("--%s cannot be used with --session: the events of one session take only --cursor", name)
				}
			}
			resp, err = c.Get(fmt.Sprintf("/tether/sessions/%s/events", pathID(id)), q)
			if err != nil {
				return err
			}
		} else {
			setQuery(cmd, q, filters...)
			if outcome != "" {
				q.Set("outcome", outcome)
			}
			if cmd.Flags().Changed("limit") {
				limit, _ := cmd.Flags().GetInt("limit")
				q.Set("limit", strconv.Itoa(limit))
			}
			resp, err = c.Get("/tether/events", q)
			if err != nil {
				var apiErr *client.APIError
				if errors.As(err, &apiErr) && apiErr.StatusCode == 422 && outcome != "" && !tetherKnown(tetherOutcomes, outcome) {
					return withNextStep(err, "The outcomes in this version of the CLI are "+strings.Join(tetherOutcomes, ", ")+".")
				}
				return err
			}
		}
		return printTetherEvents(resp)
	},
}

// tetherOutcomes are the values of the outcome filter that the server knows
// (TetherActivityFilter::OUTCOMES). Another value is sent as it is, so that
// a value of a later server works; the server refuses what it does not know.
var tetherOutcomes = []string{"succeeded", "failed", "denied", "blocked", "would_block", "would_ask", "asked"}

// printTetherEvents prints a list of events. The table shows the decision
// of the rules next to the outcome: an action that a rule would have
// blocked has the decision would_deny and no outcome of its own.
func printTetherEvents(resp json.RawMessage) error {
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
	for i, row := range rows {
		asked := "-"
		if approval, ok := row["approval"].(map[string]interface{}); ok {
			asked = cell(approval, "result")
		}
		table[i] = []string{
			cell(row, "occurred_at"),
			cell(row, "kind"),
			cell(row, "tool"),
			truncate(cell(row, "person"), 36),
			truncate(cell(row, "summary"), 48),
			cell(row, "risk"),
			cell(row, "decision"),
			asked,
			cell(row, "outcome"),
			truncate(cell(row, "rule"), 24),
		}
	}
	p.PrintTable([]string{"Time", "Kind", "Tool", "Person", "Summary", "Risk", "Decision", "Asked", "Outcome", "Rule"}, table)
	printPageInfo(p, resp)
	return nil
}

func init() {
	tetherDevicesListCmd.Flags().String("status", "", "Only computers in this state: all, active, pending, revoked (default all)")
	tetherDevicesListCmd.Flags().String("search", "", "Part of a host name, a device id, a serial number or a person on the computer")
	addPageFlags(tetherDevicesListCmd)
	addYesFlag(tetherDevicesRevokeCmd, "Revoke the computer")
	tetherDevicesCmd.AddCommand(tetherDevicesListCmd, tetherDevicesShowCmd, tetherDevicesApproveCmd, tetherDevicesRevokeCmd)

	tetherRulesSetCmd.Flags().StringP("file", "f", "", "JSON file with the rules document, or - for stdin")
	tetherRulesCmd.AddCommand(tetherRulesShowCmd, tetherRulesSetCmd)

	addPageFlags(tetherTokensListCmd)
	tetherTokensCreateCmd.Flags().String("name", "", "Name of the token, for the list (required)")
	tetherTokensCreateCmd.Flags().Int("expires-in-days", 30, "Days during which computers can enroll with the token")
	tetherTokensCreateCmd.Flags().Int("max-uses", 0, "Most computers that can enroll with the token (default: no limit)")
	addStepUpFlag(tetherTokensCreateCmd)
	addYesFlag(tetherTokensRevokeCmd, "Revoke the token")
	tetherTokensCmd.AddCommand(tetherTokensListCmd, tetherTokensCreateCmd, tetherTokensRevokeCmd)

	tetherSettingsCmd.AddCommand(tetherSettingsShowCmd)

	for _, list := range []*cobra.Command{tetherSessionsListCmd, tetherEventsListCmd} {
		list.Flags().String("person", "", "Part of a name, an email address or an OS account")
		list.Flags().String("computer", "", "Part of a host name, or a device id")
		list.Flags().String("repo", "", "Repository, for example github.com/acme/app")
		list.Flags().String("tool", "", "Coding tool: claude-code, codex, copilot, cursor, windsurf, devin, kiro")
		list.Flags().String("from", "", "First day, for example 2026-12-01")
		list.Flags().String("to", "", "Last day, included")
	}
	addPageFlags(tetherSessionsListCmd)
	tetherSessionsCmd.AddCommand(tetherSessionsListCmd)

	ef := tetherEventsListCmd.Flags()
	ef.String("session", "", "Show the events of this session only")
	ef.String("kind", "", "Kind of event: session.start, session.end, prompt.submit, tool.pre, tool.post, subagent.stop, turn.stop, notice, model.usage")
	ef.String("category", "", "Category: sessions, prompts, shell, shell_output, file_reads, file_edits, mcp, web, skills, subagents, model, other")
	ef.String("risk", "", "Risk of the action: read, write, execute, external, destructive, admin")
	ef.String("outcome", "", "Outcome: succeeded, failed, denied, blocked (a rule stopped the action), would_block and would_ask (a rule matched and only recorded), asked (an Ask rule put the action to a person)")
	ef.String("cursor", "", "Continue after the last row of the previous answer")
	ef.Int("limit", 25, "Rows in one answer (1 to 100)")
	tetherEventsCmd.AddCommand(tetherEventsListCmd)

	tetherCmd.AddCommand(tetherModeCmd, tetherDevicesCmd, tetherRulesCmd, tetherTokensCmd, tetherSettingsCmd, tetherSessionsCmd, tetherEventsCmd)
	rootCmd.AddCommand(tetherCmd)
}
