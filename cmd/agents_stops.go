package cmd

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

// `lumo agents stops` and `lumo agents kill-switch`: what a stop of an agent
// ended and where it holds (the containment report), the rules that stop an
// agent automatically, and the test of the kill switch on a disposable agent.
//
// Routes: GET /agent-stops, GET /agent-stops/{id}, GET|PUT /agent-stops/rules,
// GET|POST /agent-stops/kill-switch-test.

var agentsStopsCmd = &cobra.Command{
	Use:   "stops",
	Short: "See what stopped an agent and whether the stop holds everywhere",
	Long: `Every use of the kill switch, every automatic stop and every deletion of an
agent is a stop. 'lumo agents stops list' shows them, newest first.
'lumo agents stops show' prints the containment report of one stop: what the
stop ended, where it holds already, and until when a token that was alive
can still be accepted by a server that checks tokens by itself.

'lumo agents stops rules' shows and changes the rules that stop an agent
automatically.`,
}

var agentsStopsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the stops of agents, newest first",
	Long: `Lists the stops of agents, newest first: uses of the kill switch, automatic
stops and deletions. --agent shows the stops of one agent. Stops of the
kill-switch test are left out, unless --agent names a test agent.`,
	Example: `  lumo agents stops list --limit 10`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		q := url.Values{}
		if agent, _ := cmd.Flags().GetString("agent"); agent != "" {
			q.Set("agentId", agent)
		}
		if cmd.Flags().Changed("limit") {
			limit, _ := cmd.Flags().GetInt("limit")
			if limit < 1 || limit > 100 {
				return fmt.Errorf("--limit must be between 1 and 100")
			}
			q.Set("limit", strconv.Itoa(limit))
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get("/agent-stops", q)
		if err != nil {
			return err
		}
		p := getPrinter()
		rows, err := printRows(p, resp,
			[]string{"ID", "AGENT", "NAME", "STOPPED", "STATUS", "CAUSE", "RULE", "RESUMED"},
			[]string{"id", "agentId", "agentName", "stoppedAt", "statusAfter", "cause", "rule", "resumedAt"},
			map[string]int{"agentName": 28})
		if err != nil {
			return err
		}
		if p.IsTable() && len(rows) > 0 {
			p.PrintNote("The containment report of a stop: lumo agents stops show " + cell(rows[0], "id"))
		}
		return nil
	},
}

var agentsStopsShowCmd = &cobra.Command{
	Use:   "show <stop-id>",
	Short: "Show the containment report of one stop",
	Long: `Prints the containment report of one stop:

  - what the stop ended: tokens, time-limited access, vault grants, approvals;
  - where the stop holds: LumoAuth itself at once, an MCP server or API once
    it asked LumoAuth after the stop, and otherwise until the last token
    expires;
  - the worst case: the time at which the last token that was alive expires;
  - what LumoAuth admitted for the agent after the stop. This list should be
    empty, and the command exits with status 1 when it is not.

<stop-id> is the ID column of 'lumo agents stops list'.`,
	Example: `  lumo agents stops show "$(lumo agents stops list -o json | jq -r '.data[0].id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id, err := strconv.Atoi(strings.TrimSpace(args[0]))
		if err != nil || id < 1 {
			return fmt.Errorf("%q is not a stop id: pass the number in the ID column of 'lumo agents stops list'", args[0])
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get(fmt.Sprintf("/agent-stops/%d", id), nil)
		if err != nil {
			return err
		}
		report, err := dataObject(resp)
		if err != nil {
			return err
		}
		p := getPrinter()
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
		} else {
			printContainmentReport(report)
		}
		if admitted, _ := report["admitted_after_stop"].([]interface{}); len(admitted) > 0 {
			if len(admitted) == 1 {
				return fmt.Errorf("LumoAuth admitted 1 request of the agent after the stop; the report lists it")
			}
			return fmt.Errorf("LumoAuth admitted %d requests of the agent after the stop; the report lists them", len(admitted))
		}
		return nil
	},
}

func printContainmentReport(report map[string]interface{}) {
	obj := func(key string) map[string]interface{} {
		m, _ := report[key].(map[string]interface{})
		return m
	}
	list := func(key string) []interface{} {
		l, _ := report[key].([]interface{})
		return l
	}
	out := os.Stdout
	stop := obj("stop")
	fmt.Fprintf(out, "Stop %s of agent %s (%s)\n", cell(stop, "id"), cell(stop, "agent_id"), cell(stop, "agent_name"))
	fmt.Fprintf(out, "  Stopped:       %s\n", cell(stop, "stopped_at"))
	fmt.Fprintf(out, "  Status after:  %s\n", cell(stop, "status_after"))
	cause := cell(stop, "cause")
	if rule := cell(stop, "rule_label"); rule != "-" {
		cause += ", rule: " + rule
	}
	if reason := cell(stop, "reason"); reason != "-" {
		cause += " (" + reason + ")"
	}
	fmt.Fprintf(out, "  Cause:         %s\n", cause)
	if by := cell(stop, "stopped_by"); by != "-" {
		fmt.Fprintf(out, "  Stopped by:    %s\n", by)
	}
	if resumed := cell(stop, "resumed_at"); resumed != "-" {
		fmt.Fprintf(out, "  Resumed:       %s\n", resumed)
	}
	if isTest, _ := stop["is_test"].(bool); isTest {
		fmt.Fprintln(out, "  This stop belongs to a kill-switch test.")
	}

	ended := obj("ended")
	fmt.Fprintf(out, "\nEnded by the stop: %s in total\n", cell(ended, "total"))
	fmt.Fprintf(out, "  Tokens: %s   Time-limited access: %s   Vault grants: %s   Approvals: %s\n",
		cell(ended, "tokens"), cell(ended, "jit"), cell(ended, "vault"), cell(ended, "approvals"))

	fmt.Fprintln(out, "\nWhere the stop holds")
	for _, raw := range list("enforcement_points") {
		point, _ := raw.(map[string]interface{})
		line := fmt.Sprintf("  %-12s %-32s %s", cell(point, "type"), truncate(cell(point, "name"), 32), containmentState(point))
		fmt.Fprintln(out, strings.TrimRight(line, " "))
	}

	worst := obj("worst_case")
	fmt.Fprintln(out, "\nWorst case")
	if expiry := cell(worst, "latest_token_expiry"); expiry == "-" {
		fmt.Fprintln(out, "  No token of the agent was alive at the stop.")
	} else if open, _ := worst["still_open"].(bool); open {
		fmt.Fprintf(out, "  A server that checks tokens by itself can accept a token of the agent until %s (%s seconds from now).\n", expiry, cell(worst, "seconds_remaining"))
	} else {
		fmt.Fprintf(out, "  The last token of the agent expired at %s, %s seconds after the stop.\n", expiry, cell(worst, "seconds_after_stop"))
	}

	admitted := list("admitted_after_stop")
	fmt.Fprintf(out, "\nAdmitted by LumoAuth after the stop: %d\n", len(admitted))
	for _, raw := range admitted {
		fmt.Fprintf(out, "  %s\n", compactJSON(raw))
	}
	if reported := list("reported_after_stop"); len(reported) > 0 {
		fmt.Fprintf(out, "Reported by the agent's servers after the stop: %d\n", len(reported))
		for _, raw := range reported {
			fmt.Fprintf(out, "  %s\n", compactJSON(raw))
		}
	}
	if refused := list("refused_after_stop"); len(refused) > 0 {
		fmt.Fprintf(out, "Refused after the stop: %d\n", len(refused))
		for _, raw := range refused {
			entry, _ := raw.(map[string]interface{})
			name := cell(entry, "server_name")
			if name == "-" {
				name = cell(entry, "mcp_server")
			}
			fmt.Fprintf(out, "  %s  %s  %s  %s x%s\n", cell(entry, "time"), cell(entry, "event"), name, cell(entry, "reason"), cell(entry, "count"))
		}
	}
	if waiting := cell(report, "records_waiting"); waiting != "0" && waiting != "-" {
		fmt.Fprintf(out, "Action records that are stored and not yet in the lists above: %s\n", waiting)
	}
	fmt.Fprintf(out, "\nReport of %s\n", cell(report, "generated_at"))
}

// containmentState says in words what the state of an enforcement point means.
func containmentState(point map[string]interface{}) string {
	switch cell(point, "state") {
	case "enforced":
		return "holds (LumoAuth refuses the agent itself)"
	case "confirmed":
		return "holds (asked LumoAuth after the stop, last at " + cell(point, "last_checked_at") + ")"
	case "until_token_expiry":
		return "open until " + cell(point, "token_expires_at") + " (checks tokens by itself)"
	case "not_asked_since":
		return "not confirmed (has not asked LumoAuth since the stop)"
	}
	return cell(point, "state")
}

func compactJSON(v interface{}) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(raw)
}

var agentsStopsRulesCmd = &cobra.Command{
	Use:   "rules",
	Short: "Show and change the rules that stop an agent automatically",
	Long: `A stop rule watches one kind of behaviour of an agent, for example many
refused calls in a row. When an agent crosses the threshold of a rule,
LumoAuth alerts the administrators or suspends the agent, as the rule says.`,
}

var agentsStopsRulesShowCmd = &cobra.Command{
	Use:     "show",
	Short:   "Show the automatic stop rules",
	Long:    `Shows every automatic stop rule: whether it is on, its threshold and time window, what LumoAuth does when an agent crosses it (alert or suspend), and the range that the threshold may take.`,
	Example: `  lumo agents stops rules show`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get("/agent-stops/rules", nil)
		if err != nil {
			return err
		}
		p := getPrinter()
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		rules, err := listRows(resp)
		if err != nil {
			return err
		}
		table := make([][]string, 0, len(rules))
		for _, rule := range rules {
			bounds, _ := rule["bounds"].(map[string]interface{})
			table = append(table, []string{
				cell(rule, "name"), cell(rule, "enabled"), cell(rule, "threshold"),
				cell(rule, "windowSeconds") + " s", cell(rule, "response"),
				cell(bounds, "min") + " to " + cell(bounds, "max"), truncate(cell(rule, "description"), 60),
			})
		}
		p.PrintTable([]string{"RULE", "ON", "THRESHOLD", "WINDOW", "RESPONSE", "RANGE", "WHAT IT WATCHES"}, table)
		return nil
	},
}

var agentsStopsRulesSetCmd = &cobra.Command{
	Use:   "set <rule>",
	Short: "Change one automatic stop rule",
	Long: `Changes one automatic stop rule. Only the values that you pass change.

--threshold is the number at which the rule acts, within the range that
'lumo agents stops rules show' prints. --response is alert (tell the
administrators) or suspend (stop the agent). --enabled=false switches the
rule off.

The command prints the old and the new value of everything that changed. A
change that weakens the rule (off, a higher threshold, or alert in place of
suspend) asks for confirmation on a terminal and needs --yes in a script.`,
	Example: `  lumo agents stops rules set denials_in_a_row --threshold 15 --response suspend`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		name := strings.TrimSpace(args[0])
		f := cmd.Flags()
		change := map[string]interface{}{}
		if f.Changed("threshold") {
			threshold, _ := f.GetInt("threshold")
			if threshold < 1 {
				return fmt.Errorf("--threshold must be a positive number")
			}
			change["threshold"] = threshold
		}
		if f.Changed("response") {
			response, _ := f.GetString("response")
			if response != "alert" && response != "suspend" {
				return fmt.Errorf("--response must be alert or suspend")
			}
			change["response"] = response
		}
		if f.Changed("enabled") {
			enabled, _ := f.GetBool("enabled")
			change["enabled"] = enabled
		}
		if len(change) == 0 {
			return fmt.Errorf("nothing to change: pass --threshold, --response or --enabled")
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		before, err := c.Get("/agent-stops/rules", nil)
		if err != nil {
			return err
		}
		rules, err := listRows(before)
		if err != nil {
			return err
		}
		var current map[string]interface{}
		names := make([]string, 0, len(rules))
		for _, rule := range rules {
			names = append(names, cell(rule, "name"))
			if cell(rule, "name") == name {
				current = rule
			}
		}
		if current == nil {
			sort.Strings(names)
			return fmt.Errorf("unknown rule %q; the rules are: %s", name, strings.Join(names, ", "))
		}
		changes, weaker := stopRuleChanges(current, change)
		if len(changes) == 0 {
			getPrinter().PrintNote("Rule " + name + " already has these values. Nothing was changed.")
			return nil
		}
		if weaker {
			ok, err := confirmAction(cmd,
				fmt.Sprintf("This weakens the stop rule %s (%s). Go on?", name, strings.Join(changes, "; ")),
				"refusing to weaken the stop rule "+name)
			if err != nil || !ok {
				return err
			}
		}
		resp, err := c.Put("/agent-stops/rules", map[string]interface{}{"rules": map[string]interface{}{name: change}})
		if err != nil {
			return err
		}
		p := getPrinter()
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		p.PrintSuccess(fmt.Sprintf("Stop rule %s changed: %s", name, strings.Join(changes, "; ")))
		return nil
	},
}

// stopRuleChanges lists what a change does to a rule, as "name old -> new",
// and says whether the rule becomes weaker: switched off, a higher
// threshold, or alert in place of suspend.
func stopRuleChanges(current, change map[string]interface{}) ([]string, bool) {
	var changes []string
	weaker := false
	if v, ok := change["enabled"].(bool); ok {
		was, _ := current["enabled"].(bool)
		if was != v {
			changes = append(changes, fmt.Sprintf("enabled %s -> %s", cellValue(was), cellValue(v)))
			weaker = weaker || !v
		}
	}
	if v, ok := change["threshold"].(int); ok {
		was, _ := current["threshold"].(float64)
		if int(was) != v {
			changes = append(changes, fmt.Sprintf("threshold %d -> %d", int(was), v))
			weaker = weaker || v > int(was)
		}
	}
	if v, ok := change["response"].(string); ok {
		was, _ := current["response"].(string)
		if was != v {
			changes = append(changes, fmt.Sprintf("response %s -> %s", was, v))
			weaker = weaker || v == "alert"
		}
	}
	return changes, weaker
}

var agentsKillSwitchCmd = &cobra.Command{
	Use:   "kill-switch",
	Short: "Test that stopping an agent works",
}

var agentsKillSwitchTestCmd = &cobra.Command{
	Use:   "test",
	Short: "Test the kill switch on a disposable agent",
	Long: `Runs the test of the kill switch. LumoAuth creates a test agent, issues it
a token, suspends it, checks that the token and the agent are refused, and
deletes the test agent. No real agent is touched.

The command prints each step and exits with status 1 when a step failed.
LumoAuth runs at most one test per organization per minute. --last prints
the result of the last test and runs nothing.`,
	Example: `  lumo agents kill-switch test`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()
		if last, _ := cmd.Flags().GetBool("last"); last {
			resp, err := c.Get("/agent-stops/kill-switch-test", nil)
			if err != nil {
				return err
			}
			if !p.IsTable() {
				p.PrintResult(json.RawMessage(resp))
				return nil
			}
			result, err := dataObject(resp)
			if err != nil {
				return err
			}
			if len(result) == 0 {
				p.PrintNote("No kill-switch test ran yet. Run one: lumo agents kill-switch test")
				return nil
			}
			fmt.Printf("Last test: %s, %s", cell(result, "at"), killSwitchVerdict(result))
			if by := cell(result, "by"); by != "-" {
				fmt.Printf(", run by %s", by)
			}
			fmt.Println()
			return nil
		}
		resp, err := c.Post("/agent-stops/kill-switch-test", map[string]interface{}{})
		if err != nil {
			return err
		}
		result, err := dataObject(resp)
		if err != nil {
			return err
		}
		passed, _ := result["passed"].(bool)
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
		} else {
			steps, _ := result["steps"].([]interface{})
			for _, raw := range steps {
				step, _ := raw.(map[string]interface{})
				mark := "✓"
				if ok, _ := step["ok"].(bool); !ok {
					mark = "✗"
				}
				fmt.Printf("  %s %s", mark, cell(step, "step"))
				if detail := cell(step, "detail"); detail != "-" {
					fmt.Printf(": %s", detail)
				}
				fmt.Println()
			}
			fmt.Printf("Kill switch test %s\n", killSwitchVerdict(result))
			if stopID := cell(result, "stop_id"); stopID != "-" {
				p.PrintNote("The containment report of the test agent: lumo agents stops show " + stopID)
			}
		}
		if !passed {
			return fmt.Errorf("the kill switch test failed: at least one step did not hold")
		}
		return nil
	},
}

func killSwitchVerdict(result map[string]interface{}) string {
	passed, _ := result["passed"].(bool)
	if !passed {
		return "failed"
	}
	if ms := cell(result, "stop_ms"); ms != "-" {
		return "passed (the stop took " + ms + " ms)"
	}
	return "passed"
}

func init() {
	agentsStopsListCmd.Flags().String("agent", "", "Only the stops of this agent (agt_…)")
	agentsStopsListCmd.Flags().Int("limit", 20, "Most stops to list (1 to 100)")

	agentsStopsRulesSetCmd.Flags().Int("threshold", 0, "Number at which the rule acts")
	agentsStopsRulesSetCmd.Flags().String("response", "", "What LumoAuth does when an agent crosses the threshold: alert or suspend")
	agentsStopsRulesSetCmd.Flags().Bool("enabled", true, "Switch the rule on or off (--enabled=false)")
	addYesFlag(agentsStopsRulesSetCmd, "Weaken the rule")

	agentsKillSwitchTestCmd.Flags().Bool("last", false, "Print the result of the last test and run nothing")

	agentsStopsRulesCmd.AddCommand(agentsStopsRulesShowCmd, agentsStopsRulesSetCmd)
	agentsStopsCmd.AddCommand(agentsStopsListCmd, agentsStopsShowCmd, agentsStopsRulesCmd)
	agentsKillSwitchCmd.AddCommand(agentsKillSwitchTestCmd)
	agentsCmd.AddCommand(agentsStopsCmd, agentsKillSwitchCmd)
}
