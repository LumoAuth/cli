package cmd

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/lumoauth/cli/internal/client"
	"github.com/spf13/cobra"
)

// `lumo agents budget`: the budget of an agent, the `budgetPolicy` member of
// the agent resource (GET / PATCH /agents/{agentId}).
//
// The server REPLACES the whole policy on an update. `set` therefore reads
// the stored policy, puts the given flags into it and sends the whole
// policy, unless --replace asks for the flags alone.

type budgetKey struct {
	key  string
	cost bool   // an amount in USD (a number), otherwise a count (an integer)
	kind string // what the server does with the key
	help string
}

const (
	budgetEnforced = "enforced"
	budgetRuntime  = "for the agent's code"
	budgetGateway  = "AI gateway key"
)

// budgetKeys is AgentBudgetPolicy::knownKeys() of the server, one flag each.
var budgetKeys = []budgetKey{
	{"max_api_calls_per_hour", false, budgetEnforced, "Most API calls in one hour"},
	{"max_api_calls_per_day", false, budgetEnforced, "Most API calls in one day"},
	{"max_tokens_per_hour", false, budgetEnforced, "Most model tokens in one hour"},
	{"max_tokens_per_day", false, budgetEnforced, "Most model tokens in one day"},
	{"max_cost_per_day_usd", true, budgetEnforced, "Most cost in one day, in USD"},
	{"max_cost_per_month_usd", true, budgetEnforced, "Most cost in one month, in USD"},
	{"hard_limit", true, budgetEnforced, "Most cost in one day, in USD (older name, still enforced)"},
	{"max_steps", false, budgetRuntime, "Most steps of one run; stored for the agent's own code, LumoAuth does not enforce it"},
	{"timeout_seconds", false, budgetRuntime, "Longest run in seconds; stored for the agent's own code, LumoAuth does not enforce it"},
	{"max_cost_usd", true, budgetGateway, "Copied to an AI gateway key only; LumoAuth does not enforce it"},
	{"monthly_usd", true, budgetGateway, "Copied to an AI gateway key only; LumoAuth does not enforce it"},
	{"max_budget", true, budgetGateway, "Copied to an AI gateway key only; LumoAuth does not enforce it"},
}

func budgetFlagName(key string) string { return strings.ReplaceAll(key, "_", "-") }

func findBudgetKey(name string) (budgetKey, bool) {
	name = strings.ReplaceAll(strings.TrimSpace(name), "-", "_")
	for _, k := range budgetKeys {
		if k.key == name {
			return k, true
		}
	}
	return budgetKey{}, false
}

var agentsBudgetCmd = &cobra.Command{
	Use:   "budget",
	Short: "Show and set the budget of an agent",
	Long: `Show, set and remove the budget of an agent: limits on API calls, model
tokens and cost.

LumoAuth enforces the call, token and cost limits per hour, day or month. An
agent over a limit gets no new token and its API calls are refused until the
period ends. max_steps and timeout_seconds are only stored: the agent reads
them from UserInfo and its own code must respect them.

A new or a higher limit needs the Agent budgets feature of the plan.
Lowering and removing limits work on every plan.`,
}

// readBudget reads the agent's stored budget policy.
func readBudget(c *client.Client, agentID string) (map[string]interface{}, error) {
	resp, err := c.Get(fmt.Sprintf("/agents/%s", pathID(agentID)), nil)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Data struct {
			BudgetPolicy json.RawMessage `json:"budgetPolicy"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp, &parsed); err != nil {
		return nil, fmt.Errorf("unexpected agent answer: %w", err)
	}
	return decodeBudget(parsed.Data.BudgetPolicy), nil
}

// decodeBudget reads a budgetPolicy member. An agent without a budget has
// null, {} or [] there; all three are the empty policy, never a nil map.
func decodeBudget(raw json.RawMessage) map[string]interface{} {
	var policy map[string]interface{}
	if err := json.Unmarshal(raw, &policy); err != nil || policy == nil {
		return map[string]interface{}{}
	}
	return policy
}

func printBudget(agentID string, policy map[string]interface{}) {
	p := getPrinter()
	if !p.IsTable() {
		p.PrintResult(map[string]interface{}{"data": map[string]interface{}{"agent_id": agentID, "budgetPolicy": policy}})
		return
	}
	if len(policy) == 0 {
		p.PrintTable([]string{"Limit", "Value", "Kind"}, nil)
		p.PrintNote("Agent " + agentID + " has no budget: no limit on calls, tokens or cost.")
		return
	}
	var rows [][]string
	shown := map[string]bool{}
	for _, k := range budgetKeys {
		if v, ok := policy[k.key]; ok {
			rows = append(rows, []string{k.key, cellValue(v), k.kind})
			shown[k.key] = true
		}
	}
	// A key that this version of the CLI does not know is still shown.
	var rest []string
	for key := range policy {
		if !shown[key] {
			rest = append(rest, key)
		}
	}
	sort.Strings(rest)
	for _, key := range rest {
		rows = append(rows, []string{key, cellValue(policy[key]), "-"})
	}
	p.PrintTable([]string{"Limit", "Value", "Kind"}, rows)
}

var agentsBudgetShowCmd = &cobra.Command{
	Use:     "show <agent-id>",
	Aliases: []string{"get"},
	Short:   "Show the budget of an agent",
	Long: `Show the limits of an agent's budget. The Kind column says what happens
with a limit: "enforced" limits are checked by LumoAuth, the others are only
stored for the agent's own code or for an AI gateway key.`,
	Example: `  lumo agents budget show "$(lumo agents list -o json | jq -r '.data[0].agentId')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		policy, err := readBudget(c, args[0])
		if err != nil {
			return err
		}
		printBudget(args[0], policy)
		return nil
	},
}

var agentsBudgetSetCmd = &cobra.Command{
	Use:   "set <agent-id>",
	Short: "Set limits of an agent's budget",
	Long: `Set one or more limits of an agent's budget. There is one flag per limit.

The server replaces the whole budget on every update. The command therefore
reads the stored budget first, changes the limits that you name and sends
the whole budget back, so the other limits stay. --unset takes one limit
out. With --replace the command sends only the limits that you name, and
every other limit is removed.

A count is a whole number greater than zero. A cost is an amount in USD
greater than zero, such as 50 or 12.50.`,
	Example: `  lumo agents budget set "$(lumo agents list -o json | jq -r '.data[0].agentId')" --max-api-calls-per-hour 500 --max-cost-per-day-usd 25`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		given := map[string]interface{}{}
		for _, k := range budgetKeys {
			flag := budgetFlagName(k.key)
			if !cmd.Flags().Changed(flag) {
				continue
			}
			if k.cost {
				v, _ := cmd.Flags().GetFloat64(flag)
				if v <= 0 {
					return fmt.Errorf("--%s must be an amount in USD greater than zero; to remove the limit use --unset %s", flag, k.key)
				}
				given[k.key] = v
			} else {
				v, _ := cmd.Flags().GetInt64(flag)
				if v < 1 {
					return fmt.Errorf("--%s must be a whole number greater than zero; to remove the limit use --unset %s", flag, k.key)
				}
				given[k.key] = v
			}
		}
		unsetRaw, _ := cmd.Flags().GetStringSlice("unset")
		var unset []string
		for _, name := range unsetRaw {
			k, ok := findBudgetKey(name)
			if !ok {
				return fmt.Errorf("--unset %s: not a limit of the budget. Limits: %s", name, budgetKeyNames())
			}
			if _, both := given[k.key]; both {
				return fmt.Errorf("%s is set and unset in the same command", k.key)
			}
			unset = append(unset, k.key)
		}
		replace, _ := cmd.Flags().GetBool("replace")
		if len(given) == 0 && len(unset) == 0 {
			return fmt.Errorf("name at least one limit, for example --max-api-calls-per-hour 500. To remove the whole budget use 'lumo agents budget clear'")
		}
		if replace && len(unset) > 0 {
			return fmt.Errorf("--unset has no meaning with --replace: --replace already removes every limit that you do not name")
		}

		c, err := getClient()
		if err != nil {
			return err
		}
		policy := map[string]interface{}{}
		if !replace {
			if policy, err = readBudget(c, args[0]); err != nil {
				return err
			}
		}
		for key, v := range given {
			policy[key] = v
		}
		for _, key := range unset {
			delete(policy, key)
		}
		return writeBudget(c, args[0], policy)
	},
}

func budgetKeyNames() string {
	names := make([]string, len(budgetKeys))
	for i, k := range budgetKeys {
		names[i] = k.key
	}
	return strings.Join(names, ", ")
}

// writeBudget sends the whole policy and prints what the server stored.
func writeBudget(c *client.Client, agentID string, policy map[string]interface{}) error {
	resp, err := c.Patch(fmt.Sprintf("/agents/%s", pathID(agentID)), map[string]interface{}{"budgetPolicy": policy})
	if err != nil {
		return err
	}
	var parsed struct {
		Data struct {
			BudgetPolicy json.RawMessage `json:"budgetPolicy"`
		} `json:"data"`
	}
	_ = json.Unmarshal(resp, &parsed)
	stored := decodeBudget(parsed.Data.BudgetPolicy)
	p := getPrinter()
	if p.IsTable() {
		if len(stored) == 0 {
			p.PrintSuccess("Budget of agent " + agentID + " removed")
			return nil
		}
		p.PrintSuccess("Budget of agent " + agentID + " saved")
	}
	printBudget(agentID, stored)
	return nil
}

var agentsBudgetClearCmd = &cobra.Command{
	Use:     "clear <agent-id>",
	Aliases: []string{"remove"},
	Short:   "Remove the whole budget of an agent",
	Long: `Remove every limit of an agent's budget. The agent then has no limit on
API calls, model tokens or cost. To take out one limit and keep the others
use 'lumo agents budget set' with --unset.`,
	Example: `  lumo agents budget clear "$(lumo agents list -o json | jq -r '.data[0].agentId')" --yes`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ok, err := confirmAction(cmd,
			fmt.Sprintf("Remove every limit of agent %s? The agent then has no budget.", args[0]),
			"refusing to remove the budget")
		if err != nil || !ok {
			return err
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		return writeBudget(c, args[0], map[string]interface{}{})
	},
}

func init() {
	f := agentsBudgetSetCmd.Flags()
	for _, k := range budgetKeys {
		if k.cost {
			f.Float64(budgetFlagName(k.key), 0, k.help)
		} else {
			f.Int64(budgetFlagName(k.key), 0, k.help)
		}
	}
	f.StringSlice("unset", nil, "Limit to take out of the budget, by its name (for example max_tokens_per_day); repeat or separate with commas")
	f.Bool("replace", false, "Send only the limits that you name; every other stored limit is removed")
	addYesFlag(agentsBudgetClearCmd, "Remove the budget")

	agentsBudgetCmd.AddCommand(agentsBudgetShowCmd, agentsBudgetSetCmd, agentsBudgetClearCmd)
	agentsCmd.AddCommand(agentsBudgetCmd)
}
