package cmd

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/spf13/cobra"
)

// `lumo mcp grants`: which agent, and which person, may call which tool of
// an MCP server. Admin API:
//
//	GET    /mcp/servers/{serverId}/grants[?agent_id=]
//	PUT    /mcp/servers/{serverId}/grants/{agentId}
//	DELETE /mcp/servers/{serverId}/grants/{agentId}
//	GET    /mcp/servers/{serverId}/grants/users
//	PUT    /mcp/servers/{serverId}/grants/users/{userId}
//	DELETE /mcp/servers/{serverId}/grants/users/{userId}

const mcpGrantsModelNote = `A tool call is refused unless a grant allows it. A grant names single tools,
or every tool of the server (--all-tools). A grant for every tool also covers
the tools that the server adds later, so prefer single tools.`

var mcpGrantsCmd = &cobra.Command{
	Use:     "grants",
	Aliases: []string{"grant"},
	Short:   "Manage which agents and people may call which tools of an MCP server",
	Long: `List, set and remove the tool grants of an MCP server.

` + mcpGrantsModelNote + `

The commands directly under 'lumo mcp grants' are about agents, those under
'lumo mcp grants users' about people. 'lumo mcp check-tool' shows the
decision for one call. A server is named by its server id (mcp_…).

Adding a grant needs the Fine-grained authorization feature of the plan.
Reading and removing grants work on every plan.`,
}

var mcpGrantsListCmd = &cobra.Command{
	Use:   "list <server-id>",
	Short: "List the agents that hold a grant on an MCP server",
	Long: `List the agents that may call tools of one MCP server, with their tools.

The server is named by its server id (mcp_…, the server_id of
'lumo mcp servers list -o json'), an agent by its agent id (agt_…).

--agent limits the answer to one agent. An agent that is not in the list
holds no grant, which means that every tool call of that agent is refused.`,
	Example: `  lumo mcp grants list "$(lumo mcp servers list -o json | jq -r '.data[0].server_id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		q := url.Values{}
		if agent, _ := cmd.Flags().GetString("agent"); agent != "" {
			q.Set("agent_id", agent)
		}
		resp, err := c.Get(fmt.Sprintf("/mcp/servers/%s/grants", pathID(args[0])), q)
		if err != nil {
			return err
		}
		return printGrantRows(resp, "agent_id", "Agent ID", true)
	},
}

func printGrantRows(resp json.RawMessage, idKey, idHeader string, withName bool) error {
	p := getPrinter()
	if !p.IsTable() {
		p.PrintResult(resp)
		return nil
	}
	rows, err := listRows(resp)
	if err != nil {
		return err
	}
	headers := []string{idHeader}
	if withName {
		headers = append(headers, "Name")
	}
	headers = append(headers, "All tools", "Tools")
	table := make([][]string, len(rows))
	for i, r := range rows {
		line := []string{cell(r, idKey)}
		if withName {
			line = append(line, truncate(cell(r, "agent_name"), 30))
		}
		table[i] = append(line, cell(r, "all_tools"), truncate(cell(r, "tools"), 70))
	}
	p.PrintTable(headers, table)
	if len(rows) == 0 {
		p.PrintNote("No grant on this server: every tool call is refused.")
	}
	return nil
}

// grantBody builds the body of a grant PUT from --tool and --all-tools. The
// server refuses a PUT that names neither, so the command refuses it first
// and names the command that removes a grant.
func grantBody(cmd *cobra.Command, removeCommand string) (map[string]interface{}, error) {
	raw, _ := cmd.Flags().GetStringSlice("tool")
	allTools, _ := cmd.Flags().GetBool("all-tools")
	seen := map[string]bool{}
	tools := []string{}
	for _, t := range raw {
		t = strings.TrimSpace(t)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		tools = append(tools, t)
	}
	sort.Strings(tools)
	if len(tools) == 0 && !allTools {
		return nil, fmt.Errorf("give --tool with at least one tool name, or --all-tools. The server refuses an empty grant; to remove a grant use '%s'", removeCommand)
	}
	return map[string]interface{}{"tools": tools, "all_tools": allTools}, nil
}

// printGrantChange prints the answer of a grant PUT or DELETE.
func printGrantChange(resp json.RawMessage, subject, serverID string) error {
	p := getPrinter()
	if !p.IsTable() {
		p.PrintResult(resp)
		return nil
	}
	data, err := dataObject(resp)
	if err != nil {
		return err
	}
	state := "no tool"
	switch {
	case data["all_tools"] == true:
		state = "every tool, also tools that the server adds later"
	case cell(data, "tools") != "-":
		state = cell(data, "tools")
	}
	p.PrintSuccess(fmt.Sprintf("%s on %s may now call: %s", subject, serverID, state))
	if added := cell(data, "added"); added != "-" {
		fmt.Println("  added:   " + added)
	}
	if removed := cell(data, "removed"); removed != "-" {
		fmt.Println("  removed: " + removed)
	}
	return nil
}

var mcpGrantsSetCmd = &cobra.Command{
	Use:   "set <server-id> <agent-id>",
	Short: "Set the tools that an agent may call on an MCP server",
	Long: `Set the tools of one MCP server that an agent may call.

The command REPLACES the agent's grant on this server: a tool that you do not
name is taken away. Name every tool that the agent keeps. The server refuses
a request without a tool and without --all-tools; to take every tool away
use 'lumo mcp grants remove'.

` + mcpGrantsModelNote,
	Example: `  lumo mcp grants set "$(lumo mcp servers list -o json | jq -r '.data[0].server_id')" "$(lumo agents list -o json | jq -r '.data[0].agentId')" --tool search_tickets,read_ticket`,
	Args:    cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		body, err := grantBody(cmd, "lumo mcp grants remove")
		if err != nil {
			return err
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Put(fmt.Sprintf("/mcp/servers/%s/grants/%s", pathID(args[0]), pathID(args[1])), body)
		if err != nil {
			return err
		}
		return printGrantChange(resp, "Agent "+args[1], args[0])
	},
}

var mcpGrantsRemoveCmd = &cobra.Command{
	Use:     "remove <server-id> <agent-id>",
	Aliases: []string{"rm", "delete"},
	Short:   "Remove every grant of an agent on an MCP server",
	Long: `Remove every grant that an agent holds on one MCP server. Every later tool
call of the agent on this server is refused.`,
	Example: `  lumo mcp grants remove "$(lumo mcp servers list -o json | jq -r '.data[0].server_id')" "$(lumo agents list -o json | jq -r '.data[0].agentId')" --yes`,
	Args:    cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		ok, err := confirmAction(cmd,
			fmt.Sprintf("Remove every grant of agent %s on MCP server %s?", args[1], args[0]),
			"refusing to remove grants")
		if err != nil || !ok {
			return err
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Delete(fmt.Sprintf("/mcp/servers/%s/grants/%s", pathID(args[0]), pathID(args[1])))
		if err != nil {
			return err
		}
		return printGrantChange(resp, "Agent "+args[1], args[0])
	},
}

// ── people ──────────────────────────────────────────────────────────────

var mcpGrantsUsersCmd = &cobra.Command{
	Use:     "users",
	Aliases: []string{"user"},
	Short:   "Manage which people may call which tools of an MCP server",
	Long: `List, set and remove the tool grants that people hold on an MCP server.
A person is named by the user id (a UUID, see 'lumo users list').

The caller needs the agents permissions and, in addition, the permissions of
Fine-grained authorization: zanzibar.view to list, zanzibar.create to add,
zanzibar.delete to take a tool away.`,
}

var mcpGrantsUsersListCmd = &cobra.Command{
	Use:     "list <server-id>",
	Short:   "List the people that hold a grant on an MCP server",
	Example: `  lumo mcp grants users list "$(lumo mcp servers list -o json | jq -r '.data[0].server_id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get(fmt.Sprintf("/mcp/servers/%s/grants/users", pathID(args[0])), nil)
		if err != nil {
			return err
		}
		return printGrantRows(resp, "user_id", "User ID", false)
	},
}

var mcpGrantsUsersSetCmd = &cobra.Command{
	Use:   "set <server-id> <user-id>",
	Short: "Set the tools that a person may call on an MCP server",
	Long: `Set the tools of one MCP server that a person may call.

The command REPLACES the person's grant on this server: a tool that you do
not name is taken away, and taking a tool away needs the zanzibar.delete
permission. The server refuses a request without a tool and without
--all-tools; to take every tool away use 'lumo mcp grants users remove'.

` + mcpGrantsModelNote,
	Example: `  lumo mcp grants users set "$(lumo mcp servers list -o json | jq -r '.data[0].server_id')" "$(lumo users list -o json | jq -r '.data[0].id')" --tool search_tickets`,
	Args:    cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		body, err := grantBody(cmd, "lumo mcp grants users remove")
		if err != nil {
			return err
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Put(fmt.Sprintf("/mcp/servers/%s/grants/users/%s", pathID(args[0]), pathID(args[1])), body)
		if err != nil {
			return err
		}
		return printGrantChange(resp, "User "+args[1], args[0])
	},
}

var mcpGrantsUsersRemoveCmd = &cobra.Command{
	Use:     "remove <server-id> <user-id>",
	Aliases: []string{"rm", "delete"},
	Short:   "Remove every grant of a person on an MCP server",
	Long: `Remove every grant that a person holds on one MCP server. Every later tool
call of that person on this server is refused.`,
	Example: `  lumo mcp grants users remove "$(lumo mcp servers list -o json | jq -r '.data[0].server_id')" "$(lumo users list -o json | jq -r '.data[0].id')" --yes`,
	Args:    cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		ok, err := confirmAction(cmd,
			fmt.Sprintf("Remove every grant of user %s on MCP server %s?", args[1], args[0]),
			"refusing to remove grants")
		if err != nil || !ok {
			return err
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Delete(fmt.Sprintf("/mcp/servers/%s/grants/users/%s", pathID(args[0]), pathID(args[1])))
		if err != nil {
			return err
		}
		return printGrantChange(resp, "User "+args[1], args[0])
	},
}

func init() {
	mcpGrantsListCmd.Flags().String("agent", "", "Show only this agent (agt_…)")
	for _, set := range []*cobra.Command{mcpGrantsSetCmd, mcpGrantsUsersSetCmd} {
		set.Flags().StringSlice("tool", nil, "Tool name; repeat the flag or separate names with commas")
		set.Flags().Bool("all-tools", false, "Grant every tool of the server, also tools that the server adds later")
	}
	addYesFlag(mcpGrantsRemoveCmd, "Remove the grants")
	addYesFlag(mcpGrantsUsersRemoveCmd, "Remove the grants")

	mcpGrantsUsersCmd.AddCommand(mcpGrantsUsersListCmd, mcpGrantsUsersSetCmd, mcpGrantsUsersRemoveCmd)
	mcpGrantsCmd.AddCommand(mcpGrantsListCmd, mcpGrantsSetCmd, mcpGrantsRemoveCmd, mcpGrantsUsersCmd)
	mcpCmd.AddCommand(mcpGrantsCmd)
}
