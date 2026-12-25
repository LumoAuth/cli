package cmd

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

// `lumo tether devices inventory`: the files that steer the coding agents on
// one computer, and what differed between two reports of that computer.
// Admin API, GET /tether/devices/{deviceId}/inventory and …/inventory/changes.

var tetherDevicesInventoryCmd = &cobra.Command{
	Use:   "inventory <device-id>",
	Short: "List the files that steer coding agents on one computer",
	Long: `List the files that steer the coding agents on one computer: instruction
files, rule files, settings, hook files, permission files and MCP server
configuration. Each row has the path, the coding tool, the kind of file and
what the computer read from it: hooks, a switch that lets the coding tool
act without asking, API addresses, MCP servers, and the names of the
variables that hold a literal secret.

--changes lists what differed between two reports of the computer, newest
first: a new file, a changed file or a removed file, each with its findings.
The column "Alert" says that a finding of the change raises an alert. The
first report of a computer is the starting point and lists no change.

The inventory never holds the content of a file or the value of a secret. A
path is sha256:<hex> when the collection policy hashes paths. Use -o json
for every field.`,
	Example: `  lumo tether devices inventory "$(lumo tether devices list --status active -o json | jq -r '.data[0].id')" --changes`,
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
		q := url.Values{}
		pageQuery(cmd, q)
		if changes, _ := cmd.Flags().GetBool("changes"); changes {
			resp, err := c.Get(fmt.Sprintf("/tether/devices/%s/inventory/changes", pathID(id)), q)
			if err != nil {
				return err
			}
			return printTetherInventoryChanges(resp, id)
		}
		resp, err := c.Get(fmt.Sprintf("/tether/devices/%s/inventory", pathID(id)), q)
		if err != nil {
			return err
		}
		return printTetherInventoryFiles(resp, id)
	},
}

func printTetherInventoryFiles(resp json.RawMessage, deviceID string) error {
	p := getPrinter()
	if !p.IsTable() {
		p.PrintResult(resp)
		return nil
	}
	rows, err := listRows(resp)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		p.PrintTable([]string{"Path"}, nil)
		p.PrintNote("Computer " + deviceID + " has reported no file within the retention period. A computer reports its files once a day, and Lumo Tether 1.0.5 and older reports none.")
		return nil
	}
	table := make([][]string, len(rows))
	for i, row := range rows {
		table[i] = []string{
			truncate(cell(row, "path"), 56),
			cell(row, "tool"),
			cell(row, "kind"),
			cell(row, "scope"),
			cell(row, "os_user"),
			cell(row, "changed_at"),
			truncate(tetherFactsSummary(row["facts"]), 200),
		}
	}
	p.PrintTable([]string{"Path", "Tool", "Kind", "Scope", "OS account", "Changed", "What the file sets"}, table)
	printPageInfo(p, resp)
	return nil
}

// tetherObjectList reads a list of JSON objects and leaves out anything else.
func tetherObjectList(v interface{}) []map[string]interface{} {
	items, _ := v.([]interface{})
	out := make([]map[string]interface{}, 0, len(items))
	for _, item := range items {
		if obj, ok := item.(map[string]interface{}); ok {
			out = append(out, obj)
		}
	}
	return out
}

// tetherFactsSummary says in one line what a computer read from a file:
// "2 hooks (1 not of Lumo Tether); acts without asking; MCP servers: GitHub;
// literal secret in: Authorization". A file without facts gives "-".
func tetherFactsSummary(v interface{}) string {
	facts, ok := v.(map[string]interface{})
	if !ok {
		return "-"
	}
	var parts []string
	if hooks := tetherObjectList(facts["hooks"]); len(hooks) > 0 {
		foreign := 0
		for _, hook := range hooks {
			if hook["ours"] != true {
				foreign++
			}
		}
		text := tetherCounted(len(hooks), "hook", "hooks")
		if foreign > 0 {
			text += " (" + strconv.Itoa(foreign) + " not of Lumo Tether)"
		}
		parts = append(parts, text)
	}
	if facts["auto_approve"] == true {
		parts = append(parts, "acts without asking")
	}
	if mode, _ := facts["permission_mode"].(string); mode != "" {
		parts = append(parts, "permission mode: "+mode)
	}
	if endpoints := tetherObjectList(facts["endpoints"]); len(endpoints) > 0 {
		names := make([]string, 0, len(endpoints))
		for _, endpoint := range endpoints {
			names = append(names, cell(endpoint, "name")+"="+cell(endpoint, "host"))
		}
		parts = append(parts, "API addresses: "+strings.Join(names, ", "))
	}
	if servers := tetherObjectList(facts["mcp_servers"]); len(servers) > 0 {
		names := make([]string, 0, len(servers))
		var secrets []string
		for _, server := range servers {
			names = append(names, cell(server, "name"))
			if vars := cell(server, "secret_vars"); vars != "-" {
				secrets = append(secrets, vars)
			}
		}
		parts = append(parts, "MCP servers: "+strings.Join(names, ", "))
		if len(secrets) > 0 {
			// Names of variables, headers or options. The inventory never holds a value.
			parts = append(parts, "literal secret in: "+strings.Join(secrets, ", "))
		}
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, "; ")
}

func printTetherInventoryChanges(resp json.RawMessage, deviceID string) error {
	p := getPrinter()
	if !p.IsTable() {
		p.PrintResult(resp)
		return nil
	}
	rows, err := listRows(resp)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		p.PrintTable([]string{"Detected"}, nil)
		p.PrintNote("No change is recorded for computer " + deviceID + ". The first report of a computer is the starting point and lists no change.")
		return nil
	}
	table := make([][]string, len(rows))
	for i, row := range rows {
		table[i] = []string{
			cell(row, "detected_at"),
			cell(row, "change"),
			truncate(cell(row, "path"), 56),
			cell(row, "tool"),
			cell(row, "kind"),
			cell(row, "alerting"),
			truncate(tetherFindingsSummary(row["findings"]), 200),
		}
	}
	p.PrintTable([]string{"Detected", "Change", "Path", "Tool", "Kind", "Alert", "Findings"}, table)
	printPageInfo(p, resp)
	return nil
}

// tetherFindingsSummary lists the findings of a change with their names:
// "mcp_server_added files (stdio, npx @acme/files-mcp)".
func tetherFindingsSummary(v interface{}) string {
	findings := tetherObjectList(v)
	if len(findings) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(findings))
	for _, finding := range findings {
		text := cell(finding, "type")
		for _, member := range []string{"name", "event"} {
			if s := cell(finding, member); s != "-" {
				text += " " + s
				break
			}
		}
		var details []string
		for _, member := range []string{"program", "transport", "target", "host", "mode"} {
			if s := cell(finding, member); s != "-" {
				details = append(details, s)
			}
		}
		if was := cell(finding, "was"); was != "-" {
			details = append(details, "was "+was)
		}
		if len(details) > 0 {
			text += " (" + strings.Join(details, ", ") + ")"
		}
		parts = append(parts, text)
	}
	return strings.Join(parts, "; ")
}

func init() {
	tetherDevicesInventoryCmd.Flags().Bool("changes", false, "List what differed between two reports, newest first, in place of the files")
	addPageFlags(tetherDevicesInventoryCmd)
	tetherDevicesCmd.AddCommand(tetherDevicesInventoryCmd)
}
