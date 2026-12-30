package cmd

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

// `lumo mcp servers update`: PATCH /mcp/servers/{id}. Only the flags that
// were given are sent, so a switch that is not named keeps its value.

var mcpServersUpdateCmd = &cobra.Command{
	Use:   "update <server-id>",
	Short: "Change the settings of a registered MCP server",
	Long: `Change the settings of a registered MCP server (PATCH /mcp/servers/{id}).

Only the flags that you pass change. The resource URI cannot change, because
the server's tokens are bound to it: register a new server for another
address. A change applies to the next token request.

A list flag replaces the whole list. Pass an empty value to empty a list,
for example --allowed-client "" to let every client of the organization
request tokens again.

--per-tool-grants, --tool-preset and --tool-pinning change the per-tool
grants and the tool approvals. 'lumo mcp grants preset' changes single
presets and shows the rules before and after. The server key has its own
commands: 'lumo mcp servers key'.

A change that lowers the protection of the server asks for confirmation on
a terminal and needs --yes in a script: switching off DPoP, PKCE, the
resource parameter or per-tool grants, emptying the list of allowed
clients, --auth-mode none, --tool-pinning record, and --tool-preset, which
replaces the tool rules.`,
	Example: `  lumo mcp servers update "$(lumo mcp servers list -o json | jq -r '.data[0].server_id')" --token-lifetime 600 --tool-pinning enforce`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body := mcpServerUpdateBody(cmd)
		if err := addToolSettings(cmd, body); err != nil {
			return err
		}
		if len(body) == 0 {
			return fmt.Errorf("nothing to change: pass at least one flag, for example --require-dpop (see 'lumo mcp servers update --help')")
		}
		if weaker := mcpServerWeakenings(body); len(weaker) > 0 {
			ok, err := confirmAction(cmd,
				fmt.Sprintf("This lowers the protection of MCP server %s: %s. Go on?", args[0], strings.Join(weaker, "; ")),
				fmt.Sprintf("refusing to lower the protection of MCP server %s (%s)", args[0], strings.Join(weaker, "; ")))
			if err != nil || !ok {
				return err
			}
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()
		resp, err := c.Patch(fmt.Sprintf("/mcp/servers/%s", url.PathEscape(args[0])), body)
		if err != nil {
			return err
		}
		if server, err := dataObject(resp); err == nil {
			printToolPolicyWarnings(server)
		}
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		p.PrintSuccess(fmt.Sprintf("MCP server %s updated", args[0]))
		return nil
	},
}

// mcpServerUpdateBody builds the PATCH body from the flags that were given.
func mcpServerUpdateBody(cmd *cobra.Command) map[string]interface{} {
	f := cmd.Flags()
	body := map[string]interface{}{}
	for flag, field := range map[string]string{
		"name": "name", "description": "description", "endpoint-url": "endpoint_url",
		"transport": "transport", "auth-mode": "auth_mode", "status": "status",
	} {
		if f.Changed(flag) {
			v, _ := f.GetString(flag)
			body[field] = v
		}
	}
	for flag, field := range map[string]string{
		"scopes": "scopes_supported", "basic-scopes": "basic_scopes",
		"tool-authorizer-client": "tool_authorizer_client_ids", "allowed-client": "allowed_client_ids",
	} {
		if f.Changed(flag) {
			v, _ := f.GetStringSlice(flag)
			list := []string{}
			for _, item := range v {
				if item != "" {
					list = append(list, item)
				}
			}
			body[field] = list
		}
	}
	if f.Changed("token-lifetime") {
		v, _ := f.GetInt("token-lifetime")
		body["token_lifetime"] = v
	}
	for flag, field := range map[string]string{
		"require-dpop": "require_dpop", "require-pkce": "require_pkce", "require-resource-param": "require_resource_param",
		"per-tool-grants": "tool_policy_enabled",
	} {
		if f.Changed(flag) {
			v, _ := f.GetBool(flag)
			body[field] = v
		}
	}
	return body
}

// mcpServerWeakenings names the parts of an update that lower the
// protection of the server, in words for the confirmation.
func mcpServerWeakenings(body map[string]interface{}) []string {
	var out []string
	off := func(field string) bool {
		v, ok := body[field].(bool)
		return ok && !v
	}
	if off("require_dpop") {
		out = append(out, "tokens need no DPoP binding any more, so a copied token works")
	}
	if off("require_pkce") {
		out = append(out, "sign-ins need no PKCE any more")
	}
	if off("require_resource_param") {
		out = append(out, "token requests need not name the server any more")
	}
	if off("tool_policy_enabled") {
		out = append(out, "per-tool grants are switched off, so every caller with a valid token may call every tool")
	}
	if list, ok := body["allowed_client_ids"].([]string); ok && len(list) == 0 {
		out = append(out, "every client of the organization may request tokens for the server")
	}
	if body["auth_mode"] == "none" {
		out = append(out, "the server checks no token at all")
	}
	if body["tool_pinning_mode"] == "record" {
		out = append(out, "a new or changed tool is no longer withheld until an administrator approves it")
	}
	if _, ok := body["tool_policy_presets"]; ok {
		out = append(out, "the tool rules are replaced by the named presets ('lumo mcp grants preset apply' adds one preset and shows the rules before and after)")
	}
	return out
}

func init() {
	f := mcpServersUpdateCmd.Flags()
	f.String("name", "", "Display name")
	f.String("description", "", "Description")
	f.String("endpoint-url", "", "Address that clients call, when it differs from the resource URI")
	f.StringSlice("scopes", nil, "Scope vocabulary of the server (comma-separated; replaces the list)")
	f.StringSlice("basic-scopes", nil, "Scopes that the 401 challenge and the metadata advertise; a subset of --scopes")
	f.String("transport", "", "http_streamable, http_sse (deprecated) or stdio")
	f.String("auth-mode", "", "oauth or none")
	f.String("status", "", "active, inactive (no new tokens) or suspended")
	f.Int("token-lifetime", 600, "Lifetime of the server's access tokens in seconds, 60-86400")
	f.Bool("require-dpop", false, "Accept only DPoP-bound (sender-constrained) tokens (pass --require-dpop=false to switch off)")
	f.Bool("require-pkce", true, "Require PKCE in the authorization code flow")
	f.Bool("require-resource-param", true, "Require the resource parameter in token requests")
	f.StringSlice("tool-authorizer-client", nil, "OAuth client ids of the server itself that may call the per-tool authorization endpoint (replaces the list)")
	f.StringSlice("allowed-client", nil, "Only these OAuth client ids of this organization may get tokens for the server (replaces the list)")
	f.Bool("per-tool-grants", true, "Per-tool grants: a caller needs a grant for a tool (pass --per-tool-grants=false to switch off)")
	f.StringSlice("tool-preset", nil, "Rule presets for kinds of tools (replaces the rules): "+strings.Join(toolPresetNames(), ", "))
	f.String("tool-pinning", "", "What happens to a new or changed tool: enforce (withhold it until an administrator approves it), record, or develop (only for a server on localhost: approve it as the server reports it)")
	addYesFlag(mcpServersUpdateCmd, "Lower the protection")
	mcpServersCmd.AddCommand(mcpServersUpdateCmd)
}
