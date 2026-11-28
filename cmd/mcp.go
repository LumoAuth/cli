package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/lumoauth/cli/internal/client"
	"github.com/spf13/cobra"
)

// `lumo mcp` — wedge commands for testing the MCP authorization loop without
// leaving the terminal. The flagship is `mcp test` which closes the loop:
// register → mint token → call MCP → see response. Stripe analogue:
// `stripe trigger payment_intent.succeeded`.

var mcpCmd = &cobra.Command{
	Use:   "mcp",
	Short: "Test MCP server registration and authorization",
	Long: `Inspect MCP server discovery metadata, mint short-lived tokens,
and verify your MCP server's verification flow without leaving the terminal.`,
}

var mcpServersCmd = &cobra.Command{
	Use:   "servers",
	Short: "List, register and delete MCP servers",
	Long: `Without a subcommand, list the registered MCP servers (same as
'lumo mcp servers list').`,
	Args: cobra.NoArgs,
	RunE: runMcpServersList,
}

var mcpServersListCmd = &cobra.Command{
	Use:   "list",
	Short: "List registered MCP servers",
	Args:  cobra.NoArgs,
	RunE:  runMcpServersList,
}

func runMcpServersList(cmd *cobra.Command, args []string) error {
	c, err := getClient()
	if err != nil {
		return err
	}
	p := getPrinter()

	resp, err := c.Get("/mcp/servers", nil)
	if err != nil {
		return err
	}

	if !p.IsTable() {
		p.PrintResult(json.RawMessage(resp))
		return nil
	}

	var result struct {
		Data []struct {
			ServerID            string   `json:"server_id"`
			Name                string   `json:"name"`
			ResourceURI         string   `json:"resource_uri"`
			Transport           string   `json:"transport"`
			TransportDeprecated bool     `json:"transport_deprecated"`
			Scopes              []string `json:"scopes_supported"`
			BasicScopes         []string `json:"basic_scopes"`
		} `json:"data"`
	}
	json.Unmarshal(resp, &result)

	rows := make([][]string, len(result.Data))
	for i, s := range result.Data {
		transport := s.Transport
		if s.TransportDeprecated {
			// HTTP+SSE is deprecated in MCP 2026-07-28.
			transport += " (deprecated)"
		}
		rows[i] = []string{s.ServerID, s.Name, truncate(s.ResourceURI, 40), transport, truncate(strings.Join(s.Scopes, ","), 30), truncate(strings.Join(s.BasicScopes, ","), 20)}
	}
	p.PrintTable([]string{"Server ID", "Name", "Resource URI", "Transport", "Scopes", "Basic scopes"}, rows)
	return nil
}

var mcpServersGetCmd = &cobra.Command{
	Use:   "get <server-id>",
	Short: "Show one registered MCP server",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get(fmt.Sprintf("/mcp/servers/%s", url.PathEscape(args[0])), nil)
		if err != nil {
			return err
		}
		getPrinter().PrintResult(json.RawMessage(resp))
		return nil
	},
}

var mcpServersCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Register an MCP server",
	Long: `Register an MCP server (POST /mcp/servers), so that LumoAuth issues tokens
for it and serves its protected resource metadata.

--resource-uri is the server's canonical address, the audience of its
tokens (stored in canonical form: lower-case scheme and host, no default
port, no trailing slash). --scopes is its scope vocabulary; --basic-scopes,
a subset of it, is what the 401 challenge and the metadata advertise.
Switches that you do not pass keep the server's defaults (PKCE and the
resource parameter required, DPoP not required).`,
	Example: `  lumo mcp servers create --name "Invoices" \
    --resource-uri https://invoices.example.com/mcp \
    --scopes invoices:read,invoices:refund --basic-scopes invoices:read
  lumo mcp servers create --name "Invoices" --resource-uri https://invoices.example.com/mcp \
    --require-dpop --tool-authorizer-client <client-id>`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		body, err := mcpServerCreateBody(cmd)
		if err != nil {
			return err
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()
		resp, err := c.Post("/mcp/servers", body)
		if err != nil {
			return err
		}
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		var created struct {
			Data struct {
				ServerID    string `json:"server_id"`
				ResourceURI string `json:"resource_uri"`
			} `json:"data"`
		}
		_ = json.Unmarshal(resp, &created)
		p.PrintSuccess(fmt.Sprintf("MCP server %s registered for %s", created.Data.ServerID, created.Data.ResourceURI))
		return nil
	},
}

// mcpServerCreateBody builds the POST /mcp/servers body from the flags. A
// switch is sent only when it was given, as a JSON boolean.
func mcpServerCreateBody(cmd *cobra.Command) (map[string]interface{}, error) {
	f := cmd.Flags()
	name, _ := f.GetString("name")
	resource, _ := f.GetString("resource-uri")
	if strings.TrimSpace(name) == "" || strings.TrimSpace(resource) == "" {
		return nil, fmt.Errorf("--name and --resource-uri are required")
	}
	body := map[string]interface{}{"name": name, "resource_uri": resource}
	strFields := map[string]string{"endpoint-url": "endpoint_url", "transport": "transport", "auth-mode": "auth_mode"}
	for flag, field := range strFields {
		if v, _ := f.GetString(flag); v != "" {
			body[field] = v
		}
	}
	listFields := map[string]string{"scopes": "scopes_supported", "basic-scopes": "basic_scopes", "tool-authorizer-client": "tool_authorizer_client_ids", "allowed-client": "allowed_client_ids"}
	for flag, field := range listFields {
		if v, _ := f.GetStringSlice(flag); len(v) > 0 {
			body[field] = v
		}
	}
	if f.Changed("token-lifetime") {
		v, _ := f.GetInt("token-lifetime")
		body["token_lifetime"] = v
	}
	for flag, field := range map[string]string{"require-dpop": "require_dpop", "require-pkce": "require_pkce", "require-resource-param": "require_resource_param"} {
		if f.Changed(flag) {
			v, _ := f.GetBool(flag)
			body[field] = v
		}
	}
	return body, nil
}

var mcpServersDeleteCmd = &cobra.Command{
	Use:   "delete <server-id>",
	Short: "Delete a registered MCP server",
	Long:  "Delete a registered MCP server. Its per-tool grants are removed with it.",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()
		resp, err := c.Delete(fmt.Sprintf("/mcp/servers/%s", url.PathEscape(args[0])))
		if err != nil {
			return err
		}
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		p.PrintSuccess("MCP server deleted")
		return nil
	},
}

var mcpDiscoveryCmd = &cobra.Command{
	Use:   "discovery <server-id>",
	Short: "Fetch the RFC 9728 discovery document for an MCP server",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := getConfigValidated()
		if err != nil {
			return err
		}
		discoveryURL := fmt.Sprintf(
			"%s/orgs/%s/api/v1/.well-known/oauth-protected-resource/mcp/%s",
			strings.TrimRight(cfg.BaseURL, "/"),
			cfg.OrgID,
			url.PathEscape(args[0]),
		)
		// Discovery is public; no auth header. The CLI's own HTTP client, so
		// that --insecure and the transport settings apply here too.
		hc := client.NewHTTPClient(cfg.Insecure, 30*time.Second)
		resp, err := hc.Get(discoveryURL)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		fmt.Println(string(body))
		return nil
	},
}

var mcpTestCmd = &cobra.Command{
	Use:   "test <server-id> <agent-id>",
	Short: "End-to-end test: mint a token + call the MCP server",
	Long: `Closes the MCP authorization loop in one command:

  1. Mint a short-lived bearer for <agent-id>, audience-bound to the MCP
     server's resource URI (RFC 8707), so a compliant server accepts it.
  2. POST a default tools/list JSON-RPC request to the MCP server's
     endpoint URL with Authorization: Bearer, in the stateless MCP
     2026-07-28 shape (MCP-Protocol-Version and Mcp-Method headers,
     protocol version and client capabilities in _meta; no handshake).
  3. Print the status code, response body, and a verification hint.

Protocol version: when the server refuses 2026-07-28 (for example a server
on @modelcontextprotocol/sdk 1.x answers "Unsupported protocol version"),
the CLI takes the newest version that the server lists and that the CLI
speaks (2025-11-25, 2025-06-18 or 2025-03-26), runs the initialize
handshake, uses the version that the server answers, and sends the request
in that session. Pass --protocol-version to use one version only.

Use --method to override the JSON-RPC method (default: tools/list).
Use --scope to narrow the minted token; defaults to the first scope
the MCP server advertises.`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		serverID, agentID := args[0], args[1]
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		cfg, err := getConfigValidated()
		if err != nil {
			return err
		}

		// 1. Look up the MCP server to find its endpoint_url + scopes.
		serverResp, err := c.Get(fmt.Sprintf("/mcp/servers/%s", url.PathEscape(serverID)), nil)
		if err != nil {
			return fmt.Errorf("could not load MCP server %s: %w", serverID, err)
		}
		var server struct {
			Data struct {
				ServerID    string   `json:"server_id"`
				ResourceURI string   `json:"resource_uri"`
				EndpointURL string   `json:"endpoint_url"`
				Scopes      []string `json:"scopes_supported"`
			} `json:"data"`
		}
		if err := json.Unmarshal(serverResp, &server); err != nil {
			return err
		}
		if server.Data.EndpointURL == "" {
			return fmt.Errorf("MCP server %s has no endpoint_url", serverID)
		}
		scope, _ := cmd.Flags().GetString("scope")
		if scope == "" && len(server.Data.Scopes) > 0 {
			scope = server.Data.Scopes[0]
		}

		// 2. Mint a token for the agent. Same admin endpoint as `lumo agents token`.
		ttl, _ := cmd.Flags().GetInt("ttl")
		if ttl <= 0 {
			ttl = 300
		}
		// Field names follow the admin API: expiresIn, scopes, resource.
		mintBody := map[string]interface{}{"expiresIn": ttl}
		if scope != "" {
			mintBody["scopes"] = []string{scope}
		}
		if server.Data.ResourceURI != "" {
			mintBody["resource"] = server.Data.ResourceURI
		}
		tokenResp, err := c.Post(fmt.Sprintf("/agents/%s/token", url.PathEscape(agentID)), mintBody)
		if err != nil {
			return fmt.Errorf("could not mint agent token: %w", err)
		}
		var token struct {
			Data struct {
				AccessToken string   `json:"accessToken"`
				TokenType   string   `json:"tokenType"`
				ExpiresIn   int      `json:"expiresIn"`
				Scopes      []string `json:"scopes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(tokenResp, &token); err != nil {
			return err
		}
		if token.Data.AccessToken == "" {
			return fmt.Errorf("token mint succeeded but access_token missing in response")
		}

		// 3. Call the MCP server with the bearer.
		method, _ := cmd.Flags().GetString("method")
		if method == "" {
			method = "tools/list"
		}
		params := map[string]interface{}{}
		if v, _ := cmd.Flags().GetString("params"); v != "" {
			if err := json.Unmarshal([]byte(v), &params); err != nil {
				return fmt.Errorf("--params must be a valid JSON object: %s", v)
			}
		}
		version, _ := cmd.Flags().GetString("protocol-version")

		call := &mcpCall{
			hc:       client.NewHTTPClient(cfg.Insecure, 30*time.Second),
			endpoint: server.Data.EndpointURL,
			token:    token.Data.AccessToken,
			log:      os.Stderr,
		}
		fmt.Fprintf(os.Stderr, "→ POST %s (scope=%s, ttl=%ds)\n", server.Data.EndpointURL, scope, ttl)
		reply, err := call.run(version, method, params)
		if err != nil {
			return err
		}

		if reply.status == http.StatusUnauthorized {
			fmt.Fprintln(os.Stderr,
				"  The MCP server rejected the token. Verify it's pointing at the right discovery URL:")
			fmt.Fprintf(os.Stderr,
				"    %s/orgs/%s/api/v1/.well-known/oauth-protected-resource/mcp/%s\n",
				strings.TrimRight(cfg.BaseURL, "/"), cfg.OrgID, serverID)
		}

		// Always emit the JSON response so users can pipe to jq.
		if json.Valid(reply.body) {
			var pretty bytes.Buffer
			if err := json.Indent(&pretty, reply.body, "", "  "); err == nil {
				fmt.Println(pretty.String())
				if p.IsTable() && reply.status >= 200 && reply.status < 300 {
					p.PrintSuccess(fmt.Sprintf("MCP server accepted the token (agent=%s, scope=%s, protocol %s)", agentID, scope, reply.version))
				}
				return nil
			}
		}
		fmt.Println(string(reply.body))
		return nil
	},
}

func init() {
	mcpTestCmd.Flags().String("scope", "", "Token scope (defaults to first MCP-advertised scope)")
	mcpTestCmd.Flags().Int("ttl", 300, "Token TTL in seconds")
	mcpTestCmd.Flags().String("method", "tools/list", "JSON-RPC method to call")
	mcpTestCmd.Flags().String("params", "", "JSON-RPC params as a JSON object (default: {})")
	mcpTestCmd.Flags().String("protocol-version", "auto", "MCP protocol version: auto (try "+mcpProtocolVersion+", then fall back), or one of "+strings.Join(mcpSupportedVersions(), ", "))

	mcpServersCreateCmd.Flags().String("name", "", "Display name (required)")
	mcpServersCreateCmd.Flags().String("resource-uri", "", "Canonical address of the server, the audience of its tokens (required)")
	mcpServersCreateCmd.Flags().String("endpoint-url", "", "Address that clients call, when it differs from --resource-uri ('lumo mcp test' calls it)")
	mcpServersCreateCmd.Flags().StringSlice("scopes", nil, "Scope vocabulary of the server (comma-separated)")
	mcpServersCreateCmd.Flags().StringSlice("basic-scopes", nil, "Scopes that the 401 challenge and the metadata advertise; a subset of --scopes")
	mcpServersCreateCmd.Flags().String("transport", "", "http_streamable (default), http_sse (deprecated) or stdio")
	mcpServersCreateCmd.Flags().String("auth-mode", "", "oauth (default) or none")
	mcpServersCreateCmd.Flags().Int("token-lifetime", 3600, "Lifetime of the server's access tokens in seconds, 60-86400")
	mcpServersCreateCmd.Flags().Bool("require-dpop", false, "Accept only DPoP-bound (sender-constrained) tokens")
	mcpServersCreateCmd.Flags().Bool("require-pkce", true, "Require PKCE in the authorization code flow (pass --require-pkce=false to switch off)")
	mcpServersCreateCmd.Flags().Bool("require-resource-param", true, "Require the resource parameter in token requests (pass --require-resource-param=false to switch off)")
	mcpServersCreateCmd.Flags().StringSlice("tool-authorizer-client", nil, "OAuth client id of the server itself that may call the per-tool authorization endpoint (repeatable)")
	mcpServersCreateCmd.Flags().StringSlice("allowed-client", nil, "Only these OAuth client ids of this organization may get tokens for the server (repeatable)")

	mcpServersCmd.AddCommand(mcpServersListCmd, mcpServersGetCmd, mcpServersCreateCmd, mcpServersDeleteCmd)
	mcpCmd.AddCommand(mcpServersCmd, mcpDiscoveryCmd, mcpTestCmd, mcpCheckToolCmd)
	rootCmd.AddCommand(mcpCmd)
}

// mcpProtocolVersion is the newest MCP revision `lumo mcp test` speaks: the
// stateless 2026-07-28 shape (no initialize handshake; protocol version and
// client capabilities in every request's _meta).
const mcpProtocolVersion = "2026-07-28"

// mcpHandshakeVersions are the older revisions `lumo mcp test` speaks, newest
// first. They begin with an initialize handshake that negotiates the version
// (and may open a session), over Streamable HTTP.
var mcpHandshakeVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26"}

func mcpSupportedVersions() []string {
	return append([]string{mcpProtocolVersion}, mcpHandshakeVersions...)
}

// mcpNameHeader returns the Mcp-Name header for methods that require it
// (tools/call, prompts/get: params.name; resources/read: params.uri), using
// the Base64 sentinel form for values that are not plain header-safe ASCII.
func mcpNameHeader(method string, params map[string]interface{}) string {
	var v string
	switch method {
	case "tools/call", "prompts/get":
		v, _ = params["name"].(string)
	case "resources/read":
		v, _ = params["uri"].(string)
	default:
		return ""
	}
	if v == "" {
		return ""
	}
	safe := strings.TrimSpace(v) == v
	for _, r := range v {
		if r < 0x20 || r > 0x7e {
			safe = false
			break
		}
	}
	if safe {
		return v
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(v)) + "?="
}
