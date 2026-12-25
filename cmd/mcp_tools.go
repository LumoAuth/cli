package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/lumoauth/cli/internal/client"
	"github.com/lumoauth/cli/internal/config"
	"github.com/spf13/cobra"
)

// `lumo mcp check-tool` asks the per-tool question exactly the way an MCP
// server must under MCP 2026-07-28: as the server itself, never with the
// token the caller sent. The server proves who it is with its server key
// (a signed assertion), or with its own client-credentials token.

const mcpAuthorizeScope = "mcp:authorize"

var mcpCheckToolCmd = &cobra.Command{
	Use:   "check-tool <server-id> <tool>",
	Short: "Ask whether a user or agent may run one tool of an MCP server",
	Long: `Asks LumoAuth the question that an MCP server asks before it runs a tool:
may this agent or this person call this tool? The command asks as the MCP
server itself, in one of two ways:

  1. With the server key. Set LUMOAUTH_MCP_SERVER_KEY to the key that
     'lumo mcp servers key create' printed. The command signs a short
     assertion with it; the key itself is never sent.
  2. With the MCP server's own OAuth client: pass --client-id, and the
     client secret in LUMOAUTH_MCP_CLIENT_SECRET. The client must be listed
     under "Per-tool authorization" on the MCP server.

<server-id> is the registered server id (mcp_…), not the Resource URI.
--subject is agent:<agent id> or user:<user id>. The agent form also accepts
the token's sub claim as it is (agent_agt_…).

The answer names the kind of the tool, the rule that applied and the
reason. For a tool whose rule is "ask", the answer is approval_required:
the MCP server lets such a call through only with an approval token in the
header X-LumoAuth-Jit-Token of the call. Nothing else counts as an
approval.

When a limit rule covers the tool, LumoAuth counts this question as one
call of the agent, as it counts the question of the MCP server. --no-count
asks without counting; the answer then leaves limit rules out.

The command exits with status 0 when the call is allowed and 1 when it is
denied.`,
	Example: `  lumo mcp check-tool "$(lumo mcp servers list -o json | jq -r '.data[0].server_id')" send_reminder --subject "agent:$(lumo agents list -o json | jq -r '.data[0].agentId')"`,
	Args:    cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		serverID, tool := args[0], args[1]
		cfg, err := getConfigValidated()
		if err != nil {
			return err
		}
		p := getPrinter()

		subjectType, subjectID, err := parseMcpSubject(mustString(cmd, "subject"))
		if err != nil {
			return err
		}
		base := fmt.Sprintf("%s/orgs/%s/api/v1", strings.TrimRight(cfg.BaseURL, "/"), url.PathEscape(cfg.OrgID))
		hc := client.NewHTTPClient(cfg.Insecure, 30*time.Second)

		clientID := mustString(cmd, "client-id")
		serverKey := strings.TrimSpace(os.Getenv(envMcpServerKey))
		var credential string
		switch {
		case clientID != "":
			secret := mustString(cmd, "client-secret")
			if secret == "" {
				secret = config.Env(config.EnvMcpClientSecret)
			}
			if secret == "" {
				return fmt.Errorf("--client-id needs the client secret in LUMOAUTH_MCP_CLIENT_SECRET")
			}
			if credential, err = mcpServerClientToken(hc, base, clientID, secret); err != nil {
				return err
			}
		case serverKey != "":
			key, err := parseMcpServerKey(serverKey)
			if err != nil {
				return err
			}
			// The audience is the organization's issuer. The assertion is
			// signed for this one request and lives 30 seconds.
			if credential, err = mcpServerAssertion(key, serverID, base, time.Now()); err != nil {
				return err
			}
		default:
			return fmt.Errorf("the command asks as the MCP server: set %s to the server key (lumo mcp servers key create %s), or pass --client-id with LUMOAUTH_MCP_CLIENT_SECRET", envMcpServerKey, serverID)
		}

		question := map[string]interface{}{"subject": map[string]string{"type": subjectType, "id": subjectID}}
		noCount, _ := cmd.Flags().GetBool("no-count")
		if noCount {
			question["tools"] = []string{tool}
		} else {
			question["tool"] = tool
		}
		reqBody, _ := json.Marshal(question)
		req, err := http.NewRequest("POST", base+"/mcp/servers/"+url.PathEscape(serverID)+"/tools/authorize", bytes.NewReader(reqBody))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+credential)
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			return fmt.Errorf("tool authorization request failed: %w", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)

		if noCount {
			// The list form answers 200 with one decision per tool.
			var listed struct {
				Decisions map[string]json.RawMessage `json:"decisions"`
			}
			if resp.StatusCode == http.StatusOK && json.Unmarshal(body, &listed) == nil && listed.Decisions[tool] != nil {
				body = listed.Decisions[tool]
				var d struct {
					Allowed bool `json:"allowed"`
				}
				_ = json.Unmarshal(body, &d)
				if d.Allowed {
					resp.StatusCode = http.StatusOK
				} else {
					resp.StatusCode = http.StatusForbidden
				}
			}
		}
		allowed, decided := mcpDecision(resp.StatusCode, body)
		if !decided && resp.StatusCode == http.StatusUnauthorized && clientID == "" {
			return withNextStep(
				fmt.Errorf("LumoAuth did not accept the server key in %s for %s (HTTP 401): the key belongs to another MCP server or another organization, was replaced more than 24 hours ago, or was removed", envMcpServerKey, serverID),
				"create a new key and set it where the server runs: lumo mcp servers key create "+serverID)
		}
		if !decided {
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, redactSecrets(strings.TrimSpace(string(body))))
		}
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(body))
		} else {
			var d map[string]interface{}
			_ = json.Unmarshal(body, &d)
			why := ""
			if reason := cell(d, "reason"); reason != "-" {
				why = " (" + mcpDecisionReason(reason)
				if kind := cell(d, "tier"); kind != "-" {
					why += "; the tool counts as " + kind
				}
				why += ")"
			}
			if allowed {
				p.PrintSuccess(fmt.Sprintf("Allowed: %s %s may run %s on %s%s", subjectType, subjectID, tool, serverID, why))
			} else {
				fmt.Fprintf(os.Stderr, "Denied: %s %s may not run %s on %s%s\n", subjectType, subjectID, tool, serverID, why)
				if message := cell(d, "message"); message != "-" {
					fmt.Fprintln(os.Stderr, "  "+message)
				}
			}
		}
		if !allowed {
			os.Exit(1)
		}
		return nil
	},
}

// mcpDecisionReason says a reason of the per-tool answer in words.
func mcpDecisionReason(reason string) string {
	switch reason {
	case "granted":
		return "a grant covers the tool"
	case "everyone":
		return "the rule opens this kind of tool to every caller"
	case "approved":
		return "a person approved the call"
	case "no_matching_grant":
		return "no grant covers the tool"
	case "blocked_by_policy":
		return "the rule blocks this kind of tool"
	case "approval_required":
		return "the call needs a person's approval: an approval token in the header X-LumoAuth-Jit-Token"
	case "tool_not_approved":
		return "the tool has no approved definition: it waits for an administrator's approval (lumo mcp tools approve)"
	case "tool_not_grantable":
		return "the name of the tool can never be granted or checked: rename the tool in the MCP server"
	case "limit_exceeded":
		return "a limit rule refused the call"
	}
	return reason
}

// mcpServerClientToken gets the MCP server's own client-credentials token.
// It carries no `resource`: this token is for LumoAuth, not for an MCP
// server.
func mcpServerClientToken(hc *http.Client, base, clientID, secret string) (string, error) {
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {clientID},
		"client_secret": {secret},
		"scope":         {mcpAuthorizeScope},
	}
	tokResp, err := hc.PostForm(base+"/oauth/token", form)
	if err != nil {
		return "", fmt.Errorf("token request failed: %w", err)
	}
	tokBody, _ := io.ReadAll(tokResp.Body)
	tokResp.Body.Close()
	var tok struct {
		AccessToken      string `json:"access_token"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	_ = json.Unmarshal(tokBody, &tok)
	if tokResp.StatusCode != http.StatusOK || tok.AccessToken == "" {
		return "", fmt.Errorf("could not get a client-credentials token (HTTP %d): %s %s", tokResp.StatusCode, tok.Error, tok.ErrorDescription)
	}
	return tok.AccessToken, nil
}

func mustString(cmd *cobra.Command, name string) string {
	v, _ := cmd.Flags().GetString(name)
	return strings.TrimSpace(v)
}

// parseMcpSubject turns "agent:agt_x" / "user:<uuid>" into its parts.
func parseMcpSubject(raw string) (string, string, error) {
	kind, id, ok := strings.Cut(raw, ":")
	if !ok || id == "" || (kind != "agent" && kind != "user") {
		return "", "", fmt.Errorf("--subject must be agent:<agent id> or user:<user id>, got %q", raw)
	}
	return kind, id, nil
}

// mcpDecision reads the per-tool answer: 200 = allowed, 403 with
// "allowed": false = denied. Anything else is not a decision.
func mcpDecision(status int, body []byte) (allowed bool, decided bool) {
	var parsed map[string]interface{}
	if json.Unmarshal(body, &parsed) != nil {
		return false, false
	}
	v, has := parsed["allowed"].(bool)
	switch {
	case status == http.StatusOK && has && v:
		return true, true
	case status == http.StatusForbidden && has && !v:
		return false, true
	}
	return false, false
}

func init() {
	mcpCheckToolCmd.Flags().String("subject", "", "agent:<agent id> or user:<user id> (required)")
	mcpCheckToolCmd.Flags().String("client-id", "", "Ask with the MCP server's own OAuth client in place of the server key")
	mcpCheckToolCmd.Flags().String("client-secret", "", "Its client secret; prefer the environment variable LUMOAUTH_MCP_CLIENT_SECRET, which keeps the secret out of the process list")
	mcpCheckToolCmd.Flags().Bool("no-count", false, "Ask without counting the question as a call for a limit rule (the answer leaves limit rules out)")
}
