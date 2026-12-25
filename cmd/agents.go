package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

var agentsCmd = &cobra.Command{
	Use:     "agents",
	Aliases: []string{"agent"},
	Short:   "Manage AI agents",
	Long: `List, create, update, delete AI agents and manage their credentials and capabilities.

Switch an agent off with 'suspend' (status suspended) or 'deactivate' (status
inactive), and back on with 'enable'. 'disable' is deprecated: it deactivates,
while the API's /disable route suspends.`,
}

var agentsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List all agents",
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		q := url.Values{}
		if v, _ := cmd.Flags().GetString("search"); v != "" {
			q.Set("search", v)
		}

		resp, err := c.Get("/agents", q)
		if err != nil {
			return err
		}

		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}

		// The list items of GET /admin/agents (AgentHandler::serialize):
		// capabilities are only in the single-agent answer (`agents get`).
		var result struct {
			Data []struct {
				AgentID      string  `json:"agentId"`
				Name         string  `json:"name"`
				Status       string  `json:"status"`
				IdentityType string  `json:"identityType"`
				LastUsedAt   *string `json:"lastUsedAt"`
			} `json:"data"`
		}
		if err := json.Unmarshal(resp, &result); err != nil {
			return fmt.Errorf("unexpected agent list response: %w", err)
		}

		rows := make([][]string, len(result.Data))
		for i, a := range result.Data {
			lastUsed := "never"
			if a.LastUsedAt != nil && *a.LastUsedAt != "" {
				lastUsed = *a.LastUsedAt
			}
			rows[i] = []string{a.AgentID, a.Name, a.Status, a.IdentityType, lastUsed}
		}
		p.PrintTable([]string{"Agent ID", "Name", "Status", "Identity type", "Last used"}, rows)
		return nil
	},
}

var agentsGetCmd = &cobra.Command{
	Use:   "get <agent-id>",
	Short: "Get agent details",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()
		resp, err := c.Get(fmt.Sprintf("/agents/%s", args[0]), nil)
		if err != nil {
			return err
		}
		p.PrintResult(json.RawMessage(resp))
		return nil
	},
}

var agentsCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a new agent",
	Long: `Create an agent.

Without --type, the agent gets no secret at all: the command enrolls the
agent on this machine by code, exactly as 'lumo agents enroll' does. A key
pair is created here, a signed-in person approves a code, and the agent's
tokens are bound to the key (DPoP). That path needs a terminal and a person.

In CI, use workload identity: the job proves where it runs with the token
of its platform, and nothing is stored. For GitHub Actions:

  lumo agents create --name "release-bot" --type workload \
    --workload-provider github \
    --workload-identity "github:$GITHUB_REPOSITORY:$GITHUB_REF" \
    --capabilities deployments:write

Other providers: aws, gcp, k8s, azure, custom (any OIDC issuer). Pass the
provider's settings with --workload-config key=value.

A stored secret is created only when you ask for one by name:

  --type api_key          an API key (shown once; set its lifetime with
                          --key-expires-in-days)
  --type client_secret    a client id and a client secret (shown once)
  --type private_key_jwt  a key pair that you manage yourself; LumoAuth
                          stores the public key

An API key or a client secret works from any machine that holds a copy.
Prefer the default or workload identity where they fit.`,
	Example: `  lumo agents create --name "invoice-bot" --capabilities invoices:read
  lumo agents create --name "nightly-report" --type api_key --key-expires-in-days 90 --capabilities reports:read`,
	RunE: func(cmd *cobra.Command, args []string) error {
		name, _ := cmd.Flags().GetString("name")
		if name == "" {
			return fmt.Errorf("--name is required")
		}
		identityType, _ := cmd.Flags().GetString("type")
		if identityType == "" {
			// The default creates no stored secret.
			for _, flag := range []string{flagKeyExpiresInDays, flagKeyExpiresAt, flagKeyNeverExpires} {
				if cmd.Flags().Changed(flag) {
					return fmt.Errorf("--%s sets the lifetime of an API key: pass --type api_key with it", flag)
				}
			}
			if !isInteractive() {
				return errors.New(agentsCreateNoTypeMessage(name))
			}
			fmt.Fprintln(os.Stderr, "No --type: enrolling the agent on this machine by code, with no stored secret (same as 'lumo agents enroll').")
			return runAgentsEnroll(cmd)
		}

		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		// The admin API reads `identityType`; `type` was silently ignored,
		// so every agent came out as an API key agent.
		body := map[string]interface{}{"name": name, "identityType": identityType}
		if err := addWorkloadBinding(cmd, identityType, body); err != nil {
			return err
		}
		if err := addKeyLifetime(cmd, body); err != nil {
			return err
		}
		if v, _ := cmd.Flags().GetString("description"); v != "" {
			body["description"] = v
		}
		if v, _ := cmd.Flags().GetStringSlice("capabilities"); len(v) > 0 {
			body["capabilities"] = v
		}
		if v, _ := cmd.Flags().GetBool("act-on-behalf"); v {
			body["canActOnBehalfOfUsers"] = true
		}

		resp, err := c.Post("/agents", body)
		if err != nil {
			return err
		}

		// This typically returns the API key which should be shown
		p.PrintResult(json.RawMessage(resp))
		return nil
	},
}

var agentsUpdateCmd = &cobra.Command{
	Use:   "update <agent-id>",
	Short: "Update an agent",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		body := map[string]interface{}{}
		if v, _ := cmd.Flags().GetString("name"); v != "" {
			body["name"] = v
		}
		if v, _ := cmd.Flags().GetString("description"); v != "" {
			body["description"] = v
		}
		if v, _ := cmd.Flags().GetStringSlice("capabilities"); len(v) > 0 {
			body["capabilities"] = v
		}
		if err := addKeyLifetime(cmd, body); err != nil {
			return err
		}
		if len(body) == 0 {
			return fmt.Errorf("no fields to update")
		}

		resp, err := c.Patch(fmt.Sprintf("/agents/%s", args[0]), body)
		if err != nil {
			return err
		}

		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		p.PrintSuccess("Agent updated")
		return nil
	},
}

var agentsDeleteCmd = &cobra.Command{
	Use:   "delete <agent-id>",
	Short: "Delete an agent",
	Long: `Delete an agent. Its credentials, tokens and grants stop working at once, and the agent cannot be restored. To stop an agent and keep it, use 'lumo agents suspend'.

The command asks for confirmation on a terminal and needs --yes in a script.`,
	Example: `  lumo agents delete "$(lumo agents list --search "retired-bot" -o json | jq -r '.data[0].agentId')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()
		ok, err := confirmDelete(cmd, c, "agent", args[0], fmt.Sprintf("/agents/%s", args[0]), "name")
		if err != nil || !ok {
			return err
		}
		resp, err := c.Delete(fmt.Sprintf("/agents/%s", args[0]))
		if err != nil {
			return err
		}
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		p.PrintSuccess("Agent deleted")
		return nil
	},
}

var agentsEnableCmd = &cobra.Command{
	Use:     "enable <agent-id>",
	Aliases: []string{"activate", "reactivate"},
	Short:   "Enable (activate) a suspended or inactive agent",
	Long: `Move a suspended or inactive agent back to active (POST /agents/{id}/activate).

Reactivation restores nothing that the suspension or deactivation revoked: the
agent must obtain new tokens and grants. A revoked agent cannot be enabled.
You must hold every capability of the agent that is a LumoAuth permission.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()
		resp, err := c.Post(fmt.Sprintf("/agents/%s/activate", args[0]), nil)
		if err != nil {
			return err
		}
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		p.PrintSuccess("Agent enabled")
		return nil
	},
}

// The Admin API has two ways to switch an agent off, with different results:
// POST /agents/{id}/disable sets status `suspended`, POST /agents/{id}/deactivate
// sets status `inactive`. Both revoke everything that the agent holds.
const agentOffNote = `Both 'suspend' and 'deactivate' switch the agent off at once and revoke
every live credential, token, grant and pending approval of it. They differ
in the status that they record:
  suspend      status suspended  (POST /agents/{id}/disable): stop an agent
               now, for example during an incident
  deactivate   status inactive   (POST /agents/{id}/deactivate): take an agent
               out of use, as the dormancy rule does
'lumo agents enable' brings either back.`

var agentsSuspendCmd = &cobra.Command{
	Use:   "suspend <agent-id>",
	Short: "Suspend an agent now (status suspended; the API's disable)",
	Long:  "Suspend an agent (POST /agents/{id}/disable, status suspended).\n\n" + agentOffNote,
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Post(fmt.Sprintf("/agents/%s/disable", args[0]), nil)
		return printAgentSwitchedOff(resp, err, "Agent suspended (status suspended)")
	},
}

var agentsDeactivateCmd = &cobra.Command{
	Use:   "deactivate <agent-id>",
	Short: "Deactivate an agent (status inactive)",
	Long:  "Deactivate an agent (POST /agents/{id}/deactivate, status inactive).\n\n" + agentOffNote,
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Post(fmt.Sprintf("/agents/%s/deactivate", args[0]), nil)
		return printAgentSwitchedOff(resp, err, "Agent deactivated (status inactive)")
	},
}

// agentsDisableCmd keeps its old meaning so that scripts do not change
// behaviour: it deactivates (status inactive), although the API's own
// /disable route suspends.
var agentsDisableCmd = &cobra.Command{
	Use:        "disable <agent-id>",
	Short:      "Deprecated: same as 'deactivate' (status inactive)",
	Long:       "Deprecated: same as 'lumo agents deactivate' (POST /agents/{id}/deactivate, status inactive).\nThe API's POST /agents/{id}/disable suspends instead: use 'lumo agents suspend' for that.\n\n" + agentOffNote,
	Deprecated: "it deactivates the agent (status inactive), while the API's /disable route suspends it. Use 'lumo agents deactivate' for the same result or 'lumo agents suspend' for status suspended",
	Args:       cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Post(fmt.Sprintf("/agents/%s/deactivate", args[0]), nil)
		return printAgentSwitchedOff(resp, err, "Agent deactivated (status inactive)")
	},
}

func printAgentSwitchedOff(resp json.RawMessage, err error, done string) error {
	if err != nil {
		return err
	}
	p := getPrinter()
	if !p.IsTable() {
		p.PrintResult(resp)
		return nil
	}
	p.PrintSuccess(done)
	return nil
}

var agentsRotateCredsCmd = &cobra.Command{
	Use:   "rotate-credentials <agent-id>",
	Short: "Rotate agent API credentials",
	Long: `Issue a new API key or client secret for an agent. The current one stops
working at once; the new one is printed once.

For an API key agent, choose the new key's lifetime with --key-expires-in-days,
--key-expires-at or --key-never-expires. Without one, the new key keeps the
current expiry date, or gets 180 days when that date has already passed.`,
	Example: `  lumo agents rotate-credentials agt_3f9a51c07be24d18 --key-expires-in-days 90
  lumo agents rotate-credentials agt_3f9a51c07be24d18 --key-expires-at 2027-03-31`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body := map[string]interface{}{}
		if err := addKeyLifetime(cmd, body); err != nil {
			return err
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()
		var payload interface{}
		if len(body) > 0 {
			payload = body
		}
		resp, err := c.Post(fmt.Sprintf("/agents/%s/rotate-credentials", args[0]), payload)
		if err != nil {
			return err
		}
		// Always show full output since it contains the new credentials
		p.PrintResult(json.RawMessage(resp))
		return nil
	},
}

var agentsTokenCmd = &cobra.Command{
	Use:   "token <agent-id>",
	Short: "Generate a bearer token for an agent",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		// Field names follow the admin API: expiresIn, scopes, resource.
		body := map[string]interface{}{}
		if v, _ := cmd.Flags().GetInt("ttl"); v > 0 {
			body["expiresIn"] = v
		}
		if v, _ := cmd.Flags().GetStringSlice("scopes"); len(v) > 0 {
			body["scopes"] = v
		}
		if v, _ := cmd.Flags().GetString("resource"); v != "" {
			body["resource"] = v
		}

		resp, err := c.Post(fmt.Sprintf("/agents/%s/token", args[0]), body)
		if err != nil {
			return err
		}
		p.PrintResult(json.RawMessage(resp))
		return nil
	},
}

// Flags for the lifetime of an agent's API key, shared by create, update
// and rotate-credentials. They map to the admin API fields
// apiKeyExpiresInDays / apiKeyExpiresAt (null = never expires).
const (
	flagKeyExpiresInDays = "key-expires-in-days"
	flagKeyExpiresAt     = "key-expires-at"
	flagKeyNeverExpires  = "key-never-expires"
)

func addKeyLifetimeFlags(cmd *cobra.Command, what string) {
	cmd.Flags().Int(flagKeyExpiresInDays, 0, "Days until "+what+" expires, 1-3650 (180 is recommended)")
	cmd.Flags().String(flagKeyExpiresAt, "", "When "+what+" expires: a date (YYYY-MM-DD, end of that day UTC) or an RFC 3339 time")
	cmd.Flags().Bool(flagKeyNeverExpires, false, "Make "+what+" never expire (valid until revoked or rotated)")
	cmd.MarkFlagsMutuallyExclusive(flagKeyExpiresInDays, flagKeyExpiresAt, flagKeyNeverExpires)
}

// addKeyLifetime copies the chosen API key lifetime into an admin API body.
// It leaves the body alone when no lifetime flag was given.
func addKeyLifetime(cmd *cobra.Command, body map[string]interface{}) error {
	f := cmd.Flags()
	switch {
	case f.Changed(flagKeyExpiresInDays):
		days, _ := f.GetInt(flagKeyExpiresInDays)
		if days < 1 || days > 3650 {
			return fmt.Errorf("--%s must be between 1 and 3650 (use --%s for no expiry)", flagKeyExpiresInDays, flagKeyNeverExpires)
		}
		body["apiKeyExpiresInDays"] = days
	case f.Changed(flagKeyExpiresAt):
		raw, _ := f.GetString(flagKeyExpiresAt)
		at, err := parseKeyExpiry(raw)
		if err != nil {
			return err
		}
		if !at.After(time.Now()) {
			return fmt.Errorf("--%s must be in the future", flagKeyExpiresAt)
		}
		body["apiKeyExpiresAt"] = at.UTC().Format(time.RFC3339)
	case f.Changed(flagKeyNeverExpires):
		if never, _ := f.GetBool(flagKeyNeverExpires); never {
			body["apiKeyExpiresInDays"] = nil
		}
	}
	return nil
}

// parseKeyExpiry accepts a date (the key works until the end of that day,
// UTC) or a full RFC 3339 time.
func parseKeyExpiry(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if d, err := time.Parse("2006-01-02", raw); err == nil {
		return d.Add(24*time.Hour - time.Second), nil
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("--%s must be a date (2027-03-31) or an RFC 3339 time (2027-03-31T12:00:00Z), got %q", flagKeyExpiresAt, raw)
}

func init() {
	addYesFlag(agentsDeleteCmd, "Delete the agent")
	agentsListCmd.Flags().String("search", "", "Search by name")

	agentsCreateCmd.Flags().String("name", "", "Agent name (required)")
	agentsCreateCmd.Flags().String("type", "", "Identity type: workload, private_key_jwt, aauth, custom, api_key or client_secret. Without it the agent is enrolled on this machine by code, with no stored secret")
	agentsCreateCmd.Flags().String("workload-provider", "", "With --type workload: github, aws, gcp, k8s, azure or custom")
	agentsCreateCmd.Flags().String("workload-identity", "", "With --type workload: the identity that the platform's token must carry, for example github:<owner>/<repo>:refs/heads/main")
	agentsCreateCmd.Flags().StringToString("workload-config", nil, "With --type workload: settings of the provider as key=value (repeatable)")
	agentsCreateCmd.Flags().String("host-label", "", "Without --type: label of this machine on the approval page")
	agentsCreateCmd.Flags().Bool("delegation", false, "Without --type: ask that the agent may act for users (same as --act-on-behalf)")
	agentsCreateCmd.Flags().String("agent-profile", "", "Without --type: name under which the enrollment is stored (default: LUMOAUTH_AGENT_PROFILE, else \"default\")")
	agentsCreateCmd.Flags().Bool("replace", false, "Without --type: replace the enrollment that is stored under this name")
	agentsCreateCmd.Flags().Bool("no-browser", false, "Without --type: do not open the approval link in a browser")
	agentsCreateCmd.Flags().String("description", "", "Agent description")
	agentsCreateCmd.Flags().StringSlice("capabilities", nil, "Agent capabilities")
	agentsCreateCmd.Flags().Bool("act-on-behalf", false, "Allow acting on behalf of users")
	addKeyLifetimeFlags(agentsCreateCmd, "the API key")

	agentsUpdateCmd.Flags().String("name", "", "Agent name")
	agentsUpdateCmd.Flags().String("description", "", "Agent description")
	agentsUpdateCmd.Flags().StringSlice("capabilities", nil, "Agent capabilities")
	addKeyLifetimeFlags(agentsUpdateCmd, "the current API key")

	addKeyLifetimeFlags(agentsRotateCredsCmd, "the new API key")

	agentsTokenCmd.Flags().Int("ttl", 0, "Token lifetime in seconds, 60-3600 (default 3600); up to 86400 together with --resource")
	agentsTokenCmd.Flags().StringSlice("scopes", nil, "Narrow the token to these agent capabilities")
	agentsTokenCmd.Flags().String("resource", "", "Bind the token to a registered MCP server (its Resource URI); the LumoAuth API then refuses the token")

	agentsCmd.AddCommand(
		agentsListCmd, agentsGetCmd, agentsCreateCmd, agentsUpdateCmd,
		agentsDeleteCmd, agentsEnableCmd, agentsSuspendCmd, agentsDeactivateCmd, agentsDisableCmd,
		agentsRotateCredsCmd, agentsTokenCmd,
	)
	rootCmd.AddCommand(agentsCmd)
}

// agentsCreateNoTypeMessage is the answer to `agents create` without --type
// where no person can approve a code (a script, a CI job).
func agentsCreateNoTypeMessage(name string) string {
	identity := "github:<owner>/<repo>:refs/heads/main"
	if repo, ref := os.Getenv("GITHUB_REPOSITORY"), os.Getenv("GITHUB_REF"); repo != "" && ref != "" {
		identity = "github:" + repo + ":" + ref
	}
	return fmt.Sprintf(`no --type, and no terminal: the default enrolls the agent on this machine by code, and a person must approve the code.
  In CI, use workload identity (nothing is stored; the job proves where it runs):
    lumo agents create --name %q --type workload --workload-provider github --workload-identity %q
  On a developer machine, run the same command in a terminal, or 'lumo agents enroll'.
  For a stored secret, ask for it by name: --type api_key or --type client_secret`, name, identity)
}

// addWorkloadBinding adds the workload identity fields of the admin API.
func addWorkloadBinding(cmd *cobra.Command, identityType string, body map[string]interface{}) error {
	provider, _ := cmd.Flags().GetString("workload-provider")
	identity, _ := cmd.Flags().GetString("workload-identity")
	cfg, _ := cmd.Flags().GetStringToString("workload-config")
	if provider == "" && identity == "" && len(cfg) == 0 {
		return nil
	}
	if identityType != "workload" {
		return fmt.Errorf("--workload-provider, --workload-identity and --workload-config need --type workload")
	}
	if provider != "" {
		body["workloadIdentityProvider"] = provider
	}
	if identity != "" {
		body["workloadIdentity"] = identity
	}
	if len(cfg) > 0 {
		body["workloadIdentityConfig"] = cfg
	}
	return nil
}
