package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/lumoauth/cli/internal/client"
	"github.com/lumoauth/cli/internal/config"
	"github.com/lumoauth/cli/internal/output"
	"github.com/spf13/cobra"
)

var (
	flagAPIKey   string
	flagOrgID    string
	flagBaseURL  string
	flagFormat   string
	flagProfile  string
	flagInsecure bool
	flagQuiet    bool
	flagVerbose  bool
)

// Exit codes, stable for scripts and CI:
//
//	0 success · 1 general failure · 2 authentication/authorization
//	3 not found · 4 invalid input (400/409/422) · 5 rate limited
const (
	ExitOK        = 0
	ExitGeneral   = 1
	ExitAuth      = 2
	ExitNotFound  = 3
	ExitInput     = 4
	ExitRateLimit = 5
)

// rootCmd represents the base command.
var rootCmd = &cobra.Command{
	Use:   "lumo",
	Short: "LumoAuth CLI: control what your agents may do, and manage your organization",
	Long: `LumoAuth CLI manages one organization at a time: its AI agents and MCP
servers, the rules and limits for them, the requests that wait for a person,
and the users, applications, roles, settings and audit logs around them.

Get started:
  lumo init                       create a starter: an agent or an MCP server
  lumo login --org acme-corp      browser sign-in (OAuth 2.0 device flow)
  lumo next                       your next step, and why a request was refused
  lumo agents list                any resource command; -o json for scripts

No account needed:
  lumo mcp doctor <url>           check the authorization of any MCP server
  lumo migrate assess --from auth0 --file users.json
                                  report on an export of another identity provider

Credentials (both are stateless: no cookie, sent on every call):
  • lumo login      a per-user token that carries the 'admin' scope by default;
                    narrow it with --scope for least privilege.
  • API key         LUMOAUTH_API_KEY / --api-key / 'lumo config set api_key' for
                    CI and scripts. Keys are checked per resource: a key with
                    admin:users:read can list users and nothing else.

Raw access:
  lumo api GET /users             paths are relative to the Admin API
  lumo api GET /orgs/acme/api/v1/me   absolute API paths work too

Exit codes: 0 ok · 1 error · 2 auth · 3 not found · 4 invalid input · 5 rate limited`,
	SilenceUsage:  true,
	SilenceErrors: true,
	// PersistentPreRun runs after flag parsing for every subcommand — the
	// earliest point where the --profile flag value is known. The config
	// package resolves the active profile as flag > LUMOAUTH_PROFILE env >
	// current_profile in ~/.lumoauth/credentials.yaml.
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		config.SetProfileOverride(flagProfile)
		client.SetUserAgent("lumo-cli/" + Version)
	},
}

// The groups of `lumo --help`, in the order in which they are shown. The
// first group holds what a team reaches first: its agents and their tools.
const (
	groupAgents = "agents"
	groupPeople = "people"
	groupOrg    = "organization"
	groupTool   = "tool"
)

var commandGroups = []*cobra.Group{
	{ID: groupAgents, Title: "Agents and tools:"},
	{ID: groupPeople, Title: "People and applications:"},
	{ID: groupOrg, Title: "Organization:"},
	{ID: groupTool, Title: "This tool:"},
}

// commandGroupOf names the group of every top-level command. A command that
// is missing here fails TestEveryTopLevelCommandHasAHelpGroup.
var commandGroupOf = map[string]string{
	"agents": groupAgents, "mcp": groupAgents, "approvals": groupAgents, "limits": groupAgents,
	"records": groupAgents, "jit": groupAgents, "tether": groupAgents, "next": groupAgents,
	"attention": groupAgents, "init": groupAgents,

	"users": groupPeople, "groups": groupPeople, "roles": groupPeople, "permissions": groupPeople,
	"identities": groupPeople, "apps": groupPeople, "sessions": groupPeople, "tokens": groupPeople,
	"mfa": groupPeople, "social": groupPeople,

	"org": groupOrg, "settings": groupOrg, "logs": groupOrg, "webhooks": groupOrg,
	"tunnel": groupOrg, "sandbox": groupOrg, "dev": groupOrg, "migrate": groupOrg, "api": groupOrg,

	"login": groupTool, "logout": groupTool, "whoami": groupTool, "doctor": groupTool,
	"profile": groupTool, "config": groupTool, "upgrade": groupTool, "version": groupTool,
	"completion": groupTool, "help": groupTool,
}

var groupCommandsOnce sync.Once

// groupCommands puts every top-level command in its help group. It runs
// before the first command, when every file has registered its commands.
func groupCommands() {
	groupCommandsOnce.Do(func() {
		rootCmd.AddGroup(commandGroups...)
		rootCmd.SetHelpCommandGroupID(groupTool)
		for _, c := range rootCmd.Commands() {
			if id, ok := commandGroupOf[c.Name()]; ok {
				c.GroupID = id
			}
		}
	})
}

// Execute runs the root command.
func Execute() {
	groupCommands()
	err := rootCmd.Execute()
	if err == nil {
		return
	}
	reportError(getPrinter(), err, os.Stderr)
	os.Exit(exitCode(err))
}

// reportError prints a failed command's error. The "Error:" line (and the
// hint) always go to stderr, so that a script that captures stdout, as in
// X=$(lumo … -o json), still shows why it failed. In JSON mode the
// structured error object is also printed on stdout, where scripts and
// agents that parse the output expect it (documented contract).
func reportError(p *output.Printer, err error, stderr io.Writer) {
	hint := errorHint(err)
	if p.IsJSON() {
		p.PrintFailure(failureFromError(err, hint))
	}
	fmt.Fprintf(stderr, "Error: %s\n", err)
	if hint != "" {
		fmt.Fprintf(stderr, "Hint:  %s\n", hint)
	}
}

// errorHint returns the actionable next step for an error, if any.
func errorHint(err error) string {
	var own *ownHintError
	if errors.As(err, &own) {
		return own.hint
	}
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		return apiErr.Hint()
	}
	return ""
}

func failureFromError(err error, hint string) output.Failure {
	f := output.Failure{Message: err.Error(), Hint: hint}
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		f.Status = apiErr.StatusCode
		f.Code = apiErr.Code
		f.Details = apiErr.Details
	}
	return f
}

func exitCode(err error) int {
	if errors.Is(err, config.ErrNotAuthenticated) {
		return ExitAuth
	}
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) {
		return ExitGeneral
	}
	switch {
	case apiErr.StatusCode == 401 || apiErr.StatusCode == 403:
		return ExitAuth
	case apiErr.StatusCode == 404:
		return ExitNotFound
	case apiErr.StatusCode == 400 || apiErr.StatusCode == 409 || apiErr.StatusCode == 422:
		return ExitInput
	case apiErr.StatusCode == 429:
		return ExitRateLimit
	}
	return ExitGeneral
}

func init() {
	pf := rootCmd.PersistentFlags()
	pf.StringVar(&flagAPIKey, "api-key", "", "Organization API key lmk_… (overrides LUMOAUTH_API_KEY)")
	pf.StringVar(&flagOrgID, "org", "", "Organization slug (overrides LUMOAUTH_ORG_ID and the active profile)")
	// Kept for existing scripts; --org is the documented spelling.
	pf.StringVar(&flagOrgID, "org-id", "", "Alias of --org")
	_ = pf.MarkHidden("org-id")
	pf.StringVar(&flagBaseURL, "base-url", "", "Base URL (overrides LUMOAUTH_URL)")
	pf.StringVar(&flagProfile, "profile", "", "Named credentials profile (overrides LUMOAUTH_PROFILE and current_profile)")
	pf.StringVarP(&flagFormat, "output", "o", "", "Output format: table, json, yaml (default: table in a terminal, json when piped)")
	pf.BoolVar(&flagInsecure, "insecure", false, "Skip TLS certificate verification (local dev only)")
	pf.BoolVarP(&flagQuiet, "quiet", "q", false, "Suppress non-essential output")
	pf.BoolVarP(&flagVerbose, "verbose", "v", false, "Enable verbose output")
}

// getConfig loads and validates the configuration.
func getConfig() (*config.Config, error) {
	return config.Load(flagAPIKey, flagOrgID, flagBaseURL, flagFormat, flagInsecure)
}

// getConfigValidated loads config and validates required fields.
func getConfigValidated() (*config.Config, error) {
	cfg, err := getConfig()
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// getClient creates an authenticated API client.
func getClient() (*client.Client, error) {
	cfg, err := getConfigValidated()
	if err != nil {
		return nil, err
	}
	return client.New(cfg), nil
}

// getPrinter returns an output printer for the current format settings.
func getPrinter() *output.Printer {
	fileFormat := ""
	if flagFormat == "" && config.Env(config.EnvOutputFormat) == "" {
		if fc, _ := config.LoadFromFile(); fc != nil {
			fileFormat = fc.Format
		}
	}
	return output.NewPrinter(resolveOutputFormat(flagFormat, config.Env(config.EnvOutputFormat), fileFormat), flagQuiet)
}

// resolveOutputFormat picks the output format: the -o flag, then
// LUMOAUTH_OUTPUT_FORMAT, then `format` in config.yaml. Only the flag can force
// a table into a pipe: "table" from the environment or the config file (which
// `lumo config init` writes) is the default, so it still becomes JSON when
// stdout is not a terminal. An empty result means "auto".
func resolveOutputFormat(flag, env, file string) string {
	if f := strings.TrimSpace(flag); f != "" {
		return f
	}
	for _, v := range []string{env, file} {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if strings.EqualFold(v, "table") {
			return ""
		}
		return v
	}
	return ""
}
