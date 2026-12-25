package cmd

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/lumoauth/cli/internal/agentkey"
	"github.com/lumoauth/cli/internal/client"
	"github.com/lumoauth/cli/internal/config"
	"github.com/lumoauth/cli/internal/enrollment"
	"github.com/spf13/cobra"
)

// `lumo agents enroll`: an agent identity for this machine with no secret
// to store. The machine creates a key pair, a signed-in person approves a
// code on the portal page, and the private key stays in a 0600 file here.
// The agent then gets DPoP-bound tokens only: a copied token is useless
// without the key.

var agentsEnrollCmd = &cobra.Command{
	Use:   "enroll",
	Short: "Give this machine an agent identity with no stored secret",
	Long: `Enroll an agent on this machine by code. No API key and no client secret
is created.

  1. The CLI creates a key pair on this machine and sends only the public
     key, with the capabilities that the agent asks for.
  2. It shows a link, a code and the fingerprint of the key. A person who is
     signed in to the organization opens the link, compares the fingerprint,
     ticks the capabilities to grant, and approves.
  3. The CLI stores the private key in a file that only your account can
     read (mode 0600), next to a JSON file with the agent's id and issuer.

The command needs no sign-in of its own: the approval is the sign-in. The
person who approves becomes the owner of the agent.

The agent gets DPoP-bound tokens only (RFC 9449), so a token that leaks
does not work without the key on this machine. The LumoAuth SDKs load the
stored enrollment by themselves: an agent client that gets no credential
reads it from the same files. 'lumo mcp test' and 'lumo mcp doctor --agent'
use it too.

The private key is never printed and never leaves this machine.

In CI there is no person to approve and no disk to keep a key on. Use
workload identity there: the job proves where it runs with the token of its
platform. See 'lumo agents create --help'.`,
	Example: `  lumo agents enroll --org "$LUMOAUTH_ORG_ID" --name "invoice-bot" --capabilities invoices:read,invoices:send
  lumo agents enroll --capabilities documents:read --agent-profile staging`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runAgentsEnroll(cmd)
	},
}

func machineName() string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "this machine"
}

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// enrollConfig loads the deployment and the organization. No credential is
// needed for an enrollment.
func enrollConfig() (*config.Config, error) {
	cfg, err := getConfig()
	if err != nil {
		return nil, err
	}
	if cfg.OrgID == "" {
		return nil, fmt.Errorf("no organization: pass --org <organization-id> or set %s", config.EnvOrgID)
	}
	if cfg.BaseURL == "" {
		return nil, fmt.Errorf("no deployment address: set %s", config.EnvURL)
	}
	return cfg, nil
}

func runAgentsEnroll(cmd *cobra.Command) error {
	f := cmd.Flags()
	cfg, err := enrollConfig()
	if err != nil {
		return err
	}
	profileFlag, _ := f.GetString("agent-profile")
	profile, err := enrollment.ProfileName(profileFlag)
	if err != nil {
		return err
	}
	replace, _ := f.GetBool("replace")
	if existing, err := enrollment.Exists(cfg.BaseURL, cfg.OrgID, profile); err != nil {
		return err
	} else if existing != "" && !replace {
		return fmt.Errorf("an enrollment is stored already (%s).\n  Use it as it is, enroll a second agent with --agent-profile <name>, or replace it with --replace", existing)
	}

	scopes, _ := f.GetStringSlice("capabilities")
	capabilities, err := enrollment.ParseCapabilities(scopes)
	if err != nil {
		return err
	}
	name, _ := f.GetString("name")
	if strings.TrimSpace(name) == "" {
		name = "lumo on " + machineName()
	}
	hostLabel, _ := f.GetString("host-label")
	if hostLabel == "" {
		hostLabel = machineName()
	}
	delegation, _ := f.GetBool("delegation")
	if f.Lookup("act-on-behalf") != nil {
		if v, _ := f.GetBool("act-on-behalf"); v {
			delegation = true
		}
	}

	key, err := agentkey.Generate()
	if err != nil {
		return err
	}
	hc := client.NewHTTPClient(cfg.Insecure, 30*time.Second)
	started, err := enrollment.Start(hc, key, enrollment.Request{
		BaseURL: cfg.BaseURL, OrgID: cfg.OrgID, Name: cut(name, 100), Host: "other", HostLabel: cut(hostLabel, 100),
		Capabilities: capabilities, Delegation: delegation,
	})
	if err != nil {
		return enrollStartError(err, cfg)
	}

	link := started.VerificationURIComplete
	if link == "" {
		link = started.VerificationURI
	}
	fmt.Fprintf(os.Stderr, "\nOpen this link while you are signed in to the organization:\n  %s\n\n", link)
	fmt.Fprintf(os.Stderr, "Code:            %s\n", started.UserCode)
	fmt.Fprintf(os.Stderr, "Key fingerprint: %s\n", started.KeyFingerprint)
	fmt.Fprintf(os.Stderr, "Approve only when the page shows the same fingerprint.\n\n")
	if noBrowser, _ := f.GetBool("no-browser"); !noBrowser && isInteractive() {
		_ = openBrowser(link)
	}
	fmt.Fprintf(os.Stderr, "Waiting for the approval (the code is valid for %d minutes)…\n", started.ExpiresIn/60)

	result, err := started.Wait(hc, time.Sleep)
	if err != nil {
		switch {
		case errors.Is(err, enrollment.ErrDenied):
			return errors.New("the enrollment was refused on the approval page. Nothing was stored")
		case errors.Is(err, enrollment.ErrExpired):
			return errors.New("nobody approved the code in time. Nothing was stored; run the command again for a new code")
		}
		return err
	}
	stored, err := enrollment.Save(cfg.BaseURL, cfg.OrgID, profile, key, result, replace, time.Now())
	if err != nil {
		return fmt.Errorf("the enrollment was approved, but it could not be stored: %w.\n  The approval is used up. Delete agent %s in the portal and enroll again", err, result.AgentID)
	}

	p := getPrinter()
	if !p.IsTable() {
		p.PrintResult(enrollmentView(stored))
		return nil
	}
	p.PrintSuccess(fmt.Sprintf("Agent %s is enrolled on this machine", stored.AgentID))
	fmt.Printf("  Granted capabilities: %s\n", firstNonEmpty(strings.Join(stored.Capabilities, ", "), "none"))
	fmt.Printf("  Key file (mode 0600): %s\n", stored.KeyPath())
	fmt.Printf("  Agent in the portal:  %s\n", stored.AgentURL)
	fmt.Println()
	fmt.Println("  No secret was created. The agent's tokens are bound to keys of this machine.")
	fmt.Println("  In code, an agent client of a LumoAuth SDK with no credential loads this enrollment.")
	fmt.Printf("  Try it: lumo mcp doctor <resource-url> --agent %s\n", stored.AgentID)
	return nil
}

// enrollStartError adds the next step to the refusals that a person can
// act on.
func enrollStartError(err error, cfg *config.Config) error {
	var apiErr *enrollment.APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch {
	case apiErr.Status == http.StatusNotFound:
		return fmt.Errorf("the organization %q was not found at %s. Check --org", cfg.OrgID, cfg.BaseURL)
	case apiErr.Status == http.StatusTooManyRequests:
		return fmt.Errorf("too many enrollment requests from this address. Wait a minute and run the command again")
	}
	return fmt.Errorf("the enrollment could not start: %w", err)
}

// enrollmentView is the public part of a stored enrollment, for output.
func enrollmentView(s *enrollment.Stored) map[string]interface{} {
	return map[string]interface{}{
		"agent_id": s.AgentID, "profile": s.Profile, "base_url": s.BaseURL, "org_id": s.Org(), "issuer": s.Issuer,
		"key_id": s.KeyID, "key_fingerprint": agentkey.FormatFingerprint(s.KeyID), "capabilities": s.Capabilities,
		"can_act_on_behalf_of_users": s.CanActOnBehalfOfUsers, "agent_url": s.AgentURL, "enrolled_at": s.EnrolledAt,
		"file": s.JSONPath(), "key_file": s.KeyPath(),
	}
}

var agentsEnrollmentsCmd = &cobra.Command{
	Use:   "enrollments",
	Short: "List the agents that are enrolled on this machine",
	Long: `List the enrollments that are stored on this machine (under LUMOAUTH_HOME,
by default ~/.lumoauth/agents). The list shows public values only.`,
	Example: `  lumo agents enrollments
  lumo agents enrollments -o json | jq -r '.[0].agent_id'`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		found, problems := enrollment.List()
		for _, problem := range problems {
			fmt.Fprintf(os.Stderr, "warning: %v\n", problem)
		}
		p := getPrinter()
		if !p.IsTable() {
			views := make([]map[string]interface{}, 0, len(found))
			for _, s := range found {
				views = append(views, enrollmentView(s))
			}
			p.PrintResult(views)
			return nil
		}
		if len(found) == 0 {
			fmt.Printf("No agent is enrolled on this machine (%s). Run 'lumo agents enroll'.\n", enrollment.Home())
			return nil
		}
		rows := make([][]string, len(found))
		for i, s := range found {
			rows[i] = []string{s.AgentID, s.Profile, firstNonEmpty(s.Org(), "(custom domain)"), s.BaseURL, agentkey.FormatFingerprint(s.KeyID), s.EnrolledAt}
		}
		p.PrintTable([]string{"Agent ID", "Profile", "Organization", "Deployment", "Key fingerprint", "Enrolled"}, rows)
		return nil
	},
}

var agentsEnrollmentsDeleteCmd = &cobra.Command{
	Use:   "delete <agent-id>",
	Short: "Delete a stored enrollment and its key from this machine",
	Long: `Delete the two files of an enrollment from this machine: the JSON file and
the private key. The agent stays registered in LumoAuth; without the key
nobody can sign in as it. To remove the agent as well, delete it in the
portal or with 'lumo agents delete'.

The command asks for confirmation on a terminal and needs --yes in a script.`,
	Example: `  lumo agents enrollments delete "$(lumo agents enrollments -o json | jq -r '.[0].agent_id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		found, _ := enrollment.List()
		for _, s := range found {
			if s.AgentID != args[0] {
				continue
			}
			ok, err := confirmAction(cmd,
				fmt.Sprintf("Delete the enrollment and the private key of agent %s from this machine? The key cannot be restored.", s.AgentID),
				"refusing to delete the enrollment of "+s.AgentID)
			if err != nil || !ok {
				return err
			}
			if err := enrollment.Remove(s); err != nil {
				return err
			}
			getPrinter().PrintSuccess(fmt.Sprintf("Enrollment of %s deleted from this machine (%s)", s.AgentID, s.JSONPath()))
			return nil
		}
		return fmt.Errorf("no enrollment of agent %s is stored on this machine. Run 'lumo agents enrollments' for the list", args[0])
	},
}

func init() {
	addYesFlag(agentsEnrollmentsDeleteCmd, "Delete the enrollment")
	f := agentsEnrollCmd.Flags()
	f.String("name", "", "Name of the agent (default: \"lumo on <machine name>\")")
	f.StringSlice("capabilities", nil, "Capabilities that the agent asks for, as <resource>:<action> (comma-separated; required)")
	f.String("host-label", "", "Label of this machine on the approval page (default: the machine name)")
	f.Bool("delegation", false, "Ask that the agent may act for users of the organization")
	f.String("agent-profile", "", "Name under which the enrollment is stored (default: LUMOAUTH_AGENT_PROFILE, else \"default\")")
	f.Bool("replace", false, "Replace the enrollment that is stored under this name")
	f.Bool("no-browser", false, "Do not open the link in a browser")
	agentsEnrollmentsCmd.AddCommand(agentsEnrollmentsDeleteCmd)
	agentsCmd.AddCommand(agentsEnrollCmd, agentsEnrollmentsCmd)
}
