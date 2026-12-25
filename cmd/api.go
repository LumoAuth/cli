package cmd

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

var apiCmd = &cobra.Command{
	Use:   "api <METHOD> <PATH> [--data '{...}'] [--query k=v ...]",
	Short: "Make raw API requests (paths are relative to the Admin API)",
	Long: `Make an HTTP request to any LumoAuth endpoint with the CLI's credentials.

Paths are resolved the way you would expect:
  /users                      → /orgs/<org>/api/v1/admin/users      (Admin API)
  /orgs/<org>/api/v1/me       → as given                            (absolute API path)
  /api/v1/authz/check         → as given                            (global API)
  --raw /anything             → <base-url>/anything

A DELETE request deletes what the path names. On a terminal the command
asks before it sends one; in a script it needs --yes, as the delete commands
of the CLI do.

The response is printed as returned (JSON), or rendered as a table in a terminal.
A body that is not JSON, such as a CSV export, is printed unchanged in every
output format. Use -o json in scripts; the exit code follows the HTTP status
(see 'lumo --help').

Examples:
  lumo api GET /users --query search=jane --query limit=5
  lumo api POST /roles --data '{"name":"Editor"}'
  lumo api PATCH /organization --data '{"settings":{"allow_root_admin_login":false}}'
  lumo api GET /orgs/acme-corp/api/v1/.well-known/openid-configuration
  lumo api DELETE /users/01JF3K… --yes`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		// The person typed the path: a 404 hint explains path resolution.
		c = c.WithTypedPaths()

		method := strings.ToUpper(args[0])
		path := args[1]

		var body interface{}
		data, _ := cmd.Flags().GetString("data")
		if data != "" {
			var parsed interface{}
			if err := json.Unmarshal([]byte(data), &parsed); err != nil {
				return fmt.Errorf("invalid JSON in --data: %w", err)
			}
			body = parsed
		}

		query := url.Values{}
		pairs, _ := cmd.Flags().GetStringArray("query")
		for _, pair := range pairs {
			k, v, ok := strings.Cut(pair, "=")
			if !ok || k == "" {
				return fmt.Errorf("--query expects key=value, got %q", pair)
			}
			query.Add(k, v)
		}

		raw, _ := cmd.Flags().GetBool("raw")
		// The same rule as the delete commands: a question on a terminal,
		// --yes in a script. Asked after the arguments were checked and
		// before anything is sent.
		if method == "DELETE" {
			where := "organization " + c.Config().OrgID
			if raw || c.Config().OrgID == "" {
				where = c.Config().BaseURL
			}
			ok, err := confirmAction(cmd,
				fmt.Sprintf("Send DELETE %s (%s)? This deletes what the path names.", path, where),
				fmt.Sprintf("refusing to send DELETE %s", path))
			if err != nil || !ok {
				return err
			}
		}
		var resp json.RawMessage
		if raw {
			if len(query) > 0 {
				path += "?" + query.Encode()
			}
			resp, err = c.RawRequest(method, path, body)
		} else {
			resp, err = c.Request(method, path, query, body)
		}
		if err != nil {
			return err
		}

		p := getPrinter()
		if len(strings.TrimSpace(string(resp))) == 0 {
			p.PrintSuccess(fmt.Sprintf("%s %s", method, path))
			return nil
		}
		p.PrintResult(resp)
		return nil
	},
}

func init() {
	apiCmd.Flags().StringP("data", "d", "", "JSON request body")
	apiCmd.Flags().StringArrayP("query", "Q", nil, "Query parameter key=value (repeatable)")
	apiCmd.Flags().Bool("raw", false, "Treat PATH as relative to the base URL, not the Admin API")
	addYesFlag(apiCmd, "Send a DELETE request")
	rootCmd.AddCommand(apiCmd)
}
