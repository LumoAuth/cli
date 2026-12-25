package cmd

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

var webhooksCmd = &cobra.Command{
	Use:     "webhooks",
	Aliases: []string{"webhook", "wh"},
	Short:   "Manage webhooks",
	Long:    "List, create, update, delete and test webhooks for event notifications.",
}

var webhooksListCmd = &cobra.Command{
	Use:   "list",
	Short: "List all webhooks",
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		q := url.Values{}
		if v, _ := cmd.Flags().GetInt("page"); v > 0 {
			q.Set("page", fmt.Sprintf("%d", v))
		}

		resp, err := c.Get("/webhooks", q)
		if err != nil {
			return err
		}

		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}

		var result struct {
			Data []struct {
				ID     interface{} `json:"id"`
				URL    string      `json:"url"`
				Events []string    `json:"events"`
				Active bool        `json:"isActive"`
			} `json:"data"`
		}
		json.Unmarshal(resp, &result)

		rows := make([][]string, len(result.Data))
		for i, w := range result.Data {
			evts := truncate(fmt.Sprintf("%v", w.Events), 40)
			rows[i] = []string{fmt.Sprintf("%v", w.ID), truncate(w.URL, 45), evts, boolIcon(w.Active)}
		}
		p.PrintTable([]string{"ID", "URL", "Events", "Active"}, rows)
		return nil
	},
}

var webhooksGetCmd = &cobra.Command{
	Use:   "get <webhook-id>",
	Short: "Get webhook details",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()
		resp, err := c.Get(fmt.Sprintf("/webhooks/%s", args[0]), nil)
		if err != nil {
			return err
		}
		p.PrintResult(json.RawMessage(resp))
		return nil
	},
}

var webhooksCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a new webhook",
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		webhookURL, _ := cmd.Flags().GetString("url")
		if webhookURL == "" {
			return fmt.Errorf("--url is required")
		}
		events, _ := cmd.Flags().GetStringSlice("events")
		if len(events) == 0 {
			return fmt.Errorf("--events is required")
		}

		// LumoAuth generates the signing secret and stores no description, so
		// --secret and --description are deprecated and not sent.
		body := map[string]interface{}{
			"url":    webhookURL,
			"events": events,
		}

		resp, err := c.Post("/webhooks", body)
		if err != nil {
			return err
		}
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		// The create response is the only place where the signing secret
		// appears, so a table must show it too.
		var created struct {
			Data struct {
				ID     interface{} `json:"id"`
				Secret string      `json:"secret"`
			} `json:"data"`
		}
		_ = json.Unmarshal(resp, &created)
		p.PrintSuccess(fmt.Sprintf("Webhook %v created", created.Data.ID))
		if created.Data.Secret != "" {
			fmt.Printf("Signing secret: %s\n", created.Data.Secret)
			p.PrintNote("Store the signing secret now to verify webhook signatures. LumoAuth does not show it again.")
		}
		return nil
	},
}

var webhooksUpdateCmd = &cobra.Command{
	Use:   "update <webhook-id>",
	Short: "Update a webhook",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		body := map[string]interface{}{}
		if v, _ := cmd.Flags().GetString("url"); v != "" {
			body["url"] = v
		}
		if v, _ := cmd.Flags().GetStringSlice("events"); len(v) > 0 {
			body["events"] = v
		}
		// The API refuses a new URL for a signed webhook unless a new signing
		// secret is asked for in the same request.
		if v, _ := cmd.Flags().GetBool("rotate-secret"); v {
			body["rotateSecret"] = true
		}
		if len(body) == 0 {
			return fmt.Errorf("no fields to update: pass --url, --events or --rotate-secret")
		}

		resp, err := c.Patch(fmt.Sprintf("/webhooks/%s", args[0]), body)
		if err != nil {
			return err
		}
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		// A rotation returns the new signing secret once, so a table must show it.
		var updated struct {
			Data struct {
				Secret string `json:"secret"`
			} `json:"data"`
		}
		_ = json.Unmarshal(resp, &updated)
		p.PrintSuccess("Webhook updated")
		if updated.Data.Secret != "" {
			fmt.Printf("Signing secret: %s\n", updated.Data.Secret)
			p.PrintNote("Store the signing secret now to verify webhook signatures. LumoAuth does not show it again.")
		}
		return nil
	},
}

var webhooksDeleteCmd = &cobra.Command{
	Use:   "delete <webhook-id>",
	Short: "Delete a webhook",
	Long: `Delete a webhook. LumoAuth sends it no more events.

The command asks for confirmation on a terminal and needs --yes in a script.`,
	Example: `  lumo webhooks delete "$(lumo webhooks list -o json | jq -r '.data[0].id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()
		ok, err := confirmDelete(cmd, c, "webhook", args[0], fmt.Sprintf("/webhooks/%s", args[0]), "url", "name")
		if err != nil || !ok {
			return err
		}
		resp, err := c.Delete(fmt.Sprintf("/webhooks/%s", args[0]))
		if err != nil {
			return err
		}
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		p.PrintSuccess("Webhook deleted")
		return nil
	},
}

var webhooksTestCmd = &cobra.Command{
	Use:   "test <webhook-id>",
	Short: "Send a test event to a webhook now",
	Long: `Send one webhook.test event to the webhook's URL now. It has the same body
envelope, headers and signature as any other event and is recorded in the
delivery history ('lumo webhooks deliveries list'). A failed test is not
retried.

Exit code: 0 when the receiver answered 2xx, 1 when it answered anything
else or could not be reached.`,
	Example: `  lumo webhooks test 42`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()
		resp, err := c.Post(fmt.Sprintf("/webhooks/%s/test", url.PathEscape(args[0])), nil)
		if err != nil {
			// No answer from the receiver at all is a 502 with the delivery id.
			return err
		}
		ok, line := webhookTestOutcome(args[0], resp)
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
		} else if ok {
			p.PrintSuccess(line)
		} else {
			fmt.Fprintln(os.Stderr, "✗ "+line)
		}
		if !ok {
			os.Exit(ExitGeneral)
		}
		return nil
	},
}

// webhookTestOutcome reads the answer of POST /webhooks/{id}/test: a
// receiver answer outside 2xx is HTTP 200 with success: false.
func webhookTestOutcome(webhookID string, resp []byte) (bool, string) {
	var r struct {
		Success    bool   `json:"success"`
		StatusCode *int   `json:"statusCode"`
		DeliveryID string `json:"deliveryId"`
	}
	if err := json.Unmarshal(resp, &r); err != nil {
		return false, "unexpected answer: " + strings.TrimSpace(string(resp))
	}
	status := "no answer"
	if r.StatusCode != nil {
		status = fmt.Sprintf("HTTP %d", *r.StatusCode)
	}
	if r.Success {
		return true, fmt.Sprintf("Test event delivered: the receiver answered %s (delivery %s)", status, r.DeliveryID)
	}
	return false, fmt.Sprintf("Test event not accepted: the receiver answered %s. Details: lumo webhooks deliveries get %s %s", status, webhookID, r.DeliveryID)
}

func init() {
	addYesFlag(webhooksDeleteCmd, "Delete the webhook")
	webhooksListCmd.Flags().Int("page", 1, "Page number")

	webhooksCreateCmd.Flags().String("url", "", "Webhook URL (required)")
	webhooksCreateCmd.Flags().StringSlice("events", nil, "Event types to subscribe to (required)")
	webhooksCreateCmd.Flags().String("description", "", "Webhook description")
	webhooksCreateCmd.Flags().String("secret", "", "Webhook signing secret")
	_ = webhooksCreateCmd.Flags().MarkDeprecated("description", "the API does not store a webhook description; the flag is ignored")
	_ = webhooksCreateCmd.Flags().MarkDeprecated("secret", "LumoAuth generates the signing secret and prints it once; the flag is ignored")

	webhooksUpdateCmd.Flags().String("url", "", "Webhook URL (a new URL needs --rotate-secret when the webhook has a signing secret)")
	webhooksUpdateCmd.Flags().StringSlice("events", nil, "Event types")
	webhooksUpdateCmd.Flags().Bool("rotate-secret", false, "Issue a new signing secret (required with --url for a signed webhook); it is printed once")
	webhooksUpdateCmd.Flags().String("description", "", "Webhook description")
	_ = webhooksUpdateCmd.Flags().MarkDeprecated("description", "the API does not store a webhook description; the flag is ignored")

	webhooksCmd.AddCommand(webhooksListCmd, webhooksGetCmd, webhooksCreateCmd, webhooksUpdateCmd, webhooksDeleteCmd, webhooksTestCmd)
	rootCmd.AddCommand(webhooksCmd)
}
