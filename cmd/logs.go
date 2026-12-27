package cmd

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
)

var logsCmd = &cobra.Command{
	Use:     "logs",
	Aliases: []string{"audit-logs", "audit"},
	Short:   "View audit logs",
	Long:    "List, view, and export organization audit logs.",
}

// Filters of GET /admin/audit-logs, which the export takes too.
const auditFilterHelp = `Filters (all optional, combined with AND):
  --event-type   event type, e.g. user.login or login.failed
  --action       action, a short verb that LumoAuth derives from the event
                 type: login, logout, authenticate, challenge, verify,
                 create, read, update, delete, grant, revoke, authorize,
                 export, import.
                 Many event types have no action (agent.tool_call.reported,
                 for example): filter those with --event-type
  --user         the actor: the user, agent or API key that did it
  --target       the target: the user, application or other resource that
                 the event is about. A failed sign-in has no actor; the
                 person is its target, so find a person's failed sign-ins
                 with --target <user-id> --event-type login.failed
  --target-type  type of the target, e.g. user
  --search       text in the event type, message, error message, actor id,
                 actor name, target name, client id or trace ID
                 (letter case does not matter)
  --severity     info, warning or error
  --status       success, failure, pending or partial
  --ip           source address or network (entries store the network)
  --trace-id     entries written by requests of one W3C trace: the 32 hex
                 characters of a traceparent header (a whole traceparent
                 value works too)
  --from, --to   time range (ISO 8601)`

var logsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List audit log entries",
	Long:  "List audit log entries, newest first.\n\n" + auditFilterHelp,
	Example: `  lumo logs list --event-type login.failed --target 01a21fbf-117f-7f50-97f6-a67f8ebb537f
  lumo logs list --user 01a21fbf-117f-7f50-97f6-a67f8ebb537f --from 2026-11-01
  lumo logs list --search invoice --status failure`,
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		q, err := auditFilterQuery(cmd)
		if err != nil {
			return err
		}
		if v, _ := cmd.Flags().GetInt("page"); v > 0 {
			q.Set("page", fmt.Sprintf("%d", v))
		}
		if v, _ := cmd.Flags().GetInt("limit"); v > 0 {
			q.Set("limit", fmt.Sprintf("%d", v))
		}

		resp, err := c.Get("/audit-logs", q)
		if err != nil {
			return err
		}

		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}

		var result struct {
			Data []struct {
				ID         interface{} `json:"id"`
				EventType  string      `json:"eventType"`
				Status     string      `json:"status"`
				ActorName  string      `json:"actorName"`
				ActorID    string      `json:"actorId"`
				TargetName string      `json:"targetName"`
				TargetID   string      `json:"targetId"`
				IP         string      `json:"ipAddress"`
				CreatedAt  string      `json:"createdAt"`
			} `json:"data"`
			Meta struct {
				Total      int `json:"total"`
				Page       int `json:"page"`
				TotalPages int `json:"totalPages"`
			} `json:"meta"`
		}
		json.Unmarshal(resp, &result)

		rows := make([][]string, len(result.Data))
		for i, l := range result.Data {
			actor := l.ActorName
			if actor == "" {
				actor = l.ActorID
			}
			target := l.TargetName
			if target == "" {
				target = l.TargetID
			}
			rows[i] = []string{
				fmt.Sprintf("%v", l.ID),
				l.EventType,
				l.Status,
				actor,
				truncate(target, 40),
				l.IP,
				l.CreatedAt,
			}
		}
		p.PrintTable([]string{"ID", "Event", "Status", "Actor", "Target", "IP", "Time"}, rows)
		p.PrintPagination(result.Meta.Total, result.Meta.Page, result.Meta.TotalPages)
		return nil
	},
}

var logsGetCmd = &cobra.Command{
	Use:   "get <log-id>",
	Short: "Get audit log entry details",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()
		resp, err := c.Get(fmt.Sprintf("/audit-logs/%s", args[0]), nil)
		if err != nil {
			return err
		}
		p.PrintResult(json.RawMessage(resp))
		return nil
	},
}

var logsStatsCmd = &cobra.Command{
	Use:   "stats",
	Short: "Get audit log statistics",
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		q := url.Values{}
		if v, _ := cmd.Flags().GetString("from"); v != "" {
			q.Set("from", v)
		}
		if v, _ := cmd.Flags().GetString("to"); v != "" {
			q.Set("to", v)
		}

		resp, err := c.Get("/audit-logs/stats", q)
		if err != nil {
			return err
		}
		p.PrintResult(json.RawMessage(resp))
		return nil
	},
}

var logsExportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export audit logs",
	Long: `Export audit log entries as JSON (default) or CSV, at most 10,000 per
request. The export takes the same filters as 'lumo logs list', so the file
holds what the list shows.

` + auditFilterHelp,
	Example: `  lumo logs export --export-format csv --event-type login.failed --from 2026-11-01 > failed.csv`,
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}

		q, err := auditFilterQuery(cmd)
		if err != nil {
			return err
		}
		if v, _ := cmd.Flags().GetString("export-format"); v != "" {
			q.Set("format", v)
		}

		resp, header, err := c.GetWithHeader("/audit-logs/export", q)
		if err != nil {
			return err
		}

		// Export outputs raw data; the warning goes to stderr, not into the file.
		fmt.Print(string(resp))
		warnIfTruncated(header)
		return nil
	},
}

func exportTruncated(header http.Header) bool {
	return header.Get("X-Export-Truncated") == "true"
}

func warnIfTruncated(header http.Header) {
	if exportTruncated(header) {
		fmt.Fprintln(os.Stderr, "Warning: more than 10,000 entries match. This export holds the newest ones only. Export shorter periods with --from and --to to get the rest.")
	}
}

// addAuditFilterFlags adds the filters of the audit log list, shared by
// 'logs list' and 'logs export'.
func addAuditFilterFlags(cmd *cobra.Command) {
	cmd.Flags().String("event-type", "", "Filter by event type (e.g. user.login, login.failed)")
	cmd.Flags().String("action", "", "Filter by action, a short verb: login, logout, authenticate, challenge, verify, create, read, update, delete, grant, revoke, authorize, export or import (an event type such as user.created goes to --event-type)")
	cmd.Flags().String("user", "", "Filter by the actor (user, agent or API key id); a failed sign-in has no actor: use --target")
	cmd.Flags().String("target", "", "Filter by the target id: the user or resource that the event is about (a failed sign-in's person)")
	cmd.Flags().String("target-type", "", "Filter by the type of the target (e.g. user)")
	cmd.Flags().String("search", "", "Text in the event type, message, error, actor, target name, client id or trace ID (letter case does not matter)")
	cmd.Flags().String("severity", "", "Filter by severity: info, warning or error")
	cmd.Flags().String("status", "", "Filter by result: success, failure, pending or partial")
	cmd.Flags().String("ip", "", "Filter by source address or network")
	cmd.Flags().String("trace-id", "", "Filter by W3C trace ID (32 hex characters, or a whole traceparent value)")
	cmd.Flags().String("from", "", "Start date (ISO 8601)")
	cmd.Flags().String("to", "", "End date (ISO 8601)")
}

var (
	traceIDPattern     = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
	traceparentPattern = regexp.MustCompile(`^[0-9a-fA-F]{2}-([0-9a-fA-F]{32})-[0-9a-fA-F]{16}-[0-9a-fA-F]{2}$`)
)

// auditTraceID accepts a W3C trace ID or a whole traceparent value and
// returns the trace ID in lower case, as the server stores it.
func auditTraceID(v string) (string, error) {
	v = strings.TrimSpace(v)
	if m := traceparentPattern.FindStringSubmatch(v); m != nil {
		v = m[1]
	}
	if !traceIDPattern.MatchString(v) {
		return "", fmt.Errorf("--trace-id takes the 32 hex characters of a W3C trace ID (or a whole traceparent value), got %q", v)
	}
	return strings.ToLower(v), nil
}

// auditFilterQuery maps the filter flags to the API's query parameters.
//
// The API matches `action` exactly against the entry's action, a short verb
// that the server derives from the event type (login, create, update,
// delete, grant, revoke, …; null when none fits). An action never contains
// a dot, so a dotted --action is an event type given to the wrong flag: it
// could only ever find nothing, and is refused here.
func auditFilterQuery(cmd *cobra.Command) (url.Values, error) {
	if v, _ := cmd.Flags().GetString("action"); strings.Contains(v, ".") {
		return nil, fmt.Errorf("--action takes an action such as login, create, update or delete; %q is an event type: use --event-type %s", v, v)
	}
	q := url.Values{}
	if v, _ := cmd.Flags().GetString("trace-id"); v != "" {
		id, err := auditTraceID(v)
		if err != nil {
			return nil, err
		}
		q.Set("traceId", id)
	}
	for flag, param := range map[string]string{
		"event-type":  "eventType",
		"action":      "action",
		"user":        "userId",
		"target":      "targetId",
		"target-type": "targetType",
		"search":      "search",
		"severity":    "severity",
		"status":      "status",
		"ip":          "ipAddress",
		"from":        "from",
		"to":          "to",
	} {
		if v, _ := cmd.Flags().GetString(flag); v != "" {
			q.Set(param, v)
		}
	}
	return q, nil
}

func init() {
	addAuditFilterFlags(logsListCmd)
	logsListCmd.Flags().Int("page", 1, "Page number")
	logsListCmd.Flags().Int("limit", 25, "Results per page")

	logsStatsCmd.Flags().String("from", "", "Start date")
	logsStatsCmd.Flags().String("to", "", "End date")

	addAuditFilterFlags(logsExportCmd)
	logsExportCmd.Flags().String("export-format", "json", "Export format: json, csv")

	logsCmd.AddCommand(logsListCmd, logsGetCmd, logsStatsCmd, logsExportCmd)
	rootCmd.AddCommand(logsCmd)
}
