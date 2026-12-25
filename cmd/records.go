package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/lumoauth/cli/internal/client"
	"github.com/spf13/cobra"
)

// `lumo records`: the signed action records of AI agents. Admin API:
//
//	GET /action-records                 list, newest first
//	GET /action-records/{recordId}      one record with the records that continue it
//	GET /action-records/export          the records of one task or one trace as a signed file
//
// `lumo records verify` (records_verify.go) checks an export file with public
// keys only and needs no sign-in.

var recordsCmd = &cobra.Command{
	Use:     "records",
	Aliases: []string{"record", "action-records"},
	Short:   "Read, export and verify the signed action records of AI agents",
	Long: `LumoAuth writes one signed action record for each decision that it makes
about an AI agent: a token, an answer of the Ask API, a tool authorization, a
just-in-time request, an approval. It writes one more record for each tool
call that an agent reports afterwards. Every record names the record before
it, so a later change can be detected.

  lumo records list      the records, newest first
  lumo records show      one record with the records that continue it
  lumo records export    the records of one task or one trace as a signed file
  lumo records verify    check an export file on your own computer

list, show and export read the Admin API. They need the audit.view
permission, and an API key needs the scope admin:audit:read. verify needs no
sign-in.

A record holds identifiers, names of actions and results. It never holds
prompt text or the arguments of a tool call.`,
}

const (
	recordEvents  = "token.issued, token.refused, ask, mcp.tool, jit.request, jit.decision, jit.token, approval.request, approval.decision, grant.redeem, limit, tool_call"
	recordResults = "issued, allowed, denied, pending, approved, refused, expired, succeeded, failed, not_run, reported"
)

// The filters of GET /action-records: flag name, then query parameter.
var recordListFilters = [][2]string{
	{"agent", "agentId"}, {"event", "event"}, {"result", "result"}, {"kind", "kind"},
	{"trace", "traceId"}, {"task", "taskId"}, {"grant-id", "grantId"}, {"from", "from"}, {"to", "to"},
}

// A grantId is "<type>:<id>" of an approval or of a just-in-time request.
var recordGrantIDRe = regexp.MustCompile(`^(approval|jit_request):[^\s:]+$`)

var recordsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List action records, newest first",
	Long: `List the action records of the organization, newest first.

A record of the kind "decision" is LumoAuth's own statement. A record of the
kind "report" holds what an agent or an MCP server sent after a tool call;
LumoAuth did not see the call run.

--grant-id gives every record of one approval or of one just-in-time
request, from the request to the reported outcome: the request, the answer
of the person, each use that the agent redeemed (grant.redeem) and the
reports of the tool calls. It takes the grantId of a record, for example
approval:57.

A request record keeps the result "pending", because a signed record never
changes. When the answer was recorded later, the list shows it after an
arrow, for example "pending -> approved". In JSON it is the member outcome.

--from and --to take an ISO 8601 date and time, for example
2026-12-24T09:00:00Z. --trace takes the 32 hexadecimal characters of a W3C
trace id. An answer holds at most --limit records. When older records
follow, the command prints the --before value of the next page.

A record that is older than the audit retention period of the plan is not
listed.`,
	Example: `  lumo records list --result denied --limit 20`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		q := url.Values{}
		for _, filter := range recordListFilters {
			if v, _ := cmd.Flags().GetString(filter[0]); strings.TrimSpace(v) != "" {
				q.Set(filter[1], strings.TrimSpace(v))
			}
		}
		// The server answers a grant id of another form with an empty list,
		// which reads as "this approval has no records".
		if grant := q.Get("grantId"); grant != "" && !recordGrantIDRe.MatchString(grant) {
			return fmt.Errorf("--grant-id takes the grantId of a record, approval:<id> or jit_request:<id>, got %q. 'lumo records list -o json' shows it for each record of an approval", grant)
		}
		// The server corrects a number outside the range without a word, so
		// the command refuses it here.
		if cmd.Flags().Changed("limit") {
			limit, _ := cmd.Flags().GetInt("limit")
			if limit < 1 || limit > 200 {
				return fmt.Errorf("--limit is a number from 1 to 200, got %d", limit)
			}
			q.Set("limit", strconv.Itoa(limit))
		}
		if cmd.Flags().Changed("before") {
			before, _ := cmd.Flags().GetInt64("before")
			if before < 1 {
				return fmt.Errorf("--before is the seq of a record, a number from 1, got %d", before)
			}
			q.Set("before", strconv.FormatInt(before, 10))
		}

		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get("/action-records", q)
		if err != nil {
			return err
		}
		return printRecordList(resp)
	},
}

// recordResult is the result of a record for a list. The signed result of a
// request stays "pending"; the answer that was recorded later follows it.
func recordResult(row map[string]interface{}) string {
	result := recordValue(row["result"])
	if outcome, ok := row["outcome"].(map[string]interface{}); ok {
		if later, _ := outcome["result"].(string); later != "" {
			return result + " -> " + later
		}
	}
	return result
}

func printRecordList(resp json.RawMessage) error {
	p := getPrinter()
	if !p.IsTable() {
		p.PrintResult(resp)
		return nil
	}
	var parsed struct {
		Data       []map[string]interface{} `json:"data"`
		NextBefore *int64                   `json:"nextBefore"`
		Waiting    int                      `json:"waiting"`
	}
	if err := json.Unmarshal(resp, &parsed); err != nil {
		return fmt.Errorf("unexpected list answer: %w", err)
	}
	table := make([][]string, len(parsed.Data))
	for i, row := range parsed.Data {
		record, _ := row["record"].(map[string]interface{})
		table[i] = []string{
			recordCell(row["id"], 40),
			recordCell(row["seq"], 20),
			recordCell(row["recordedAt"], 32),
			recordCell(row["event"], 24),
			recordCell(recordResult(row), 28),
			recordCell(row["agentId"], 28),
			recordCell(recordTarget(record), 56),
			// Whole ids: a cut id cannot be given to --task or --grant-id.
			recordCell(row["taskId"], 64),
			recordCell(row["grantId"], 64),
		}
	}
	p.PrintTable([]string{"Record ID", "Seq", "Recorded", "Event", "Result", "Agent", "Target", "Task", "Grant"}, table)
	if parsed.NextBefore != nil {
		p.PrintNote(fmt.Sprintf("Older records follow. Pass --before %d for the next page.", *parsed.NextBefore))
	}
	if parsed.Waiting > 0 {
		p.PrintNote(fmt.Sprintf("Stored records that wait for a position in the chain: %d. The list holds them a moment later.", parsed.Waiting))
	}
	return nil
}

// recordCell is cell() for text that agents and callers chose: it is cleaned
// for a terminal and cut to max characters.
func recordCell(v interface{}, max int) string {
	return safeText(cellValue(v), max)
}

// recordTarget names what a decision is about, from identifiers only: the
// tool of an MCP server, an action, an audience or a scope.
func recordTarget(record map[string]interface{}) string {
	target, _ := record["target"].(map[string]interface{})
	text := func(name string) string {
		s, _ := target[name].(string)
		return s
	}
	switch {
	case text("tool") != "" && text("mcp_server") != "":
		return text("mcp_server") + " / " + text("tool")
	case text("tool") != "":
		return text("tool")
	case text("action") != "":
		return text("action")
	case text("audience") != "":
		return text("audience")
	}
	return text("scope")
}

var recordIDRe = regexp.MustCompile(`^act_[0-9a-f]{24}$`)

var recordsShowCmd = &cobra.Command{
	Use:     "show <record-id>",
	Aliases: []string{"get"},
	Short:   "Show one action record and the records that continue it",
	Long: `Show one action record: who or what decided, about which action, and with
which result. Under "What followed" the command lists the records that name
this record as their ref: the answer of a person, and the outcome that the
agent reported.

A record is named by its record id (act_ and 24 hexadecimal characters). The
response header Lumo-Action-Id and 'lumo records list' give the ids.
-o json returns the record with its signed form (jws).`,
	Example: `  lumo records show "$(lumo records list -o json | jq -r '.data[0].id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id := strings.TrimSpace(args[0])
		if !recordIDRe.MatchString(id) {
			return fmt.Errorf("%q is not a record id. A record id is act_ followed by 24 hexadecimal characters; 'lumo records list' shows the ids", safeText(args[0], 60))
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get(fmt.Sprintf("/action-records/%s", pathID(id)), nil)
		if err != nil {
			return recordsNotFoundStep(err, "'lumo records list' shows the ids. A record that is older than the audit retention period of the plan is no longer returned.")
		}
		return printRecord(resp)
	},
}

// recordsNotFoundStep adds a next step to a 404.
func recordsNotFoundStep(err error, next string) error {
	var apiErr *client.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == 404 {
		return withNextStep(err, next)
	}
	return err
}

func printRecord(resp json.RawMessage) error {
	p := getPrinter()
	if !p.IsTable() {
		p.PrintResult(resp)
		return nil
	}
	var parsed struct {
		Data    map[string]interface{}   `json:"data"`
		Related []map[string]interface{} `json:"related"`
	}
	if err := json.Unmarshal(resp, &parsed); err != nil || parsed.Data == nil {
		return errors.New("unexpected answer: it holds no record")
	}
	data := parsed.Data
	record, _ := data["record"].(map[string]interface{})
	line := func(label string, value interface{}) {
		if text := recordValue(value); text != "" {
			fmt.Printf("%-13s %s\n", label+":", safeText(text, 400))
		}
	}
	line("Record", data["id"])
	line("Seq", data["seq"])
	line("Time", record["time"])
	switch data["kind"] {
	case "decision":
		line("Kind", "decision (LumoAuth decided and wrote the record)")
	case "report":
		line("Kind", "report (sent after a tool call; LumoAuth did not see the call run)")
	default:
		line("Kind", data["kind"])
	}
	line("Event", data["event"])
	line("Result", data["result"])
	if outcome, ok := data["outcome"].(map[string]interface{}); ok && outcome["result"] != nil {
		line("Outcome", fmt.Sprintf("%s, recorded %s in the record %s", recordValue(outcome["result"]), recordValue(outcome["recordedAt"]), recordValue(outcome["recordId"])))
	} else if data["result"] == "pending" {
		line("Outcome", "no answer is recorded yet")
	}
	line("Agent", data["agentId"])
	line("User", record["user"])
	line("Actor chain", record["act"])
	line("Asked by", record["asked_by"])
	line("Target", record["target"])
	line("Grant", record["grant"])
	line("Grant ID", data["grantId"])
	line("Decision", record["decision"])
	line("Token", record["token"])
	line("Limits", record["limits"])
	line("Reported", record["reported"])
	line("Task", data["taskId"])
	line("Trace", record["trace"])
	line("Arguments", record["arguments_digest"])
	line("Audit entry", record["audit_id"])
	line("Continues", data["ref"])
	if data["signed"] == true {
		line("Signed", "yes, with the key "+recordValue(data["kid"]))
	} else {
		line("Signed", "not yet: the signature is added a moment after the decision")
	}
	line("Previous", record["prev"])
	line("Hash", data["recordHash"])

	fmt.Println()
	if len(parsed.Related) == 0 {
		fmt.Println("What followed: no record continues this one.")
		return nil
	}
	fmt.Println("What followed:")
	table := make([][]string, len(parsed.Related))
	for i, row := range parsed.Related {
		related, _ := row["record"].(map[string]interface{})
		reported, _ := related["reported"].(map[string]interface{})
		table[i] = []string{
			recordCell(row["id"], 40),
			recordCell(row["seq"], 20),
			recordCell(row["recordedAt"], 32),
			recordCell(row["event"], 24),
			recordCell(row["result"], 16),
			recordCell(reported["by"], 16),
		}
	}
	p.PrintTable([]string{"Record ID", "Seq", "Recorded", "Event", "Result", "Reported by"}, table)
	return nil
}

// recordValue writes one member of a record on one line: text and numbers as
// they are, an object as name=value pairs in the order of the names.
func recordValue(v interface{}) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case map[string]interface{}:
		names := make([]string, 0, len(t))
		for name := range t {
			names = append(names, name)
		}
		sort.Strings(names)
		parts := make([]string, 0, len(names))
		for _, name := range names {
			value := recordValue(t[name])
			if _, nested := t[name].(map[string]interface{}); nested {
				value = "{" + value + "}"
			}
			parts = append(parts, name+"="+value)
		}
		return strings.Join(parts, ", ")
	}
	return cellValue(v)
}

var recordsExportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export the action records of one task or one trace as a signed file",
	Long: `Export the action records of one task or one trace as one signed JSON file.
Give --task, --trace or both.

The file holds the records in chain order, each with its own signature. It
also holds a signed manifest with the number of records and a digest of the
set. 'lumo records verify' checks the file on any computer.

--file writes the export to a new file that only your account can read (mode
0600). The command does not replace an existing file unless you add --force.
Without --file the export goes to standard output, byte for byte as LumoAuth
sent it.

An export holds at most 2,000 records. LumoAuth writes every export to the
audit log as action_records.exported.`,
	Example: `  lumo records export --task "$(lumo records list -o json | jq -r '[.data[] | select(.taskId != null)][0].taskId')" --file action-records.json`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		task, _ := cmd.Flags().GetString("task")
		trace, _ := cmd.Flags().GetString("trace")
		path, _ := cmd.Flags().GetString("file")
		force, _ := cmd.Flags().GetBool("force")
		task, trace = strings.TrimSpace(task), strings.TrimSpace(trace)
		if task == "" && trace == "" {
			return errors.New("give --task or --trace: an export holds the records of one task or one trace. 'lumo records list' shows both ids of a record")
		}
		// Asked before the request: every export is written to the audit log.
		if path != "" && !force {
			if _, err := os.Lstat(path); err == nil {
				return exportFileExists(path)
			}
		}
		q := url.Values{}
		if task != "" {
			q.Set("taskId", task)
		}
		if trace != "" {
			q.Set("traceId", trace)
		}

		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get("/action-records/export", q)
		if err != nil {
			return recordsNotFoundStep(err, "check the task id or the trace id with 'lumo records list --task …' or '--trace …'.")
		}
		if path == "" {
			_, err := os.Stdout.Write(resp)
			return err
		}
		if err := writeExportFile(path, resp, force); err != nil {
			return err
		}

		var parsed struct {
			Manifest struct {
				Org      string `json:"org"`
				Count    int    `json:"count"`
				FirstSeq int64  `json:"first_seq"`
				LastSeq  int64  `json:"last_seq"`
			} `json:"manifest"`
		}
		_ = json.Unmarshal(resp, &parsed)
		p := getPrinter()
		if !p.IsTable() {
			p.PrintResult(map[string]interface{}{
				"file":         path,
				"organization": parsed.Manifest.Org,
				"count":        parsed.Manifest.Count,
				"first_seq":    parsed.Manifest.FirstSeq,
				"last_seq":     parsed.Manifest.LastSeq,
			})
			return nil
		}
		p.PrintSuccess(fmt.Sprintf("Wrote the export to %[4]s (records: %[1]d, seq %[2]d to %[3]d)", parsed.Manifest.Count, parsed.Manifest.FirstSeq, parsed.Manifest.LastSeq, path))
		p.PrintNote("Check the file with: lumo records verify " + shellWord(path))
		return nil
	},
}

func exportFileExists(path string) error {
	return fmt.Errorf("%s exists already. Choose another file name, or add --force to replace the file", path)
}

// writeExportFile writes the export to a file that only the owner can read.
// Without force it creates the file and fails when the name is taken.
func writeExportFile(path string, data []byte, force bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return exportFileExists(path)
		}
		return fmt.Errorf("cannot write %s: %w", path, err)
	}
	// A file that existed keeps its mode, so the mode is set before the
	// records are written.
	if force {
		err = f.Chmod(0o600)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		if !force {
			_ = os.Remove(path)
		}
		return fmt.Errorf("cannot write %s: %w", path, err)
	}
	return nil
}

var shellPlainRe = regexp.MustCompile(`^[A-Za-z0-9_./:@%+=-]+$`)

// shellWord quotes a file name for a command line that a person can paste.
func shellWord(s string) string {
	if shellPlainRe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func init() {
	lf := recordsListCmd.Flags()
	lf.String("agent", "", "Only records of this agent (agt_…)")
	lf.String("event", "", "Only this event: "+recordEvents)
	lf.String("result", "", "Only this result: "+recordResults)
	lf.String("kind", "", "Only this kind: decision (LumoAuth decided) or report (sent after a tool call)")
	lf.String("trace", "", "Only records of this trace (32 hexadecimal characters)")
	lf.String("task", "", "Only records of this task")
	lf.String("grant-id", "", "Only records of this approval or just-in-time request: the grantId of a record (approval:<id> or jit_request:<id>)")
	lf.String("from", "", "Only records written at or after this time (ISO 8601)")
	lf.String("to", "", "Only records written at or before this time (ISO 8601)")
	lf.Int("limit", 50, "Records in one answer (1 to 200)")
	lf.Int64("before", 0, "Only records with a lower seq: the next older page")

	ef := recordsExportCmd.Flags()
	ef.String("task", "", "Export the records of this task")
	ef.String("trace", "", "Export the records of this trace (32 hexadecimal characters)")
	ef.StringP("file", "f", "", "Write the export to this new file (mode 0600) and not to standard output")
	ef.Bool("force", false, "Replace the file of --file when it exists")

	recordsCmd.AddCommand(recordsListCmd, recordsShowCmd, recordsExportCmd)
	rootCmd.AddCommand(recordsCmd)
}
