package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/lumoauth/cli/internal/client"
	"github.com/lumoauth/cli/internal/output"
	"github.com/spf13/cobra"
)

// Shared pieces of the resource commands that were added with the agent
// security groups (approvals, MCP grants, agent budgets, Lumo Tether). A new
// group is one file that uses these: a list answer as a table, a JSON body
// from a file or stdin, a confirmation before a destructive action, the
// step-up header, and an error with its next step.

// pathID makes an id safe as one path segment.
func pathID(id string) string {
	return url.PathEscape(strings.TrimSpace(id))
}

// orgAPIPath is the path of an organization API route outside the Admin API,
// for client.Request: /orgs/<org>/api/v1<path>.
func orgAPIPath(c *client.Client, path string) string {
	return "/orgs/" + url.PathEscape(c.Config().OrgID) + "/api/v1" + path
}

// nextStepError adds the next step to an error. It unwraps to the original
// error, so the exit code and the JSON failure keep the HTTP status.
type nextStepError struct {
	err  error
	next string
}

func (e *nextStepError) Error() string { return e.err.Error() + "\n  Next: " + e.next }
func (e *nextStepError) Unwrap() error { return e.err }

// withNextStep returns err with a next step, or err itself when there is none.
func withNextStep(err error, next string) error {
	if err == nil || next == "" {
		return err
	}
	return &nextStepError{err: err, next: next}
}

// saidOtherwise is a refusal of the server that the CLI says in its own
// words. The refusal stays underneath, so the JSON form keeps its code,
// status and details, and the exit code follows the HTTP status.
type saidOtherwise struct {
	text    string
	refusal *client.APIError
}

func (e *saidOtherwise) Error() string { return e.text }
func (e *saidOtherwise) Unwrap() error { return e.refusal }

// ownHintError is an error with the hint of the command that returned it.
// The hint replaces the general hint of the refusal underneath, for a
// refusal where the command can name the exact next step.
type ownHintError struct {
	err  error
	hint string
}

func (e *ownHintError) Error() string { return e.err.Error() }
func (e *ownHintError) Unwrap() error { return e.err }

// listRows reads the `data` list of a list answer.
func listRows(resp json.RawMessage) ([]map[string]interface{}, error) {
	var parsed struct {
		Data []map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(resp, &parsed); err != nil {
		return nil, fmt.Errorf("unexpected list answer: %w", err)
	}
	return parsed.Data, nil
}

// dataObject reads the `data` object of a single-resource answer.
func dataObject(resp json.RawMessage) (map[string]interface{}, error) {
	var parsed struct {
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(resp, &parsed); err != nil {
		return nil, fmt.Errorf("unexpected answer: %w", err)
	}
	if parsed.Data == nil {
		return map[string]interface{}{}, nil
	}
	return parsed.Data, nil
}

// cell formats one value of a row for a table. A missing or null value is
// "-". A person object shows its email address, name or OS account.
func cell(row map[string]interface{}, key string) string {
	return cellValue(row[key])
}

func cellValue(v interface{}) string {
	switch t := v.(type) {
	case nil:
		return "-"
	case string:
		if t == "" {
			return "-"
		}
		return t
	case bool:
		if t {
			return "yes"
		}
		return "no"
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case []interface{}:
		if len(t) == 0 {
			return "-"
		}
		parts := make([]string, 0, len(t))
		for _, item := range t {
			parts = append(parts, cellValue(item))
		}
		return strings.Join(parts, ", ")
	case map[string]interface{}:
		for _, k := range []string{"email", "name", "os_user", "id"} {
			if s, ok := t[k].(string); ok && s != "" {
				return s
			}
		}
		return "-"
	}
	return fmt.Sprint(v)
}

// printRows prints a list answer: the answer as it came for -o json / yaml,
// or a table with one column per key. It returns the rows for callers that
// add a line after the table.
func printRows(p *output.Printer, resp json.RawMessage, headers, keys []string, widths map[string]int) ([]map[string]interface{}, error) {
	rows, err := listRows(resp)
	if err != nil {
		return nil, err
	}
	if !p.IsTable() {
		p.PrintResult(resp)
		return rows, nil
	}
	table := make([][]string, len(rows))
	for i, row := range rows {
		line := make([]string, len(keys))
		for j, key := range keys {
			line[j] = cell(row, key)
			if w := widths[key]; w > 0 {
				line[j] = truncate(line[j], w)
			}
		}
		table[i] = line
	}
	p.PrintTable(headers, table)
	printPageInfo(p, resp)
	return rows, nil
}

// printPageInfo prints "page x of y" under a table when the answer has pages,
// or the cursor of the next page when the list uses cursors.
func printPageInfo(p *output.Printer, resp json.RawMessage) {
	var parsed struct {
		Meta *struct {
			Total      int `json:"total"`
			Page       int `json:"page"`
			TotalPages int `json:"totalPages"`
		} `json:"meta"`
		NextCursor string `json:"next_cursor"`
	}
	if json.Unmarshal(resp, &parsed) != nil {
		return
	}
	if parsed.Meta != nil {
		p.PrintPagination(parsed.Meta.Total, parsed.Meta.Page, parsed.Meta.TotalPages)
	}
	if parsed.NextCursor != "" {
		p.PrintNote("More rows follow. Pass --cursor " + parsed.NextCursor)
	}
}

// readJSONObject reads a JSON object from a file, or from stdin when path is
// "-". The text is checked here, so that a typing error is reported with
// the file name and never reaches the server.
func readJSONObject(path string) (map[string]interface{}, error) {
	var raw []byte
	var err error
	source := path
	if path == "-" {
		source = "stdin"
		raw, err = io.ReadAll(os.Stdin)
	} else {
		raw, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", source, err)
	}
	var obj map[string]interface{}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("%s is not a JSON object: %w", source, err)
	}
	if obj == nil {
		return nil, fmt.Errorf("%s is not a JSON object", source)
	}
	return obj, nil
}

// addYesFlag adds --yes to a command that asks before it acts.
func addYesFlag(cmd *cobra.Command, what string) {
	cmd.Flags().BoolP("yes", "y", false, what+" without asking for confirmation")
}

// confirmAction asks before a destructive action. On a terminal it prompts.
// Without a terminal it refuses unless --yes was given, as the other
// destructive commands do. It returns false when the person said no.
func confirmAction(cmd *cobra.Command, question, refusal string) (bool, error) {
	if yes, _ := cmd.Flags().GetBool("yes"); yes {
		return true, nil
	}
	if !isInteractive() {
		return false, fmt.Errorf("%s without confirmation; re-run with --yes", refusal)
	}
	if !isYes(promptString(question + " [y/N]: ")) {
		fmt.Fprintln(os.Stderr, "Aborted.")
		return false, nil
	}
	return true, nil
}

// addStepUpFlag adds --mfa-challenge to a command whose route needs a recent
// sign-in when the caller is a person.
func addStepUpFlag(cmd *cobra.Command) {
	cmd.Flags().String("mfa-challenge", "", "Id of an approved step_up MFA challenge (needed with 'lumo login' tokens)")
}

// withStepUp sends the challenge of --mfa-challenge when one was given.
func withStepUp(cmd *cobra.Command, c *client.Client) *client.Client {
	if challenge, _ := cmd.Flags().GetString("mfa-challenge"); challenge != "" {
		return c.WithHeader("X-MFA-Challenge", challenge)
	}
	return c
}

// printChanged prints the answer of a write: as it came for -o json / yaml,
// or one success line in a terminal.
func printChanged(p *output.Printer, resp json.RawMessage, done string) {
	if !p.IsTable() {
		p.PrintResult(resp)
		return
	}
	p.PrintSuccess(done)
}
