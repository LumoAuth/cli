package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode"

	"github.com/lumoauth/cli/internal/client"
	"github.com/spf13/cobra"
)

// `lumo next` and `lumo attention`: the answers of the portal's home in the
// terminal. `lumo next` prints the next step that the portal shows the
// signed-in person, with the cause and the fix of a refused request.
// `lumo attention` lists the findings of "Needs attention".
//
// Routes: GET /next-steps, GET /attention/findings,
// GET /attention/findings/{id}, GET /attention/summary.
//
// Text of a card or a finding can hold names that people chose and values
// that came with a refused request. It is printed as text, with control
// characters removed, so that it cannot move the cursor or recolor the
// terminal.

type nextStepFact struct {
	Label     string `json:"label"`
	Value     string `json:"value"`
	Type      string `json:"type"`
	Untrusted bool   `json:"untrusted"`
}

type nextStepLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

type nextStepCard struct {
	Key     string         `json:"key"`
	Kind    string         `json:"kind"`
	Title   string         `json:"title"`
	Body    string         `json:"body"`
	Cause   string         `json:"cause"`
	Fix     string         `json:"fix"`
	Facts   []nextStepFact `json:"facts"`
	Action  *nextStepLink  `json:"action"`
	DocsURL string         `json:"docsUrl"`
	Subject *struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"subject"`
}

type nextStepsAnswer struct {
	Data struct {
		Main   *nextStepCard  `json:"main"`
		Others []nextStepCard `json:"others"`
	} `json:"data"`
}

var nextCmd = &cobra.Command{
	Use:   "next",
	Short: "Show your next step, and why a request was refused",
	Long: `Prints what the home page of the portal shows you: your next step, and up
to two other things that are worth a look.

When LumoAuth refused a sign-in, a token request or a connection, the next
step explains it: the cause, the fix, what the request sent next to what is
registered, and the page of the portal where you change it. A value that is
marked "from the request" came with the refused request. Compare it with
what is registered before you copy it into a setting.

The command changes nothing. It needs the scope admin:analytics:read and
one permission to look at something in the portal. With an API key you see
the steps of the account that created the key.`,
	Example: `  lumo next
  lumo next --json | jq -r '.data.main.fix'`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get("/next-steps", nil)
		if err != nil {
			return err
		}
		if printedAsData(cmd, resp) {
			return nil
		}
		var answer nextStepsAnswer
		if err := json.Unmarshal(resp, &answer); err != nil {
			return fmt.Errorf("the answer of the server is not readable: %w", err)
		}
		printNextSteps(os.Stdout, answer)
		return nil
	},
}

// printedAsData prints the answer of the API as it came, for --json and for
// every output format except the table. It reports whether it printed.
func printedAsData(cmd *cobra.Command, resp json.RawMessage) bool {
	asJSON, _ := cmd.Flags().GetBool("json")
	p := getPrinter()
	switch {
	case asJSON:
		var out interface{}
		if err := json.Unmarshal(resp, &out); err != nil {
			fmt.Println(string(resp))
			return true
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return true
	case !p.IsTable():
		p.PrintResult(json.RawMessage(resp))
		return true
	}
	return false
}

// plainText removes what a terminal would act on (control characters, the
// characters that reorder text) and joins the lines of a text into one.
func plainText(s string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			space = true
			continue
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}

func printNextSteps(out io.Writer, answer nextStepsAnswer) {
	main := answer.Data.Main
	if main == nil {
		fmt.Fprintln(out, "No next step is open.")
		fmt.Fprintln(out, "LumoAuth shows one here when it refuses a request, or when a part of the setup is not finished.")
		return
	}
	fmt.Fprintf(out, "Your next step: %s\n", plainText(main.Title))
	if body := plainText(main.Body); body != "" {
		fmt.Fprintf(out, "  %s\n", body)
	}
	if main.Cause != "" || main.Fix != "" || len(main.Facts) > 0 {
		fmt.Fprintln(out)
	}
	if cause := plainText(main.Cause); cause != "" {
		fmt.Fprintf(out, "  Cause:  %s\n", cause)
	}
	if fix := plainText(main.Fix); fix != "" {
		fmt.Fprintf(out, "  Fix:    %s\n", fix)
	}
	for _, fact := range main.Facts {
		label := plainText(fact.Label)
		if fact.Untrusted {
			label += " (from the request)"
		}
		fmt.Fprintf(out, "  %s: %s\n", label, plainText(fact.Value))
	}
	if main.Action != nil && main.Action.URL != "" {
		fmt.Fprintf(out, "\n  %s:\n  %s\n", plainText(main.Action.Label), plainText(main.Action.URL))
	}
	if main.DocsURL != "" {
		fmt.Fprintf(out, "  Guide: %s\n", plainText(main.DocsURL))
	}
	if len(answer.Data.Others) == 0 {
		return
	}
	fmt.Fprintln(out, "\nAlso worth a look:")
	for _, card := range answer.Data.Others {
		line := "  - " + plainText(card.Title)
		if card.Action != nil && card.Action.URL != "" {
			line += "  " + plainText(card.Action.URL)
		}
		fmt.Fprintln(out, line)
	}
}

// stuckTip is the short form of a next step that explains a refused request
// or a thing that stopped working: what `lumo doctor` and `lumo mcp test`
// print when a run fails.
type stuckTip struct {
	Key   string
	Title string
	Cause string
	Fix   string
	URL   string
}

// tipsShown holds the keys of the tips that this run printed: a tip is
// printed at most once per run.
var tipsShown = map[string]bool{}

// stuckTipOf asks the server for the next step and returns it when it is of
// kind "refused" or "broken" and this run did not print it yet. With about,
// the step must be about one of these things (the id of an MCP server, an
// agent or an application): a command that tested one thing does not print
// the step of another. It returns nil in every other case, also for a server
// without the route (404), for a credential without the scope or the
// permission (401, 403) and for a server that cannot be reached: a tip is an
// extra, and never an error of its own.
func stuckTipOf(c *client.Client, about ...string) *stuckTip {
	if c.AuthMethod() == client.AuthToken {
		// A login whose scopes are known and cannot read the next steps:
		// the server would only refuse the question.
		cr := c.Credentials()
		if len(cr.Scopes) > 0 && !cr.HasScope("admin") && !cr.HasScope("admin:analytics:read") {
			return nil
		}
	}
	resp, err := c.Get("/next-steps", nil)
	if err != nil {
		return nil
	}
	var answer nextStepsAnswer
	if err := json.Unmarshal(resp, &answer); err != nil {
		return nil
	}
	main := answer.Data.Main
	if main == nil || (main.Kind != "refused" && main.Kind != "broken") || main.Key == "" || tipsShown[main.Key] {
		return nil
	}
	if len(about) > 0 {
		named := false
		for _, id := range about {
			named = named || (main.Subject != nil && id != "" && main.Subject.ID == id)
		}
		if !named {
			return nil
		}
	}
	tipsShown[main.Key] = true
	tip := &stuckTip{Key: main.Key, Title: plainText(main.Title), Cause: plainText(main.Cause), Fix: plainText(main.Fix)}
	if main.Action != nil {
		tip.URL = plainText(main.Action.URL)
	}
	return tip
}

// headline is the first line of a tip: what was refused and why.
func (t *stuckTip) headline() string {
	if t.Cause == "" {
		return t.Title
	}
	return t.Title + ": " + t.Cause
}

// advice is the second line of a tip: the fix and where to make it.
func (t *stuckTip) advice() string {
	parts := make([]string, 0, 2)
	if t.Fix != "" {
		parts = append(parts, t.Fix)
	}
	if t.URL != "" {
		parts = append(parts, t.URL)
	}
	if len(parts) == 0 {
		return "Run 'lumo next' for the details"
	}
	return strings.Join(parts, " ")
}

// printStuckTip prints the tip, when there is one, in two lines.
func printStuckTip(out io.Writer, c *client.Client, about ...string) {
	tip := stuckTipOf(c, about...)
	if tip == nil {
		return
	}
	fmt.Fprintf(out, "  LumoAuth: %s\n", tip.headline())
	fmt.Fprintf(out, "  → %s\n", tip.advice())
}

var attentionCmd = &cobra.Command{
	Use:   "attention",
	Short: "List the security findings that need your attention",
	Long: `Lists the findings of "Needs attention" that you are asked about: changes
that widened access, and settings that are weaker than they should be. The
most severe finding comes first.

You see a finding when you hold the permission for the thing that it is
about. When the organization has other administrators, a change that you
made yourself is shown to them.

'lumo attention show <id>' prints one finding with its facts and with what
you can do about it. 'lumo attention summary' prints the security score.

The commands change nothing. They need the scope admin:analytics:read.`,
	Example: `  lumo attention
  lumo attention --severity high
  lumo attention --status resolved --limit 50`,
	Args: cobra.NoArgs,
	RunE: runAttentionList,
}

var attentionListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List the findings (the same as 'lumo attention')",
	Args:    cobra.NoArgs,
	RunE:    runAttentionList,
}

func runAttentionList(cmd *cobra.Command, args []string) error {
	q := url.Values{}
	if status, _ := cmd.Flags().GetString("status"); status != "" {
		if status != "open" && status != "expected" && status != "resolved" {
			return fmt.Errorf("--status must be open, expected or resolved")
		}
		q.Set("status", status)
	}
	if severity, _ := cmd.Flags().GetString("severity"); severity != "" {
		if severity != "critical" && severity != "high" && severity != "medium" && severity != "low" {
			return fmt.Errorf("--severity must be critical, high, medium or low")
		}
		q.Set("severity", severity)
	}
	if cmd.Flags().Changed("limit") {
		limit, _ := cmd.Flags().GetInt("limit")
		if limit < 1 || limit > 100 {
			return fmt.Errorf("--limit must be between 1 and 100")
		}
		q.Set("limit", strconv.Itoa(limit))
	}
	if cmd.Flags().Changed("page") {
		page, _ := cmd.Flags().GetInt("page")
		if page < 1 {
			return fmt.Errorf("--page must be 1 or more")
		}
		q.Set("page", strconv.Itoa(page))
	}
	c, err := getClient()
	if err != nil {
		return err
	}
	resp, err := c.Get("/attention/findings", q)
	if err != nil {
		return err
	}
	if printedAsData(cmd, resp) {
		return nil
	}
	rows, err := listRows(resp)
	if err != nil {
		return err
	}
	p := getPrinter()
	if len(rows) == 0 {
		if q.Get("status") == "" || q.Get("status") == "open" {
			p.PrintNote("Nothing needs your attention.")
		} else {
			p.PrintNote("No findings.")
		}
		return nil
	}
	table := make([][]string, 0, len(rows))
	for _, row := range rows {
		about := "-"
		if subject, ok := row["subject"].(map[string]interface{}); ok {
			about = plainText(cell(subject, "type"))
			if name := plainText(cell(subject, "name")); name != "-" {
				about += " " + name
			}
		}
		title := plainText(cell(row, "title"))
		if len([]rune(title)) > 70 {
			title = string([]rune(title)[:69]) + "…"
		}
		table = append(table, []string{cell(row, "id"), cell(row, "severity"), cell(row, "status"), title, about, cell(row, "lastSeenAt")})
	}
	p.PrintTable([]string{"ID", "SEVERITY", "STATUS", "FINDING", "ABOUT", "LAST SEEN"}, table)
	printPageInfo(p, resp)
	p.PrintNote("The facts of a finding and what you can do: lumo attention show " + cell(rows[0], "id"))
	return nil
}

var attentionShowCmd = &cobra.Command{
	Use:   "show <finding-id>",
	Short: "Show one finding with its facts and what you can do",
	Long: `Prints one finding: what happened, why it matters, the recorded facts and
what you can do about it now. For each remedy that the Admin API can do, the
command prints the 'lumo api' call. A remedy that only the portal offers is
printed with its page.

<finding-id> is the ID column of 'lumo attention'.`,
	Example: `  lumo attention show 42`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id, err := strconv.ParseInt(strings.TrimSpace(args[0]), 10, 64)
		if err != nil || id < 1 {
			return fmt.Errorf("%q is not a finding id: pass the number in the ID column of 'lumo attention'", args[0])
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get(fmt.Sprintf("/attention/findings/%d", id), nil)
		if err != nil {
			var apiErr *client.APIError
			if errors.As(err, &apiErr) && apiErr.StatusCode == 404 {
				return withNextStep(err, "the finding does not exist, or you are not asked about it. The findings that you are asked about: lumo attention")
			}
			return err
		}
		if printedAsData(cmd, resp) {
			return nil
		}
		finding, err := dataObject(resp)
		if err != nil {
			return err
		}
		printFinding(os.Stdout, finding)
		return nil
	},
}

func printFinding(out io.Writer, finding map[string]interface{}) {
	text := func(row map[string]interface{}, key string) string {
		s, _ := row[key].(string)
		return plainText(s)
	}
	fmt.Fprintf(out, "Finding %s (%s, %s): %s\n", cell(finding, "id"), cell(finding, "severity"), cell(finding, "status"), text(finding, "title"))
	if why := text(finding, "why"); why != "" {
		fmt.Fprintf(out, "  Why it matters: %s\n", why)
	}
	seen := "  First seen " + cell(finding, "firstSeenAt") + ", last seen " + cell(finding, "lastSeenAt")
	if n, _ := finding["occurrences"].(float64); n > 1 {
		seen += fmt.Sprintf(" (%d times)", int(n))
	}
	fmt.Fprintln(out, seen)
	if text(finding, "resolution") != "" {
		closed := "  Closed " + cell(finding, "closedAt") + ": " + text(finding, "resolution")
		if by := text(finding, "closedBy"); by != "" {
			closed += " (" + by + ")"
		}
		fmt.Fprintln(out, closed)
	}
	if facts, _ := finding["facts"].([]interface{}); len(facts) > 0 {
		fmt.Fprintln(out, "\nFacts:")
		for _, item := range facts {
			if fact, ok := item.(map[string]interface{}); ok {
				fmt.Fprintf(out, "  %s: %s\n", text(fact, "label"), text(fact, "value"))
			}
		}
	}
	remedies, _ := finding["remedies"].([]interface{})
	fix, _ := finding["fix"].(map[string]interface{})
	if len(remedies) > 0 || fix != nil {
		fmt.Fprintln(out, "\nWhat you can do:")
	}
	if fix != nil {
		fmt.Fprintf(out, "  - %s\n      Portal: %s\n", text(fix, "label"), text(fix, "url"))
	}
	for _, item := range remedies {
		remedy, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		fmt.Fprintf(out, "  - %s: %s\n", text(remedy, "label"), text(remedy, "effect"))
		if api, ok := remedy["api"].(map[string]interface{}); ok {
			// `lumo api` takes a path relative to the Admin API.
			path := text(api, "path")
			if i := strings.Index(path, "/api/v1/admin/"); i >= 0 {
				path = path[i+len("/api/v1/admin"):]
			}
			fmt.Fprintf(out, "      Run:    lumo api %s %s\n", text(api, "method"), path)
		}
		fmt.Fprintf(out, "      Portal: %s\n", text(remedy, "portalUrl"))
	}
	if may, _ := finding["mayAnswer"].(bool); may {
		fmt.Fprintln(out, "\nWhen the change was intended, or when the finding is dealt with, answer it in the portal:")
	} else {
		fmt.Fprintln(out, "\nIn the portal:")
	}
	fmt.Fprintf(out, "  %s\n", text(finding, "portalUrl"))
}

var attentionSummaryCmd = &cobra.Command{
	Use:   "summary",
	Short: "Show the security score and the number of open findings",
	Long: `Prints the security score of the organization, the changes that would raise
it, the number of weeks in a row without an open finding of high or critical
severity, and the open findings that you are asked about by severity.

The score is printed for an account that may read the settings of the
organization (permission settings.view).`,
	Example: `  lumo attention summary
  lumo attention summary --json | jq .data.score`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get("/attention/summary", nil)
		if err != nil {
			return err
		}
		if printedAsData(cmd, resp) {
			return nil
		}
		summary, err := dataObject(resp)
		if err != nil {
			return err
		}
		out := os.Stdout
		if score, ok := summary["score"].(float64); ok {
			fmt.Fprintf(out, "Security score: %d of 100\n", int(score))
		} else {
			fmt.Fprintln(out, "Security score: not shown (it needs the permission settings.view)")
		}
		if raise, _ := summary["raise"].([]interface{}); len(raise) > 0 {
			fmt.Fprintln(out, "What would raise it:")
			for _, item := range raise {
				if line, ok := item.(map[string]interface{}); ok {
					label, _ := line["label"].(string)
					fmt.Fprintf(out, "  +%s  %s\n", cell(line, "points"), plainText(label))
				}
			}
		}
		open, _ := summary["open"].(map[string]interface{})
		fmt.Fprintf(out, "Open findings: %s (critical %s, high %s, medium %s, low %s)\n",
			cell(open, "total"), cell(open, "critical"), cell(open, "high"), cell(open, "medium"), cell(open, "low"))
		fmt.Fprintf(out, "Weeks in a row without an open finding of high or critical severity: %s\n", cell(summary, "clearWeeks"))
		if checked, _ := summary["lastCheckedAt"].(string); checked != "" {
			fmt.Fprintf(out, "Last check: %s\n", checked)
		} else {
			fmt.Fprintln(out, "Last check: none yet")
		}
		if total, _ := open["total"].(float64); total > 0 {
			getPrinter().PrintNote("The findings: lumo attention")
		}
		return nil
	},
}

func init() {
	const jsonHelp = "Print the answer of the API as JSON (the same as -o json)"
	nextCmd.Flags().Bool("json", false, jsonHelp)

	for _, cmd := range []*cobra.Command{attentionCmd, attentionListCmd} {
		cmd.Flags().String("status", "", "Which findings: open (default), expected or resolved")
		cmd.Flags().String("severity", "", "Only findings of this severity: critical, high, medium or low")
		cmd.Flags().Int("limit", 25, "Findings per page (1 to 100)")
		cmd.Flags().Int("page", 1, "Page number")
		cmd.Flags().Bool("json", false, jsonHelp)
	}
	attentionShowCmd.Flags().Bool("json", false, jsonHelp)
	attentionSummaryCmd.Flags().Bool("json", false, jsonHelp)

	attentionCmd.AddCommand(attentionListCmd, attentionShowCmd, attentionSummaryCmd)
	rootCmd.AddCommand(nextCmd, attentionCmd)
}
