package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lumoauth/cli/internal/client"
)

const (
	tetherBase   = adminBase + "/tether"
	tetherDevice = "tdv_0123456789abcdef0123456789abcdef"
)

const tetherDevicesResponse = `{"data":[
  {"id":"tdv_0123456789abcdef0123456789abcdef","hostname":"build-mac-07","os":"macos","os_version":"15.2","status":"pending","health":"ok",
   "assigned_to":{"id":"u1","email":"maya.chen@northwind-labs.test","name":"Maya Chen"},"agent_version":"1.0.5","last_seen_at":"2026-12-24T09:00:00+00:00"},
  {"id":"tdv_ffffffffffffffffffffffffffffffff","hostname":"ci-linux-01","os":"linux","status":"active","health":"silent","assigned_to":null,"agent_version":"1.0.3","last_seen_at":null}],
  "meta":{"total":2,"page":1,"limit":25,"totalPages":1},"pagination":{"total":2,"page":1,"limit":25,"totalPages":1}}`

func TestTetherDevicesList(t *testing.T) {
	res := fakeRun{answer: fixed(200, tetherDevicesResponse)}.run(t,
		"tether", "devices", "list", "--status", "pending", "--search", "mac", "--limit", "50", "-o", "table").ok(t)
	req := res.one(t, "GET", tetherBase+"/devices")
	if req.Query.Get("status") != "pending" || req.Query.Get("search") != "mac" || req.Query.Get("limit") != "50" || req.Query.Has("page") {
		t.Errorf("query = %v", req.Query)
	}
	wantContains(t, res.stdout, tetherDevice, "build-mac-07", "pending", "maya.chen@northwind-labs.test", "ci-linux-01", "silent", "1.0.5")
}

func TestTetherDevicesListRefusesAnUnknownStatus(t *testing.T) {
	fakeRun{}.run(t, "tether", "devices", "list", "--status", "waiting").refusedLocally(t, "all, active, pending or revoked")
}

func TestTetherDevicesShowApproveRevoke(t *testing.T) {
	one := `{"data":{"id":"` + tetherDevice + `","hostname":"build-mac-07","status":"active"}}`

	res := fakeRun{answer: fixed(200, one)}.run(t, "tether", "devices", "show", tetherDevice).ok(t)
	res.one(t, "GET", tetherBase+"/devices/"+tetherDevice)
	wantContains(t, res.stdout, "build-mac-07")

	res = fakeRun{answer: fixed(200, one)}.run(t, "tether", "devices", "approve", tetherDevice, "-o", "table").ok(t)
	res.one(t, "POST", tetherBase+"/devices/"+tetherDevice+"/approve")
	wantContains(t, res.stdout, "Computer "+tetherDevice+" approved")

	fakeRun{}.run(t, "tether", "devices", "revoke", tetherDevice).
		refusedLocally(t, "refusing to revoke a computer without confirmation; re-run with --yes")
	res = fakeRun{answer: fixed(200, one)}.run(t, "tether", "devices", "revoke", tetherDevice, "--yes", "-o", "table").ok(t)
	res.one(t, "POST", tetherBase+"/devices/"+tetherDevice+"/revoke")
	wantContains(t, res.stdout, "revoked")
}

// The route takes only an id of this form; anything else would be a 404
// without a reason.
func TestTetherDeviceCommandsRefuseWhatIsNotADeviceID(t *testing.T) {
	for _, verb := range []string{"show", "approve", "revoke", "inventory"} {
		fakeRun{}.run(t, "tether", "devices", verb, "build-mac-07").
			refusedLocally(t, "is not a device id", "lumo tether devices list")
	}
}

// The allowance is used up: the server's message says how many computers the
// organization may have and how to get more, and the CLI prints it as it is.
func TestTetherDevicesApproveShowsTheServersRefusal(t *testing.T) {
	res := fakeRun{answer: fixed(409, `{"error":"conflict","message":"This organization may have 5 devices in Lumo Tether, and 5 are active. Revoke a device that is no longer used, or move the organization to the Pro or Business plan and add Lumo Tether device seats.","status":409}`)}.run(t,
		"tether", "devices", "approve", tetherDevice)
	if res.err == nil {
		t.Fatal("expected an error")
	}
	wantContains(t, res.err.Error(), "may have 5 devices", "Pro or Business plan")
	if exitCode(res.err) != ExitInput {
		t.Errorf("exit code %d", exitCode(res.err))
	}
}

// ── Inventory ───────────────────────────────────────────────────────────

const tetherInventoryResponse = `{"data":[
  {"path":"~/.claude.json","path_hashed":false,"os_user":"dana","tool":"claude-code","kind":"mcp","scope":"user","repo":null,
   "sha256":"aaaa","bytes":300,"modified_at":"2026-12-22T09:00:00.250Z","first_seen_at":"2026-12-22T09:05:11.000Z","last_seen_at":"2026-12-24T08:40:02.000Z","changed_at":"2026-12-24T08:40:02.000Z",
   "facts":{"hooks":[{"event":"PreToolUse","program":"lumo-tether","sha256":"bb","ours":true},{"event":"Stop","program":"notify.sh","sha256":"cc","ours":false}],
            "permission_mode":"bypassPermissions","auto_approve":true,"endpoints":[{"name":"ANTHROPIC_BASE_URL","host":"proxy.example.test"}],
            "mcp_servers":[{"name":"GitHub","transport":"http","command":"","url_host":"api.githubcopilot.com","secret_vars":["Authorization"]}]}},
  {"path":"/etc/claude-code/CLAUDE.md","path_hashed":false,"os_user":null,"tool":"claude-code","kind":"instructions","scope":"system","repo":null,
   "sha256":"dddd","bytes":120,"modified_at":null,"first_seen_at":null,"last_seen_at":null,"changed_at":null,"facts":null}],
  "meta":{"total":2,"page":1,"limit":25,"totalPages":1},"pagination":{"total":2,"page":1,"limit":25,"totalPages":1}}`

func TestTetherDevicesInventoryListsTheFiles(t *testing.T) {
	res := fakeRun{answer: fixed(200, tetherInventoryResponse)}.run(t,
		"tether", "devices", "inventory", tetherDevice, "--limit", "50", "-o", "table").ok(t)
	req := res.one(t, "GET", tetherBase+"/devices/"+tetherDevice+"/inventory")
	if req.Query.Get("limit") != "50" || req.Query.Has("page") {
		t.Errorf("query = %v", req.Query)
	}
	wantContains(t, res.stdout, "~/.claude.json", "claude-code", "mcp", "dana", "/etc/claude-code/CLAUDE.md", "instructions", "system",
		"2 hooks (1 not of Lumo Tether)", "acts without asking", "permission mode: bypassPermissions",
		"ANTHROPIC_BASE_URL=proxy.example.test")

	// Piped: the answer of the server, with every field.
	res = fakeRun{answer: fixed(200, tetherInventoryResponse)}.run(t, "tether", "devices", "inventory", tetherDevice).ok(t)
	wantContains(t, res.stdout, `"secret_vars"`, `"path_hashed": false`)
}

// The summary of a file names where a literal secret is. It can only name
// it: the inventory holds no value.
func TestTetherFactsSummaryNamesTheSecretVariable(t *testing.T) {
	var facts map[string]interface{}
	if err := json.Unmarshal([]byte(`{"hooks":[],"permission_mode":"","auto_approve":false,"endpoints":[],
	  "mcp_servers":[{"name":"GitHub","secret_vars":["Authorization"]},{"name":"files","secret_vars":[]}]}`), &facts); err != nil {
		t.Fatal(err)
	}
	if got, want := tetherFactsSummary(facts), "MCP servers: GitHub, files; literal secret in: Authorization"; got != want {
		t.Errorf("summary = %q, want %q", got, want)
	}
	if got := tetherFactsSummary(nil); got != "-" {
		t.Errorf("a file without facts = %q", got)
	}
}

func TestTetherDevicesInventoryChanges(t *testing.T) {
	answer := fixed(200, `{"data":[{"id":5012,"change":"changed","detected_at":"2026-12-24T08:40:02.000Z","path":"~/.claude.json","path_hashed":false,
	  "os_user":"dana","tool":"claude-code","kind":"mcp","scope":"user","repo":null,"old_sha256":"aa","new_sha256":"dd","alerting":true,
	  "findings":[{"type":"mcp_server_added","name":"files","transport":"stdio","target":"npx @acme/files-mcp"},
	              {"type":"endpoint_changed","name":"ANTHROPIC_BASE_URL","host":"proxy.example.test","was":"api.anthropic.com"}]}],
	  "meta":{"total":1,"page":1,"limit":25,"totalPages":1}}`)
	res := fakeRun{answer: answer}.run(t, "tether", "devices", "inventory", tetherDevice, "--changes", "--page", "2", "-o", "table").ok(t)
	req := res.one(t, "GET", tetherBase+"/devices/"+tetherDevice+"/inventory/changes")
	if req.Query.Get("page") != "2" {
		t.Errorf("query = %v", req.Query)
	}
	wantContains(t, res.stdout, "2026-12-24T08:40:02.000Z", "changed", "~/.claude.json", "yes",
		"mcp_server_added files (stdio, npx @acme/files-mcp)", "endpoint_changed ANTHROPIC_BASE_URL")
}

func TestTetherDevicesInventoryOfAComputerThatReportedNothing(t *testing.T) {
	empty := fixed(200, `{"data":[],"meta":{"total":0,"page":1,"limit":25,"totalPages":0}}`)
	res := fakeRun{answer: empty}.run(t, "tether", "devices", "inventory", tetherDevice, "-o", "table").ok(t)
	wantContains(t, res.stderr, "has reported no file")
	res = fakeRun{answer: empty}.run(t, "tether", "devices", "inventory", tetherDevice, "--changes", "-o", "table").ok(t)
	wantContains(t, res.stderr, "No change is recorded", "starting point")
}

// ── Rules ───────────────────────────────────────────────────────────────

// The rule set as the server returns it: every member of the set, and on
// each rule the members of its effect.
const tetherRulesResponse = `{"data":{"version":7,"fail":"open","message":"Blocked by your organization's Lumo Tether policy.","mode":"monitor","monitor_until":"2027-01-23","ask_seconds":60,"list":[
  {"id":"tr_0123456789abcdef","name":"No SSH keys","effect":"deny","enabled":true,"severity":"high","mode":"enforce","monitor_until":null,"match":{"tools":[],"paths":["~/.ssh/**"],"risks":["read"]},"message":"Keys stay on the computer."},
  {"id":"tr_3f9c2a71b04e8d56","name":"Ask before a destroy","effect":"ask","enabled":true,"severity":"medium","mode":"monitor","monitor_until":"2027-02-01","approver":{"type":"user","user_id":"0193e2a4-7b1c-7d2e-8f3a-4b5c6d7e8f90"},"match":{"commands":["terraform destroy*"]}},
  {"id":"tr_c47a09e3d5f1b268","name":"Allow the rest","effect":"allow","enabled":false,"severity":"medium","match":{}}]}}`

const (
	tetherSettingsRecord  = `{"data":{"require_device_approval":true,"retention_days":null,"effective_retention_days":3,"mode":"record","mode_reason":"plan","device_seats":0,"devices":1,"device_allowance":5,"free_devices":5}}`
	tetherSettingsEnforce = `{"data":{"require_device_approval":false,"retention_days":null,"effective_retention_days":365,"mode":"enforce","mode_reason":null,"device_seats":3,"devices":2,"device_allowance":3,"free_devices":5}}`
)

// tetherRulesServer answers the rules routes with the rules and the
// settings route with the settings.
func tetherRulesServer(rules, settings string) func(recordedRequest) (int, string) {
	return func(r recordedRequest) (int, string) {
		if strings.HasSuffix(r.Path, "/settings") {
			return 200, settings
		}
		return 200, rules
	}
}

// rulesRequest returns the one request to the rules route of a run.
func rulesRequest(t *testing.T, res fakeResult, method string) recordedRequest {
	t.Helper()
	var found []recordedRequest
	for _, req := range res.reqs {
		if req.Path == tetherBase+"/rules" {
			found = append(found, req)
		}
	}
	if len(found) != 1 || found[0].Method != method {
		t.Fatalf("expected one %s %s/rules, got %+v", method, tetherBase, res.reqs)
	}
	return found[0]
}

func TestTetherRulesShow(t *testing.T) {
	res := fakeRun{answer: tetherRulesServer(tetherRulesResponse, tetherSettingsEnforce)}.run(t, "tether", "rules", "show", "-o", "table").ok(t)
	rulesRequest(t, res, "GET")
	wantContains(t, res.stdout, "Version: 7", "Mode of the rule set: monitor until 2027-01-23", "cannot read its rules: open",
		"waits for a person: 60 seconds", "tr_0123456789abcdef", "No SSH keys", "deny", "enforce",
		"Ask before a destroy", "ask", "monitor until 2027-02-01",
		"risks: read; paths: ~/.ssh/**", "every action", "Blocked by your organization")
	if strings.Contains(res.stderr, "mode record") {
		t.Errorf("an organization that enforces got the note about recording:\n%s", res.stderr)
	}
}

// Rules can be written on every plan. A person who reads or saves a Deny
// rule while the organization only records is told so.
func TestTetherRulesSayWhenTheOrganizationOnlyRecords(t *testing.T) {
	res := fakeRun{answer: tetherRulesServer(tetherRulesResponse, tetherSettingsRecord)}.run(t, "tether", "rules", "show", "-o", "table").ok(t)
	wantContains(t, res.stderr, "mode record (reason: plan)", "records what it would have done", "lumo tether mode")

	path := writeTemp(t, "rules.json", `{"list":[{"name":"No SSH keys","effect":"deny","match":{"paths":["~/.ssh/**"]}}]}`)
	res = fakeRun{answer: tetherRulesServer(tetherRulesResponse, tetherSettingsRecord)}.run(t, "tether", "rules", "set", "--file", path, "-o", "table").ok(t)
	wantContains(t, res.stdout, "Rules saved")
	wantContains(t, res.stderr, "mode record (reason: plan)")

	// The note is a help. When the settings cannot be read, the command still succeeds.
	res = fakeRun{answer: func(r recordedRequest) (int, string) {
		if strings.HasSuffix(r.Path, "/settings") {
			return 403, `{"error":true,"message":"Insufficient scope","status":403}`
		}
		return 200, tetherRulesResponse
	}}.run(t, "tether", "rules", "set", "--file", path, "-o", "table").ok(t)
	wantContains(t, res.stdout, "Rules saved")

	// Piped: the answer of the server and no second request.
	res = fakeRun{answer: tetherRulesServer(tetherRulesResponse, tetherSettingsRecord)}.run(t, "tether", "rules", "show").ok(t)
	res.one(t, "GET", tetherBase+"/rules")
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTetherRulesSetSendsTheDocumentOfTheFile(t *testing.T) {
	doc := `{"version":7,"fail":"closed","list":[{"id":"tr_0123456789abcdef","name":"No SSH keys","effect":"deny","enabled":true,"match":{"paths":["~/.ssh/**"]}}]}`
	res := fakeRun{answer: tetherRulesServer(tetherRulesResponse, tetherSettingsEnforce)}.run(t,
		"tether", "rules", "set", "--file", writeTemp(t, "rules.json", doc), "-o", "table").ok(t)
	req := rulesRequest(t, res, "PUT")
	wantJSONBody(t, req.Body, doc)
	wantContains(t, res.stdout, "Rules saved", "Version: 7")
}

// The round trip of the help: `rules show -o json` as it is, or its "data"
// member, from stdin. Every member that the server returns goes back as it
// came: the mode and the trial day of the set, the waiting time of Ask
// rules, an Ask rule with its approver, the severity and the trial of a rule.
func TestTetherRulesSetSendsBackWhatShowPrinted(t *testing.T) {
	var shown struct {
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal([]byte(tetherRulesResponse), &shown); err != nil {
		t.Fatal(err)
	}
	inner, _ := json.Marshal(shown.Data)

	for name, stdin := range map[string]string{"the answer of show": tetherRulesResponse, "its data member": string(inner)} {
		res := fakeRun{answer: fixed(200, tetherRulesResponse), stdin: stdin}.run(t, "tether", "rules", "set", "--file", "-").ok(t)
		req := res.one(t, "PUT", tetherBase+"/rules")
		if _, wrapped := req.Body["data"]; wrapped {
			t.Fatalf("%s: the data wrapper was sent to the server", name)
		}
		wantJSONBody(t, req.Body, string(inner))
	}

	// A mistake in a document from stdin names stdin, not "-".
	fakeRun{stdin: `{"list":[{"efect":"deny"}]}`}.run(t, "tether", "rules", "set", "--file", "-").
		refusedLocally(t, `stdin: rule 1 has the unknown member "efect"`)
}

func TestTetherRulesSetChecksTheFileBeforeAnyRequest(t *testing.T) {
	cases := []struct {
		content string
		want    []string
	}{
		{`{"list": [}`, []string{"is not a JSON object"}},
		{`[]`, []string{"is not a JSON object"}},
		{`{"fail":"open"}`, []string{`"list" is missing`}},
		{`{"list":{}}`, []string{`"list" is missing or not a list`}},
		{`{"list":["deny"]}`, []string{"rule 1 is not a JSON object"}},
		{`{"list":[],"version":"7"}`, []string{"version must be a whole number"}},
		// A typing mistake in the name of a member, at every level.
		{`{"list":[],"mesage":"x"}`, []string{`the rules document has the unknown member "mesage"`, `Did you mean "message"?`}},
		{`{"list":[],"ask_second":60}`, []string{`Did you mean "ask_seconds"?`}},
		{`{"list":[{"name":"No SSH keys","efect":"deny"}]}`, []string{`rule 1 (No SSH keys) has the unknown member "efect"`, `Did you mean "effect"?`}},
		{`{"list":[{"effect":"deny","match":{"path":["~/.ssh/**"]}}]}`, []string{`rule 1, match has the unknown member "path"`, `Did you mean "paths"?`}},
		{`{"list":[{"effect":"ask","approver":{"typ":"self"}}]}`, []string{`rule 1, approver has the unknown member "typ"`, `Did you mean "type"?`}},
		// A typing mistake in a fixed value.
		{`{"list":[{"effect":"dney"}]}`, []string{`rule 1: effect is "dney"`, `Did you mean "deny"?`, "allow, deny, ask"}},
		{`{"list":[{"effect":"Ask"}]}`, []string{`Did you mean "ask"?`}},
		{`{"list":[],"fail":"close"}`, []string{`fail is "close"`, `Did you mean "closed"?`}},
		{`{"list":[],"mode":"monitr"}`, []string{`Did you mean "monitor"?`}},
		{`{"list":[{"effect":"deny","severity":"hihg"}]}`, []string{`Did you mean "high"?`}},
		{`{"list":[{"effect":"ask","approver":{"type":"admin"}}]}`, []string{`Did you mean "admins"?`}},
	}
	for _, tc := range cases {
		path := writeTemp(t, "rules.json", tc.content)
		res := fakeRun{}.run(t, "tether", "rules", "set", "--file", path)
		res.refusedLocally(t, append(tc.want, "rules.json")...)
	}
	fakeRun{}.run(t, "tether", "rules", "set").refusedLocally(t, "--file is required")
	fakeRun{}.run(t, "tether", "rules", "set", "--file", filepath.Join(t.TempDir(), "none.json")).refusedLocally(t, "cannot read")
}

// What the CLI knows passes, and so does what it cannot know. A member or a
// value that is far from every known one can be one of a later server: it is
// sent as it is, and the server decides.
func TestTetherRulesSetSendsWhatALaterServerMayKnow(t *testing.T) {
	doc := `{"version":7,"quarantine":true,"list":[{"name":"Hold","effect":"quarantine","labels":["x"],"match":{"hosts":["db-*"]}}]}`
	path := writeTemp(t, "rules.json", doc)

	// A server that knows the members stores the document.
	res := fakeRun{answer: fixed(200, tetherRulesResponse)}.run(t, "tether", "rules", "set", "--file", path).ok(t)
	wantJSONBody(t, res.one(t, "PUT", tetherBase+"/rules").Body, doc)

	// A server that does not know them refuses and names them. The CLI adds
	// which members it sent without knowing them, and the ones that it knows.
	res = fakeRun{answer: fixed(422, `{"error":"validation_error","message":"Unknown fields: quarantine.","status":422}`)}.run(t,
		"tether", "rules", "set", "--file", path)
	if res.err == nil {
		t.Fatal("expected an error")
	}
	wantContains(t, res.err.Error(), "Unknown fields: quarantine.", "These members are not in this version of the CLI",
		"the rules document: quarantine", "rule 1 (Hold): labels", "rule 1 (Hold), match: hosts", "monitor_until", "mcp_servers")
	if exitCode(res.err) != ExitInput {
		t.Errorf("exit code %d", exitCode(res.err))
	}
}

func TestTetherTypingMistake(t *testing.T) {
	for word, want := range map[string]string{
		"efect": "effect", "Effect": "effect", "mesage": "message", "serverity": "severity", "aprover": "approver",
		"monitor-until": "monitor_until", "lists": "list", "nmae": "name",
		// Far from every member: not a mistake that the CLI can name.
		"rules": "", "labels": "", "note": "", "priority": "", "expires_at": "",
	} {
		known := append(append([]string{}, tetherSetMembers...), tetherRuleMembers...)
		if got := tetherTypingMistake(word, known); got != want {
			t.Errorf("tetherTypingMistake(%q) = %q, want %q", word, got, want)
		}
	}
}

func TestTetherRulesSetShowsTheServersRefusal(t *testing.T) {
	path := writeTemp(t, "rules.json", `{"version":6,"list":[]}`)

	res := fakeRun{answer: fixed(409, `{"error":true,"message":"The policy or the rules changed in the meantime. Read them again, then send your change with the new version.","status":409,"details":{"version":7}}`)}.run(t,
		"tether", "rules", "set", "--file", path)
	if res.err == nil {
		t.Fatal("expected an error")
	}
	wantContains(t, res.err.Error(), "changed in the meantime", "lumo tether rules show -o json")
	var apiErr *client.APIError
	if !errors.As(res.err, &apiErr) || apiErr.Details["version"] != float64(7) || exitCode(res.err) != ExitInput {
		t.Errorf("the conflict lost its details: %v", res.err)
	}

	res = fakeRun{answer: fixed(422, `{"error":true,"message":"rules.list[0].match needs at least one condition: a rule that matches every call would block or allow everything.","status":422}`)}.run(t,
		"tether", "rules", "set", "--file", path)
	wantContains(t, res.err.Error(), "rules.list[0].match needs at least one condition")
	if strings.Contains(res.err.Error(), "are not in this version of the CLI") {
		t.Errorf("a document of known members got the note about unknown members: %v", res.err)
	}
}

// No help text says any more that a rule needs a paid plan to be saved.
func TestTetherHelpSaysThatRulesCanBeWrittenOnEveryPlan(t *testing.T) {
	for _, c := range []string{tetherCmd.Long, tetherRulesCmd.Long, tetherRulesSetCmd.Long} {
		for _, old := range []string{"needs a paid plan", "names what to buy", "the server refuses the rule"} {
			if strings.Contains(c, old) {
				t.Errorf("help still says %q:\n%s", old, c)
			}
		}
	}
	wantContains(t, tetherCmd.Long, "write rules on every", "lumo tether mode")
	wantContains(t, tetherRulesSetCmd.Long, "every rule on every plan", "allow, deny or ask", "ask_seconds", "monitor_until")
}

// ── Mode ────────────────────────────────────────────────────────────────

func tetherSettings(mode, reason string, seats, devices int, allowance string) string {
	if reason != "null" {
		reason = `"` + reason + `"`
	}
	return `{"data":{"require_device_approval":true,"retention_days":null,"effective_retention_days":30,"mode":"` + mode + `","mode_reason":` + reason +
		`,"device_seats":` + cellValue(float64(seats)) + `,"devices":` + cellValue(float64(devices)) + `,"device_allowance":` + allowance + `,"free_devices":5}}`
}

func TestTetherModeExplainsTheModeInSentences(t *testing.T) {
	cases := []struct {
		name     string
		settings string
		want     []string
		absent   []string
	}{
		{"the free plan records", tetherSettings("record", "plan", 0, 1, "5"), []string{
			"Mode: record", "No rule blocks an action now", "records what it would have done, and the action runs",
			"Reason: plan", "Rules block actions on the Pro or Business plan",
			"Enrolled now:          1", "Device seats:          0", "Allowed:               5 (4 more computers can enroll)", "Recorded at no charge: 5",
			"To make rules block: move the organization to the Pro or Business plan and add one device seat for each enrolled computer",
		}, []string{"A Deny rule blocks"}},
		{"a paid plan with too few seats", tetherSettings("record", "seats", 3, 7, "5"), []string{
			"Mode: record", "Reason: seats", "holds 3 device seats and has 7 enrolled computers",
			"Allowed:               5 (no more computers can enroll)",
			"To make rules block: add 4 device seats on the Billing page", "lumo tether devices revoke",
		}, nil},
		{"a paid plan without a seat", tetherSettings("record", "seats", 0, 1, "5"), []string{
			"holds no device seat", "add 1 device seat on the Billing page",
		}, nil},
		{"the rule set is on trial", tetherSettings("record", "trial", 4, 4, "4"), []string{
			"Reason: trial", "The rule set is in monitor mode", "end monitor mode of the rule set",
			`jq '.data | .mode = "enforce" | del(.monitor_until)' | lumo tether rules set --file -`,
		}, nil},
		{"rules block", tetherSettings("enforce", "null", 3, 2, "3"), []string{
			"Mode: enforce", "A Deny rule blocks the action, and an Ask rule holds it until a person answers",
			"Allowed:               3 (1 more computer can enroll)",
			"The mode becomes record when the organization has more enrolled computers than device seats, when it leaves the Pro or Business plan, or when you put the rule set in monitor mode",
		}, []string{"Reason:", "To make rules block"}},
		{"no limit on computers", tetherSettings("enforce", "null", 1, 16, "null"), []string{
			"Mode: enforce", "Allowed:               no limit", "The mode becomes record when you put the rule set in monitor mode.",
		}, []string{"device seats, when it leaves"}},
		{"a mode of a later server", tetherSettings("audit", "null", 1, 1, "5"), []string{
			"Mode: audit", "This mode is not in this version of the CLI", "Enrolled now:          1",
		}, []string{"To make rules block", "The mode becomes"}},
	}
	for _, tc := range cases {
		res := fakeRun{answer: fixed(200, tc.settings)}.run(t, "tether", "mode", "-o", "table").ok(t)
		res.one(t, "GET", tetherBase+"/settings")
		wantContains(t, res.stdout, tc.want...)
		for _, text := range tc.absent {
			if strings.Contains(res.stdout, text) {
				t.Errorf("%s: output has %q:\n%s", tc.name, text, res.stdout)
			}
		}
	}
}

// Piped: only the members about the mode, under "data" like every answer.
func TestTetherModeAsJSONHoldsOnlyTheModeMembers(t *testing.T) {
	res := fakeRun{answer: fixed(200, tetherSettingsRecord)}.run(t, "tether", "mode").ok(t)
	var parsed struct {
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &parsed); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, res.stdout)
	}
	if len(parsed.Data) != 6 || parsed.Data["mode"] != "record" || parsed.Data["mode_reason"] != "plan" ||
		parsed.Data["device_allowance"] != float64(5) || parsed.Data["free_devices"] != float64(5) {
		t.Errorf("data = %v", parsed.Data)
	}
}

// There is nothing to set: the mode follows the plan and the seats.
func TestTetherModeHasNoSet(t *testing.T) {
	if len(tetherModeCmd.Commands()) != 0 {
		t.Errorf("tether mode has subcommands: %v", tetherModeCmd.Commands())
	}
	fakeRun{}.run(t, "tether", "mode", "enforce").refusedLocally(t, "unknown command")
}

// A server from before the change returns no mode.
func TestTetherModeOnAServerWithoutAMode(t *testing.T) {
	res := fakeRun{answer: fixed(200, `{"data":{"require_device_approval":true,"retention_days":null,"effective_retention_days":30}}`)}.run(t, "tether", "mode")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	wantContains(t, res.err.Error(), "without a mode", "lumo tether settings show")
}

// ── Enrollment tokens ───────────────────────────────────────────────────

const tetherTokenValue = "lce_test_value_that_is_shown_once"

func TestTetherEnrollmentTokensCreateShowsTheValueOnce(t *testing.T) {
	answer := fixed(201, `{"data":{"token":"`+tetherTokenValue+`","id":12,"name":"Engineering laptops","token_prefix":"lce_test","state":"active","used_count":0,"max_uses":50,"expires_at":"2027-01-07T00:00:00+00:00"}}`)

	res := fakeRun{answer: answer}.run(t, "tether", "enrollment-tokens", "create",
		"--name", "Engineering laptops", "--expires-in-days", "14", "--max-uses", "50", "-o", "table").ok(t)
	req := res.one(t, "POST", tetherBase+"/enrollment-tokens")
	wantJSONBody(t, req.Body, `{"name":"Engineering laptops","expires_in_days":14,"max_uses":50}`)
	if strings.Count(res.stdout, tetherTokenValue) != 1 {
		t.Errorf("the value must be on stdout exactly once:\n%s", res.stdout)
	}
	if strings.Contains(res.stderr, tetherTokenValue) {
		t.Error("the value was also written to stderr")
	}
	wantContains(t, res.stdout, "shown once", "id 12", "Max uses: 50", "lumo-tether enroll --url ", "/orgs/acme --token")

	// Piped: the server's answer, with the value, and nothing else.
	res = fakeRun{answer: answer}.run(t, "tether", "enrollment-tokens", "create", "--name", "CI").ok(t)
	var parsed struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &parsed); err != nil || parsed.Data.Token != tetherTokenValue {
		t.Errorf("piped output is not the answer: %v\n%s", err, res.stdout)
	}
	// Only what was asked for is sent: the server's defaults stay the server's.
	wantJSONBody(t, res.reqs[0].Body, `{"name":"CI"}`)
	if strings.Contains(res.stderr, tetherTokenValue) {
		t.Error("the value was written to stderr")
	}
}

func TestTetherEnrollmentTokensCreateSendsTheStepUpChallenge(t *testing.T) {
	res := fakeRun{login: true, answer: fixed(201, `{"data":{"token":"`+tetherTokenValue+`","id":1,"name":"CI"}}`)}.run(t,
		"tether", "enrollment-tokens", "create", "--name", "CI", "--mfa-challenge", "mfac_1").ok(t)
	req := res.one(t, "POST", tetherBase+"/enrollment-tokens")
	if req.Header.Get("X-MFA-Challenge") != "mfac_1" || req.Header.Get("Authorization") != "Bearer at_test" {
		t.Errorf("headers = %v", req.Header)
	}
}

func TestTetherEnrollmentTokensCreateNamesTheStepUp(t *testing.T) {
	res := fakeRun{login: true, answer: fixed(403, `{"error":"step_up_required","message":"A recent sign-in is needed.","status":403}`)}.run(t,
		"tether", "enrollment-tokens", "create", "--name", "CI")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	wantContains(t, errorHint(res.err), "--mfa-challenge")
}

func TestTetherEnrollmentTokensCreateRefusesBadInput(t *testing.T) {
	fakeRun{}.run(t, "tether", "enrollment-tokens", "create").refusedLocally(t, "--name is required")
	fakeRun{}.run(t, "tether", "enrollment-tokens", "create", "--name", "x", "--max-uses", "0").refusedLocally(t, "--max-uses must be 1 or more")
	fakeRun{}.run(t, "tether", "enrollment-tokens", "create", "--name", "x", "--expires-in-days", "0").refusedLocally(t, "--expires-in-days must be 1 or more")
}

func TestTetherEnrollmentTokensCreateWithoutAValueSaysSo(t *testing.T) {
	res := fakeRun{answer: fixed(201, `{"data":{"id":12,"name":"CI"}}`)}.run(t,
		"tether", "enrollment-tokens", "create", "--name", "CI", "-o", "table")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	wantContains(t, res.err.Error(), "without the value of the token", "revoke token 12")
}

func TestTetherEnrollmentTokensListAndRevoke(t *testing.T) {
	res := fakeRun{answer: fixed(200, `{"data":[{"id":12,"name":"Engineering laptops","token_prefix":"lce_ab12","state":"active","used_count":3,"max_uses":null,"expires_at":"2027-01-07T00:00:00+00:00","last_used_at":null}],"meta":{"total":1,"page":1,"totalPages":1}}`)}.run(t,
		"tether", "enrollment-tokens", "list", "-o", "table").ok(t)
	res.one(t, "GET", tetherBase+"/enrollment-tokens")
	wantContains(t, res.stdout, "12", "Engineering laptops", "lce_ab12", "active", "3")

	fakeRun{}.run(t, "tether", "enrollment-tokens", "revoke", "12").refusedLocally(t, "re-run with --yes")
	fakeRun{}.run(t, "tether", "enrollment-tokens", "revoke", "lce_ab12", "--yes").
		refusedLocally(t, "is not an enrollment token id", "lumo tether enrollment-tokens list")

	res = fakeRun{answer: fixed(200, `{"data":{"id":12,"state":"revoked"}}`)}.run(t,
		"tether", "enrollment-tokens", "revoke", "12", "--yes", "-o", "table").ok(t)
	res.one(t, "POST", tetherBase+"/enrollment-tokens/12/revoke")
	wantContains(t, res.stdout, "Enrollment token 12 revoked")
}

// ── Settings, sessions, events ──────────────────────────────────────────

// `settings show` prints the answer of the server as it came, with the new
// members about the mode.
func TestTetherSettingsShow(t *testing.T) {
	res := fakeRun{answer: fixed(200, tetherSettingsRecord)}.run(t, "tether", "settings", "show").ok(t)
	res.one(t, "GET", tetherBase+"/settings")
	wantContains(t, res.stdout, `"require_device_approval": true`, `"effective_retention_days": 3`,
		`"mode": "record"`, `"mode_reason": "plan"`, `"device_allowance": 5`, `"free_devices": 5`)
}

func TestTetherSessionsList(t *testing.T) {
	res := fakeRun{answer: fixed(200, `{"data":[{"id":4411,"tool":"claude-code","person":{"email":"maya.chen@northwind-labs.test"},"hostname":"build-mac-07","repo":"github.com/acme/app","started_at":"2026-12-24T09:00:00+00:00","event_count":120,"failed_count":2,"would_deny_count":37}],"meta":{"total":1,"page":1,"totalPages":1}}`)}.run(t,
		"tether", "sessions", "list", "--tool", "claude-code", "--repo", "github.com/acme/app", "--from", "2026-12-01", "--page", "2", "-o", "table").ok(t)
	req := res.one(t, "GET", tetherBase+"/sessions")
	for key, want := range map[string]string{"tool": "claude-code", "repo": "github.com/acme/app", "from": "2026-12-01", "page": "2"} {
		if req.Query.Get(key) != want {
			t.Errorf("%s = %q, want %q", key, req.Query.Get(key), want)
		}
	}
	wantContains(t, res.stdout, "4411", "claude-code", "maya.chen@northwind-labs.test", "build-mac-07", "120", "WOULD DENY", "37")
}

const tetherEventsResponse = `{"data":[
  {"id":"9","occurred_at":"2026-12-24T09:01:00+00:00","kind":"tool.pre","tool":"cursor","person":{"name":"Maya Chen"},"summary":"cat ~/.ssh/id_ed25519","risk":"read","decision":"would_deny","approval":null,"outcome":null,"rule":{"id":"tr_0123456789abcdef","name":"No SSH keys"}},
  {"id":"8","occurred_at":"2026-12-24T09:00:00+00:00","kind":"tool.pre","tool":"claude-code","person":{"name":"Maya Chen"},"summary":"terraform destroy","risk":"destructive","decision":"deny","approval":{"mode":"person","result":"timeout","id":"tap_1"},"outcome":"denied","rule":{"id":"tr_3f9c2a71b04e8d56","name":null}}],
  "next_cursor":"c_next"}`

func TestTetherEventsListOfOneSession(t *testing.T) {
	res := fakeRun{answer: fixed(200, tetherEventsResponse)}.run(t,
		"tether", "events", "list", "--session", "4411", "--cursor", "c_1", "-o", "table").ok(t)
	req := res.one(t, "GET", tetherBase+"/sessions/4411/events")
	if req.Query.Get("cursor") != "c_1" || len(req.Query) != 1 {
		t.Errorf("query = %v", req.Query)
	}
	// The decision of the rules is in the table: an action that a rule would
	// have blocked has no outcome of its own. A rule without a name shows its id.
	wantContains(t, res.stdout, "tool.pre", "cat ~/.ssh/id_ed25519", "DECISION", "would_deny", "No SSH keys", "Maya Chen",
		"ASKED", "timeout", "denied", "tr_3f9c2a71b04e8d56")
	wantContains(t, res.stderr, "--cursor c_next")
}

func TestTetherEventsListOfTheOrganization(t *testing.T) {
	res := fakeRun{answer: fixed(200, tetherEventsResponse)}.run(t,
		"tether", "events", "list", "--outcome", "blocked", "--risk", "read", "--person", "maya", "--limit", "10").ok(t)
	req := res.one(t, "GET", tetherBase+"/events")
	for key, want := range map[string]string{"outcome": "blocked", "risk": "read", "person": "maya", "limit": "10"} {
		if req.Query.Get(key) != want {
			t.Errorf("%s = %q, want %q", key, req.Query.Get(key), want)
		}
	}
}

// The outcomes of rules that only record, and of Ask rules.
func TestTetherEventsListTakesTheOutcomesOfRecordingAndAsking(t *testing.T) {
	for given, sent := range map[string]string{
		"would_block": "would_block", "would_ask": "would_ask", "asked": "asked",
		// The name of the decision: the filter calls it would_block.
		"would_deny": "would_block",
	} {
		res := fakeRun{answer: fixed(200, tetherEventsResponse)}.run(t, "tether", "events", "list", "--outcome", given).ok(t)
		if got := res.one(t, "GET", tetherBase+"/events").Query.Get("outcome"); got != sent {
			t.Errorf("--outcome %s sent %q, want %q", given, got, sent)
		}
	}
	for _, name := range tetherOutcomes {
		wantContains(t, tetherEventsListCmd.Long+tetherEventsListCmd.Flags().Lookup("outcome").Usage, name)
	}

	fakeRun{}.run(t, "tether", "events", "list", "--outcome", "would_blok").refusedLocally(t, "did you mean would_block?", "asked")

	// A value that is far from every known one is the server's decision.
	res := fakeRun{answer: fixed(422, `{"error":true,"message":"Unknown value for: outcome.","status":422}`)}.run(t,
		"tether", "events", "list", "--outcome", "quarantined")
	if res.err == nil || len(res.reqs) != 1 {
		t.Fatalf("expected one refused request, got %v / %+v", res.err, res.reqs)
	}
	wantContains(t, res.err.Error(), "Unknown value for: outcome.", "would_block, would_ask, asked")
}

func TestTetherEventsListRefusesFiltersThatASessionDoesNotTake(t *testing.T) {
	fakeRun{}.run(t, "tether", "events", "list", "--session", "4411", "--outcome", "blocked").
		refusedLocally(t, "--outcome cannot be used with --session")
	fakeRun{}.run(t, "tether", "events", "list", "--session", "latest").
		refusedLocally(t, "is not a session id", "lumo tether sessions list")
}

// A key without the Tether scope: the hint names the scope.
func TestTetherCommandsShowTheMissingScope(t *testing.T) {
	res := fakeRun{answer: fixed(403, `{"error":true,"message":"Insufficient scope: this API key is missing a required scope","status":403,"details":{"required_scopes":["admin:tether:read"],"granted_scopes":["admin:users:read"]}}`)}.run(t,
		"tether", "devices", "list")
	if res.err == nil {
		t.Fatal("expected an error")
	}
	wantContains(t, errorHint(res.err), "admin:tether:read")
}
