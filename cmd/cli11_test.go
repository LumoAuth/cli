package cmd

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/lumoauth/cli/internal/client"
	"github.com/lumoauth/cli/internal/output"
)

// CLI-11: --type decides whether the application is public. POST /clients
// reads `isConfidential`; `applicationType` was ignored, so every app came
// out confidential with a secret.
func TestAppsCreateTypeSetsTheClientKind(t *testing.T) {
	cases := []struct {
		args []string
		want map[string]interface{}
	}{
		{[]string{"--type", "spa"}, map[string]interface{}{"name": "A", "isConfidential": false}},
		{[]string{"--type", "native"}, map[string]interface{}{"name": "A", "isConfidential": false}},
		{[]string{"--type", "web"}, map[string]interface{}{"name": "A", "isConfidential": true}},
		{nil, map[string]interface{}{"name": "A", "isConfidential": true}},
		{[]string{"--type", "m2m"}, map[string]interface{}{"name": "A", "isConfidential": true, "grantTypes": []interface{}{"client_credentials"}}},
		{[]string{"--type", "spa", "--redirect-uris", "https://app.example.com/cb", "--grant-types", "authorization_code"},
			map[string]interface{}{"name": "A", "isConfidential": false, "redirectUris": []interface{}{"https://app.example.com/cb"}, "grantTypes": []interface{}{"authorization_code"}}},
	}
	for _, tc := range cases {
		args := append([]string{"apps", "create", "--name", "A", "-o", "json"}, tc.args...)
		_, reqs, err := runAgainstFakeServer(t, 201, `{"data":{"clientId":"client_1","isPublic":true}}`, args...)
		if err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		r := expectOneRequest(t, reqs, "POST", adminBase+"/clients")
		if !reflect.DeepEqual(r.Body, tc.want) {
			t.Fatalf("%v: body = %v, want %v", tc.args, r.Body, tc.want)
		}
	}
	if _, reqs, err := runAgainstFakeServer(t, 201, `{}`, "apps", "create", "--name", "A", "--type", "desktop"); err == nil || len(reqs) != 0 {
		t.Fatalf("unknown --type: err=%v reqs=%d", err, len(reqs))
	}
}

// The create answer is the only place where the secret appears, so the
// table output shows it.
func TestAppsCreateTablePrintsTheSecretOnce(t *testing.T) {
	out, _, err := runAgainstFakeServer(t, 201, `{"data":{"clientId":"client_1","isPublic":false,"secret":"s3cr3t"}}`, "apps", "create", "--name", "A", "-o", "table")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "client_1") || !strings.Contains(out, "Client secret: s3cr3t") || !strings.Contains(out, "confidential client") {
		t.Fatalf("table output:\n%s", out)
	}
}

func TestRolesCreateSlug(t *testing.T) {
	_, reqs, err := runAgainstFakeServer(t, 201, `{"data":{"id":5,"slug":"invoice-approver"}}`, "roles", "create", "--name", "Invoice approver", "--slug", "invoice-approver", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	r := expectOneRequest(t, reqs, "POST", adminBase+"/roles")
	if want := map[string]interface{}{"name": "Invoice approver", "slug": "invoice-approver"}; !reflect.DeepEqual(r.Body, want) {
		t.Fatalf("body = %v", r.Body)
	}
	// Without --slug the server derives it from the name: no slug sent.
	_, reqs, _ = runAgainstFakeServer(t, 201, `{"data":{}}`, "roles", "create", "--name", "Invoice approver", "-o", "json")
	if _, ok := expectOneRequest(t, reqs, "POST", adminBase+"/roles").Body["slug"]; ok {
		t.Fatal("no slug must be sent without --slug")
	}
	for _, bad := range []string{"", "two words"} {
		if _, reqs, err := runAgainstFakeServer(t, 201, `{}`, "roles", "create", "--name", "A", "--slug", bad); err == nil || len(reqs) != 0 {
			t.Fatalf("--slug %q: err=%v reqs=%d", bad, err, len(reqs))
		}
	}
}

// Errors always reach stderr; in JSON mode the error object is also on
// stdout (the documented contract for scripts that parse stdout).
func TestReportErrorAlwaysWritesToStderr(t *testing.T) {
	apiErr := &client.APIError{StatusCode: 404, Code: "not_found", Message: "Webhook not found"}
	for _, format := range []string{"json", "table"} {
		var stderr bytes.Buffer
		oldOut := os.Stdout
		r, w, _ := os.Pipe()
		os.Stdout = w
		reportError(output.NewPrinter(format, false), apiErr, &stderr)
		w.Close()
		os.Stdout = oldOut
		var stdout bytes.Buffer
		_, _ = stdout.ReadFrom(r)

		if !strings.Contains(stderr.String(), "Error: Webhook not found") {
			t.Fatalf("-o %s: stderr = %q, want the error line", format, stderr.String())
		}
		inStdout := strings.Contains(stdout.String(), `"error": true`)
		if format == "json" && !inStdout {
			t.Fatalf("-o json: stdout should keep the JSON error object, got %q", stdout.String())
		}
		if format == "table" && stdout.Len() != 0 {
			t.Fatalf("-o table: stdout should stay empty, got %q", stdout.String())
		}
	}
	var stderr bytes.Buffer
	reportError(output.NewPrinter("table", false), errors.New("plain"), &stderr)
	if stderr.String() != "Error: plain\n" {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

// CLI-13: the table reads the fields that GET /social-providers sends
// (displayName, enabled), not name / isActive.
func TestSocialListTableReadsTheAPIFields(t *testing.T) {
	out, reqs, err := runAgainstFakeServer(t, 200, `{"data":[{"id":4,"provider":"google","displayName":"Google","enabled":true,"enableForOAuthApps":false,"brandColor":null,"iconUrl":null,"jitProvisioningEnabled":true}]}`,
		"social", "list", "-o", "table")
	if err != nil {
		t.Fatal(err)
	}
	expectOneRequest(t, reqs, "GET", adminBase+"/social-providers")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], "ENABLED") {
		t.Fatalf("table:\n%s", out)
	}
	row := strings.Fields(lines[2])
	if want := []string{"4", "google", "Google", "✓", "✗"}; !reflect.DeepEqual(row, want) {
		t.Fatalf("row = %v, want %v\n%s", row, want, out)
	}
}

// CLI-15: the 404 hint about how 'lumo api' resolves paths appears only for
// 'lumo api'; a named command gets a hint about the id and --org.
func TestNotFoundHintMentionsLumoAPIOnlyForLumoAPI(t *testing.T) {
	notFound := `{"error":"not_found","message":"Webhook not found","status":404}`
	_, _, err := runAgainstFakeServer(t, 404, notFound, "webhooks", "get", "999")
	if h := errorHint(err); err == nil || strings.Contains(h, "lumo api") || !strings.Contains(h, "acme") {
		t.Fatalf("named command: err=%v hint=%q", err, h)
	}
	_, _, err = runAgainstFakeServer(t, 404, notFound, "api", "GET", "/webhooks/999")
	if h := errorHint(err); err == nil || !strings.Contains(h, "'lumo api' paths are relative to") {
		t.Fatalf("lumo api: err=%v hint=%q", err, h)
	}
}
