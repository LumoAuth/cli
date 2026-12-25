package cmd

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// CLI-7 / CLI-8 / CLI-10: the audit log filters on 'logs list' and 'logs
// export', including the target filter that finds a person's failed
// sign-ins.
func TestLogsListAndExportSendEveryFilter(t *testing.T) {
	filters := []string{
		"--event-type", "login.failed", "--action", "login", "--user", "u-actor",
		"--target", "u-target", "--target-type", "user", "--search", "invoice",
		"--severity", "warning", "--status", "failure", "--ip", "203.0.113.7",
		"--from", "2026-11-01", "--to", "2026-11-30",
	}
	want := url.Values{
		"eventType": {"login.failed"}, "action": {"login"}, "userId": {"u-actor"},
		"targetId": {"u-target"}, "targetType": {"user"}, "search": {"invoice"},
		"severity": {"warning"}, "status": {"failure"}, "ipAddress": {"203.0.113.7"},
		"from": {"2026-11-01"}, "to": {"2026-11-30"},
	}

	_, reqs, err := runAgainstFakeServer(t, 200, `{"data":[],"meta":{"total":0}}`, append([]string{"logs", "list", "-o", "json"}, filters...)...)
	if err != nil {
		t.Fatalf("logs list: %v", err)
	}
	r := expectOneRequest(t, reqs, "GET", adminBase+"/audit-logs")
	listWant := url.Values{"page": {"1"}, "limit": {"25"}}
	for k, v := range want {
		listWant[k] = v
	}
	if !reflect.DeepEqual(r.Query, listWant) {
		t.Fatalf("list query = %v\nwant %v", r.Query, listWant)
	}

	out, reqs, err := runAgainstFakeServer(t, 200, "id,eventType\n1,login.failed\n", append([]string{"logs", "export", "--export-format", "csv"}, filters...)...)
	if err != nil {
		t.Fatalf("logs export: %v", err)
	}
	r = expectOneRequest(t, reqs, "GET", adminBase+"/audit-logs/export")
	exportWant := url.Values{"format": {"csv"}}
	for k, v := range want {
		exportWant[k] = v
	}
	if !reflect.DeepEqual(r.Query, exportWant) {
		t.Fatalf("export query = %v\nwant %v", r.Query, exportWant)
	}
	if out != "id,eventType\n1,login.failed\n" {
		t.Fatalf("export printed %q", out)
	}

	for _, help := range []string{logsListCmd.Long, logsExportCmd.Long, logsListCmd.Flags().Lookup("user").Usage} {
		if !strings.Contains(help, "--target") {
			t.Fatalf("help should send failed sign-ins to --target:\n%s", help)
		}
	}
}

// The table shows the target, where a failed sign-in names the person.
func TestLogsListTableShowsTheTarget(t *testing.T) {
	out, _, err := runAgainstFakeServer(t, 200, `{"data":[{"id":7,"eventType":"login.failed","status":"failure","actorId":null,"actorName":null,"targetId":"u-1","targetName":"audit-user@example.com","ipAddress":"203.0.113.0/24","createdAt":"2026-11-27T10:00:00+00:00"}],"meta":{"total":1,"page":1,"totalPages":1}}`,
		"logs", "list", "-o", "table")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "TARGET") || !strings.Contains(out, "audit-user@example.com") {
		t.Fatalf("table should have a TARGET column with the person:\n%s", out)
	}
}

func TestGroupsRoles(t *testing.T) {
	_, reqs, err := runAgainstFakeServer(t, 200, `{"data":[{"id":"12","name":"Approver","slug":"invoice-approver"}]}`, "groups", "roles", "get", "finance", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	expectOneRequest(t, reqs, "GET", adminBase+"/groups/finance/roles")

	_, reqs, err = runAgainstFakeServer(t, 200, `{"data":{},"message":"ok"}`, "groups", "roles", "set", "finance", "--roles", "invoice-approver,report-viewer", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	r := expectOneRequest(t, reqs, "PUT", adminBase+"/groups/finance/roles")
	if want := map[string]interface{}{"roles": []interface{}{"invoice-approver", "report-viewer"}}; !reflect.DeepEqual(r.Body, want) {
		t.Fatalf("set body = %v", r.Body)
	}

	// add by id: one request with the numeric roleId.
	_, reqs, err = runAgainstFakeServer(t, 200, `{"message":"Role added to group"}`, "groups", "roles", "add", "finance", "12", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	r = expectOneRequest(t, reqs, "POST", adminBase+"/groups/finance/roles")
	if want := map[string]interface{}{"roleId": float64(12)}; !reflect.DeepEqual(r.Body, want) {
		t.Fatalf("add body = %v", r.Body)
	}

	// add / remove by slug: the role is looked up first (the API takes ids).
	_, reqs, err = runAgainstFakeServer(t, 200, `{"data":{"id":12,"slug":"invoice-approver"}}`, "groups", "roles", "add", "finance", "invoice-approver", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	if len(reqs) != 2 || reqs[0].Path != adminBase+"/roles/invoice-approver" || reqs[1].Method != "POST" || reqs[1].Body["roleId"] != float64(12) {
		t.Fatalf("add by slug requests = %+v", reqs)
	}
	_, reqs, err = runAgainstFakeServer(t, 200, `{"data":{"id":"12"}}`, "groups", "roles", "remove", "finance", "invoice-approver", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	if len(reqs) != 2 || reqs[1].Method != "DELETE" || reqs[1].Path != adminBase+"/groups/finance/roles/12" {
		t.Fatalf("remove by slug requests = %+v", reqs)
	}

	// set without roles is refused locally.
	if _, reqs, err = runAgainstFakeServer(t, 200, `{}`, "groups", "roles", "set", "finance"); err == nil || len(reqs) != 0 {
		t.Fatalf("set without --roles: err=%v reqs=%d", err, len(reqs))
	}
}

func TestWebhooksTest(t *testing.T) {
	out, reqs, err := runAgainstFakeServer(t, 200, `{"success":true,"statusCode":200,"deliveryId":"d1","message":"Test webhook delivered successfully"}`, "webhooks", "test", "42", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	expectOneRequest(t, reqs, "POST", adminBase+"/webhooks/42/test")
	if !strings.Contains(out, `"deliveryId": "d1"`) {
		t.Fatalf("JSON should pass through:\n%s", out)
	}

	ok, line := webhookTestOutcome("42", []byte(`{"success":false,"statusCode":500,"deliveryId":"d2"}`))
	if ok || !strings.Contains(line, "HTTP 500") || !strings.Contains(line, "lumo webhooks deliveries get 42 d2") {
		t.Fatalf("failed outcome = %v %q", ok, line)
	}
	if ok, line := webhookTestOutcome("42", []byte(`{"success":true,"statusCode":204,"deliveryId":"d3"}`)); !ok || !strings.Contains(line, "HTTP 204") {
		t.Fatalf("ok outcome = %v %q", ok, line)
	}
}

func TestMcpServersCommands(t *testing.T) {
	// `mcp servers` alone and `mcp servers list` both list.
	for _, args := range [][]string{{"mcp", "servers", "-o", "json"}, {"mcp", "servers", "list", "-o", "json"}} {
		_, reqs, err := runAgainstFakeServer(t, 200, `{"data":[]}`, args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		expectOneRequest(t, reqs, "GET", adminBase+"/mcp/servers")
	}

	_, reqs, err := runAgainstFakeServer(t, 201, `{"data":{"server_id":"mcp_1","resource_uri":"https://invoices.example.com/mcp"}}`,
		"mcp", "servers", "create", "--name", "Invoices", "--resource-uri", "https://invoices.example.com/mcp",
		"--endpoint-url", "https://invoices.example.com/mcp", "--scopes", "invoices:read,invoices:refund", "--basic-scopes", "invoices:read",
		"--token-lifetime", "900", "--require-dpop", "--require-pkce=false", "--tool-authorizer-client", "cli_1", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	r := expectOneRequest(t, reqs, "POST", adminBase+"/mcp/servers")
	want := map[string]interface{}{
		"name": "Invoices", "resource_uri": "https://invoices.example.com/mcp", "endpoint_url": "https://invoices.example.com/mcp",
		"scopes_supported": []interface{}{"invoices:read", "invoices:refund"}, "basic_scopes": []interface{}{"invoices:read"},
		"token_lifetime": float64(900), "require_dpop": true, "require_pkce": false, "tool_authorizer_client_ids": []interface{}{"cli_1"},
	}
	if !reflect.DeepEqual(r.Body, want) {
		t.Fatalf("create body = %v\nwant %v", r.Body, want)
	}

	// Only what was given is sent: the server keeps its defaults.
	_, reqs, err = runAgainstFakeServer(t, 201, `{"data":{}}`, "mcp", "servers", "create", "--name", "A", "--resource-uri", "https://a.example.com/mcp", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	if r := expectOneRequest(t, reqs, "POST", adminBase+"/mcp/servers"); !reflect.DeepEqual(r.Body, map[string]interface{}{"name": "A", "resource_uri": "https://a.example.com/mcp"}) {
		t.Fatalf("minimal body = %v", r.Body)
	}

	if _, reqs, err = runAgainstFakeServer(t, 201, `{}`, "mcp", "servers", "create", "--name", "A"); err == nil || len(reqs) != 0 {
		t.Fatalf("create without --resource-uri: err=%v reqs=%d", err, len(reqs))
	}

	_, reqs, err = runAgainstFakeServer(t, 200, `{"data":{"server_id":"mcp_1"}}`, "mcp", "servers", "get", "mcp_1", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	expectOneRequest(t, reqs, "GET", adminBase+"/mcp/servers/mcp_1")

	_, reqs, err = runAgainstFakeServer(t, 200, `{"message":"deleted"}`, "mcp", "servers", "delete", "mcp_1", "--yes", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	expectOneRequest(t, reqs, "DELETE", adminBase+"/mcp/servers/mcp_1")
}

// CLI-12: `--action` is the entry's action (a short verb that the server
// derives; many event types have none). An event type given to --action
// could never match and is refused locally with a pointer to --event-type.
func TestLogsActionRefusesAnEventType(t *testing.T) {
	for _, cmd := range [][]string{
		{"logs", "list", "--action", "agent.tool_call.reported"},
		{"audit", "list", "--action", "user.created"},
		{"logs", "export", "--action", "agent.tool_call.reported"},
	} {
		_, reqs, err := runAgainstFakeServer(t, 200, `{"data":[]}`, cmd...)
		if err == nil || len(reqs) != 0 || !strings.Contains(err.Error(), "--event-type") {
			t.Fatalf("%v: err=%v reqs=%d, want a local refusal that names --event-type", cmd, err, len(reqs))
		}
	}
	_, reqs, err := runAgainstFakeServer(t, 200, `{"data":[]}`, "audit", "list", "--action", "login", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	if r := expectOneRequest(t, reqs, "GET", adminBase+"/audit-logs"); r.Query.Get("action") != "login" {
		t.Fatalf("query = %v", r.Query)
	}
	_, reqs, err = runAgainstFakeServer(t, 200, `{"data":[]}`, "audit", "list", "--event-type", "agent.tool_call.reported", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	if r := expectOneRequest(t, reqs, "GET", adminBase+"/audit-logs"); r.Query.Get("eventType") != "agent.tool_call.reported" || r.Query.Get("action") != "" {
		t.Fatalf("query = %v", r.Query)
	}
}

// CLI-18: --trace-id on list and export sends traceId (SRV-32). A whole
// traceparent value is reduced to its trace ID; anything else is refused
// locally.
func TestLogsTraceIDFilter(t *testing.T) {
	const trace = "4bf92f3577b34da6a3ce929d0e0e4736"
	for _, cmd := range [][]string{{"logs", "list", "-o", "json"}, {"logs", "export"}} {
		for _, value := range []string{trace, strings.ToUpper(trace), "00-" + trace + "-00f067aa0ba902b7-01"} {
			_, reqs, err := runAgainstFakeServer(t, 200, `{"data":[]}`, append(cmd, "--trace-id", value)...)
			if err != nil {
				t.Fatalf("%v --trace-id %s: %v", cmd, value, err)
			}
			if len(reqs) != 1 || reqs[0].Query.Get("traceId") != trace {
				t.Fatalf("%v --trace-id %s: query = %v", cmd, value, reqs)
			}
		}
	}
	for _, bad := range []string{"abc", trace + "00", "00-" + trace + "-xyz-01"} {
		if _, reqs, err := runAgainstFakeServer(t, 200, `{}`, "logs", "list", "--trace-id", bad); err == nil || len(reqs) != 0 {
			t.Fatalf("--trace-id %q: err=%v reqs=%d", bad, err, len(reqs))
		}
	}
}
