package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/lumoauth/cli/internal/config"
)

// sdkV1Server behaves like a Streamable HTTP server on
// @modelcontextprotocol/sdk 1.32 in stateful mode: it speaks 2025-11-25 and
// older, refuses another MCP-Protocol-Version header with HTTP 400, needs
// initialize first, opens a session, and answers requests as SSE.
type sdkV1Server struct {
	mu          sync.Mutex
	session     string
	initialized bool
	notified    bool
	deleted     bool
	initVersion string
	calls       []string
	// answer overrides the protocolVersion of the initialize result.
	answer string
}

var sdkV1Versions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05", "2024-10-07"}

func (s *sdkV1Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	jsonErr := func(status, code int, msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "error": map[string]interface{}{"code": code, "message": msg}, "id": nil})
	}
	if r.Header.Get("Authorization") != "Bearer tok" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method == "DELETE" {
		if r.Header.Get("Mcp-Session-Id") == s.session {
			s.deleted = true
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var msg struct {
		ID     interface{}            `json:"id"`
		Method string                 `json:"method"`
		Params map[string]interface{} `json:"params"`
	}
	_ = json.Unmarshal(raw, &msg)
	s.calls = append(s.calls, msg.Method)

	if msg.Method == "initialize" {
		requested, _ := msg.Params["protocolVersion"].(string)
		s.initVersion = requested
		version := "2025-11-25"
		if containsString(sdkV1Versions, requested) {
			version = requested
		}
		if s.answer != "" {
			version = s.answer
		}
		s.initialized = true
		s.session = "sess-1"
		w.Header().Set("Mcp-Session-Id", s.session)
		w.Header().Set("Content-Type", "text/event-stream")
		// A priming event without data, then the response.
		_, _ = io.WriteString(w, "id: p1\ndata: \n\n")
		res, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]interface{}{"protocolVersion": version, "capabilities": map[string]interface{}{"tools": map[string]interface{}{}}, "serverInfo": map[string]interface{}{"name": "fake", "version": "1"}}})
		_, _ = io.WriteString(w, "event: message\ndata: "+string(res)+"\n\n")
		return
	}
	if !s.initialized {
		jsonErr(400, -32000, "Bad Request: Server not initialized")
		return
	}
	if r.Header.Get("Mcp-Session-Id") != s.session {
		jsonErr(400, -32000, "Bad Request: Mcp-Session-Id header is required")
		return
	}
	if v := r.Header.Get("MCP-Protocol-Version"); v != "" && !containsString(sdkV1Versions, v) {
		jsonErr(400, -32000, "Bad Request: Unsupported protocol version: "+v+" (supported versions: "+strings.Join(sdkV1Versions, ", ")+")")
		return
	}
	if msg.ID == nil {
		if msg.Method == "notifications/initialized" {
			s.notified = true
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	meta, _ := msg.Params["_meta"].(map[string]interface{})
	if _, ok := meta[mcpMetaProtocolVersion]; ok {
		jsonErr(400, -32602, "2026 _meta keys must not reach a 2025 server in this test")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	res, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]interface{}{"tools": []interface{}{map[string]interface{}{"name": "list_invoices"}}}})
	_, _ = io.WriteString(w, "event: message\ndata: "+string(res)+"\n\n")
}

// A fresh (stateless) SDK server checks the header before anything else.
type sdkV1StatelessFront struct{ inner *sdkV1Server }

func (f sdkV1StatelessFront) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if v := r.Header.Get("MCP-Protocol-Version"); v != "" && !containsString(sdkV1Versions, v) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","error":{"code":-32000,"message":"Bad Request: Unsupported protocol version: `+v+` (supported versions: `+strings.Join(sdkV1Versions, ", ")+`)"},"id":null}`)
		return
	}
	f.inner.ServeHTTP(w, r)
}

func newMcpCall(url string, log io.Writer) *mcpCall {
	return &mcpCall{hc: http.DefaultClient, endpoint: url, token: "tok", log: log}
}

// CLI-6: a server on @modelcontextprotocol/sdk 1.x refuses 2026-07-28; the
// CLI falls back to the newest version that the server lists, runs the
// handshake in a session, sends the request there and ends the session.
func TestMcpCallFallsBackToTheHandshake(t *testing.T) {
	inner := &sdkV1Server{}
	srv := httptest.NewServer(sdkV1StatelessFront{inner})
	defer srv.Close()

	var log bytes.Buffer
	reply, err := newMcpCall(srv.URL, &log).run("auto", "tools/list", map[string]interface{}{})
	if err != nil {
		t.Fatalf("run: %v\nlog:\n%s", err, log.String())
	}
	if reply.status != 200 || reply.version != "2025-11-25" {
		t.Fatalf("reply status=%d version=%s, want 200 2025-11-25; log:\n%s", reply.status, reply.version, log.String())
	}
	if !strings.Contains(string(reply.body), "list_invoices") || !json.Valid(reply.body) {
		t.Fatalf("reply body = %s, want the JSON-RPC result taken out of the SSE stream", reply.body)
	}
	if inner.initVersion != "2025-11-25" || !inner.notified || !inner.deleted {
		t.Fatalf("handshake: initVersion=%q notified=%v deleted=%v", inner.initVersion, inner.notified, inner.deleted)
	}
	if got := strings.Join(inner.calls, ","); got != "initialize,notifications/initialized,tools/list" {
		t.Fatalf("calls = %s", got)
	}
	if !strings.Contains(log.String(), "does not speak MCP 2026-07-28") {
		t.Fatalf("log should explain the fallback:\n%s", log.String())
	}
}

// A server that speaks 2026-07-28 gets exactly one stateless request.
func TestMcpCallStaysStatelessWhenTheServerSpeaksIt(t *testing.T) {
	var seen []http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Clone())
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","tools":[]}}`)
	}))
	defer srv.Close()
	reply, err := newMcpCall(srv.URL, io.Discard).run("auto", "tools/list", nil)
	if err != nil || reply.version != mcpProtocolVersion || len(seen) != 1 {
		t.Fatalf("err=%v version=%s requests=%d", err, reply.version, len(seen))
	}
	if seen[0].Get("MCP-Protocol-Version") != mcpProtocolVersion || seen[0].Get("Mcp-Method") != "tools/list" {
		t.Fatalf("headers = %v", seen[0])
	}
}

// A 2026-07-28 server that refuses a version names what it speaks in
// error.data.supported (code -32022); the CLI picks from that list.
func TestMcpCallUsesTheListOfA2026Refusal(t *testing.T) {
	inner := &sdkV1Server{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("MCP-Protocol-Version") == mcpProtocolVersion {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"Unsupported protocol version","data":{"supported":["2025-06-18"],"requested":"2026-07-28"}}}`)
			return
		}
		inner.ServeHTTP(w, r)
	}))
	defer srv.Close()
	reply, err := newMcpCall(srv.URL, io.Discard).run("auto", "tools/list", nil)
	if err != nil || reply.version != "2025-06-18" || inner.initVersion != "2025-06-18" {
		t.Fatalf("err=%v version=%s initVersion=%s", err, reply.version, inner.initVersion)
	}
}

// When the server answers initialize with a version that the CLI does not
// speak, the CLI stops and shows the server's first answer.
func TestMcpCallRefusesAnUnknownNegotiatedVersion(t *testing.T) {
	inner := &sdkV1Server{answer: "2099-01-01"}
	srv := httptest.NewServer(sdkV1StatelessFront{inner})
	defer srv.Close()
	var log bytes.Buffer
	reply, err := newMcpCall(srv.URL, &log).run("auto", "tools/list", nil)
	if err != nil {
		t.Fatal(err)
	}
	if reply.status != 400 || !strings.Contains(string(reply.body), "Unsupported protocol version") {
		t.Fatalf("reply = %d %s, want the first refusal", reply.status, reply.body)
	}
	if !strings.Contains(log.String(), `"2099-01-01"`) {
		t.Fatalf("log should name the answered version:\n%s", log.String())
	}
}

func TestMcpCallProtocolVersionFlag(t *testing.T) {
	inner := &sdkV1Server{}
	srv := httptest.NewServer(sdkV1StatelessFront{inner})
	defer srv.Close()
	reply, err := newMcpCall(srv.URL, io.Discard).run("2025-06-18", "tools/list", nil)
	if err != nil || reply.version != "2025-06-18" || inner.calls[0] != "initialize" {
		t.Fatalf("err=%v version=%s calls=%v", err, reply.version, inner.calls)
	}
	if _, err := newMcpCall(srv.URL, io.Discard).run("2024-01-01", "tools/list", nil); err == nil {
		t.Fatal("an unknown --protocol-version must be refused")
	}
}

func TestReadSSEResponsePicksTheResponseWithTheID(t *testing.T) {
	stream := "id: p\ndata: \n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{}}\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"ok\":true}}\n\n"
	got, err := readSSEResponse(strings.NewReader(stream), 2)
	if err != nil || string(got) != `{"jsonrpc":"2.0","id":2,"result":{"ok":true}}` {
		t.Fatalf("got %s, %v", got, err)
	}
}

// The whole command against one fake: the LumoAuth Admin API (server and
// token) and an SDK 1.x MCP server.
func TestMcpTestCommandAgainstAnSDKv1Server(t *testing.T) {
	t.Setenv("LUMO_CONFIG_DIR", t.TempDir())
	t.Setenv(config.EnvProfile, "")
	config.SetProfileOverride("")

	inner := &sdkV1Server{}
	mux := http.NewServeMux()
	mux.Handle("/mcp", sdkV1StatelessFront{inner})
	var srv *httptest.Server
	mux.HandleFunc("/orgs/acme/api/v1/admin/mcp/servers/s1", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"data":{"server_id":"s1","resource_uri":"`+srv.URL+`/mcp","endpoint_url":"`+srv.URL+`/mcp","scopes_supported":["invoices:read"]}}`)
	})
	mux.HandleFunc("/orgs/acme/api/v1/admin/agents/a1/token", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"data":{"accessToken":"tok","tokenType":"Bearer","expiresIn":300,"scopes":["invoices:read"]}}`)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()
	t.Setenv("LUMO_API_KEY", "lmk_test")
	t.Setenv("LUMO_ORG", "acme")
	t.Setenv("LUMO_BASE_URL", srv.URL)

	oldOut, oldErr := os.Stdout, os.Stderr
	r, w, _ := os.Pipe()
	os.Stdout, os.Stderr = w, w
	resetCommandFlags(rootCmd)
	rootCmd.SetArgs([]string{"mcp", "test", "s1", "a1", "-o", "json"})
	err := rootCmd.Execute()
	w.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	rootCmd.SetArgs(nil)
	resetCommandFlags(rootCmd)
	flagFormat = ""
	if err != nil {
		t.Fatalf("mcp test: %v\n%s", err, buf.String())
	}
	if !strings.Contains(buf.String(), `"list_invoices"`) || !strings.Contains(buf.String(), "← protocol 2025-11-25, session sess-1") {
		t.Fatalf("output:\n%s", buf.String())
	}
}

// CLI-15: `mcp discovery` uses the CLI's HTTP client, so --insecure works
// against a server with a certificate that the system does not trust (as
// a local dev server has), and without it the certificate is checked.
func TestMcpDiscoveryHonoursInsecure(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/orgs/acme/api/v1/.well-known/oauth-protected-resource/mcp/s1" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"resource":"https://invoices.example.com/mcp"}`)
	}))
	defer srv.Close()

	run := func(args ...string) (string, error) {
		t.Setenv("LUMO_CONFIG_DIR", t.TempDir())
		t.Setenv(config.EnvProfile, "")
		config.SetProfileOverride("")
		t.Setenv("LUMO_API_KEY", "lmk_test")
		t.Setenv("LUMO_ORG", "acme")
		t.Setenv("LUMO_BASE_URL", srv.URL)
		t.Setenv("LUMO_INSECURE", "")
		oldOut := os.Stdout
		r, w, _ := os.Pipe()
		os.Stdout = w
		resetCommandFlags(rootCmd)
		rootCmd.SetArgs(args)
		err := rootCmd.Execute()
		w.Close()
		os.Stdout = oldOut
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)
		rootCmd.SetArgs(nil)
		resetCommandFlags(rootCmd)
		flagFormat = ""
		return buf.String(), err
	}

	out, err := run("mcp", "discovery", "s1", "--insecure")
	if err != nil || !strings.Contains(out, "invoices.example.com") {
		t.Fatalf("with --insecure: err=%v out=%q", err, out)
	}
	if _, err := run("mcp", "discovery", "s1"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("without --insecure the self-signed certificate must be refused, got %v", err)
	}
}
