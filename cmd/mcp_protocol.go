package cmd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/lumoauth/cli/internal/agentkey"
)

// mcpCall sends one JSON-RPC request to an MCP server for `lumo mcp test`
// and negotiates the protocol version:
//
//  1. It tries the newest revision, MCP 2026-07-28 (stateless).
//  2. When the server refuses that version, it reads the versions that the
//     server lists, takes the newest one that the CLI also speaks, and runs
//     the initialize handshake of the older revisions. The server's answer
//     to initialize decides the version; the request then follows in that
//     session.
type mcpCall struct {
	hc       *http.Client
	endpoint string
	token    string
	log      io.Writer

	// dpopKey, when set, makes every request a DPoP request (RFC 9449):
	// "Authorization: DPoP <token>" plus a fresh proof in the DPoP header
	// that names this method and URL and the hash of the token. The token
	// must have been issued to this key.
	dpopKey *agentkey.Key
	// authorization, when set, is sent as the Authorization header as it is
	// ('lumo mcp doctor' uses it for calls that a server must refuse).
	authorization string
	// noAuth sends no Authorization header at all.
	noAuth bool
	// dpopNonce is the server's last DPoP-Nonce (RFC 9449 §9).
	dpopNonce string
}

// authorize puts the credential of this call on a request.
func (m *mcpCall) authorize(req *http.Request) error {
	switch {
	case m.noAuth:
		return nil
	case m.authorization != "":
		req.Header.Set("Authorization", m.authorization)
		return nil
	case m.dpopKey != nil:
		proof, err := m.dpopKey.Proof(req.Method, req.URL.String(), m.token, m.dpopNonce)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "DPoP "+m.token)
		req.Header.Set("DPoP", proof)
		return nil
	}
	req.Header.Set("Authorization", "Bearer "+m.token)
	return nil
}

// mcpReply is the answer to the request that the person asked for.
type mcpReply struct {
	status  int
	header  http.Header
	body    []byte // the JSON-RPC message (taken out of an SSE stream), or the raw body
	version string // the protocol version that was used
}

const (
	mcpMetaProtocolVersion    = "io.modelcontextprotocol/protocolVersion"
	mcpMetaClientCapabilities = "io.modelcontextprotocol/clientCapabilities"
	mcpMetaClientInfo         = "io.modelcontextprotocol/clientInfo"
	// JSON-RPC error code of MCP 2026-07-28 for an unsupported version.
	mcpUnsupportedProtocolVersion = -32022
)

// run calls method with params. version is "auto" (negotiate), or one of
// mcpSupportedVersions() to use only that one.
func (m *mcpCall) run(version, method string, params map[string]interface{}) (*mcpReply, error) {
	version = strings.TrimSpace(version)
	switch {
	case version == "" || version == "auto":
		reply, err := m.stateless(method, params)
		if err != nil {
			return nil, err
		}
		refused, listed := mcpVersionRefusal(reply)
		if !refused {
			return reply, nil
		}
		pick := mcpPickHandshakeVersion(listed)
		if len(listed) > 0 {
			fmt.Fprintf(m.log, "  The server does not speak MCP %s (it lists %s). Trying the %s handshake.\n", mcpProtocolVersion, strings.Join(listed, ", "), pick)
		} else {
			fmt.Fprintf(m.log, "  The server refused the MCP %s request. Trying the %s handshake.\n", mcpProtocolVersion, pick)
		}
		fallback, err := m.handshake(pick, method, params)
		if err != nil {
			// Show the first answer: it is the server's own explanation.
			fmt.Fprintf(m.log, "  The handshake failed too: %v\n", err)
			return reply, nil
		}
		return fallback, nil
	case version == mcpProtocolVersion:
		return m.stateless(method, params)
	case containsString(mcpHandshakeVersions, version):
		return m.handshake(version, method, params)
	}
	return nil, fmt.Errorf("--protocol-version must be auto or one of %s (got %q)", strings.Join(mcpSupportedVersions(), ", "), version)
}

// stateless sends the request in the MCP 2026-07-28 shape: protocol version
// and client capabilities in _meta, mirrored in the MCP-Protocol-Version,
// Mcp-Method and Mcp-Name headers.
func (m *mcpCall) stateless(method string, params map[string]interface{}) (*mcpReply, error) {
	p := copyParams(params)
	meta, _ := p["_meta"].(map[string]interface{})
	if meta == nil {
		meta = map[string]interface{}{}
	}
	meta[mcpMetaProtocolVersion] = mcpProtocolVersion
	meta[mcpMetaClientCapabilities] = map[string]interface{}{}
	meta[mcpMetaClientInfo] = map[string]interface{}{"name": "lumo-cli", "version": Version}
	p["_meta"] = meta

	headers := map[string]string{"MCP-Protocol-Version": mcpProtocolVersion, "Mcp-Method": method}
	if name := mcpNameHeader(method, p); name != "" {
		headers["Mcp-Name"] = name
	}
	status, header, body, err := m.post(rpcRequest(1, method, p), headers, 1)
	if err != nil {
		return nil, fmt.Errorf("MCP request failed: %w", err)
	}
	fmt.Fprintf(m.log, "← HTTP %d\n", status)
	return &mcpReply{status: status, header: header, body: body, version: mcpProtocolVersion}, nil
}

// handshake runs initialize with the requested version, accepts the
// version that the server answers when the CLI speaks it, sends
// notifications/initialized and then the request, in the session that the
// server opened (if any). It ends the session afterwards.
func (m *mcpCall) handshake(requested, method string, params map[string]interface{}) (*mcpReply, error) {
	initReq := rpcRequest(1, "initialize", map[string]interface{}{
		"protocolVersion": requested,
		"capabilities":    map[string]interface{}{},
		"clientInfo":      map[string]interface{}{"name": "lumo-cli", "version": Version},
	})
	fmt.Fprintf(m.log, "→ initialize (protocol %s)\n", requested)
	status, header, body, err := m.post(initReq, nil, 1)
	if err != nil {
		return nil, fmt.Errorf("initialize: %w", err)
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		// The server refused the credential before any protocol work: that
		// answer is the result of the call.
		fmt.Fprintf(m.log, "← HTTP %d\n", status)
		return &mcpReply{status: status, header: header, body: body, version: requested}, nil
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("initialize answered HTTP %d: %s", status, snippet(body))
	}
	var init struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &init); err != nil {
		return nil, fmt.Errorf("initialize: the answer is not a JSON-RPC message: %s", snippet(body))
	}
	if init.Error != nil {
		return nil, fmt.Errorf("initialize: %s (code %d)", init.Error.Message, init.Error.Code)
	}
	version := init.Result.ProtocolVersion
	if !containsString(mcpHandshakeVersions, version) {
		return nil, fmt.Errorf("the server answered initialize with protocol version %q, which lumo does not speak (it speaks %s)", version, strings.Join(mcpSupportedVersions(), ", "))
	}
	session := header.Get("Mcp-Session-Id")
	if session != "" {
		fmt.Fprintf(m.log, "← protocol %s, session %s\n", version, session)
	} else {
		fmt.Fprintf(m.log, "← protocol %s\n", version)
	}

	headers := map[string]string{"MCP-Protocol-Version": version}
	if session != "" {
		headers["Mcp-Session-Id"] = session
		defer m.endSession(headers)
	}
	if st, _, b, err := m.post(map[string]interface{}{"jsonrpc": "2.0", "method": "notifications/initialized"}, headers, nil); err != nil {
		return nil, fmt.Errorf("notifications/initialized: %w", err)
	} else if st < 200 || st >= 300 {
		return nil, fmt.Errorf("notifications/initialized answered HTTP %d: %s", st, snippet(b))
	}

	fmt.Fprintf(m.log, "→ %s (protocol %s)\n", method, version)
	status, header, body, err = m.post(rpcRequest(2, method, copyParams(params)), headers, 2)
	if err != nil {
		return nil, fmt.Errorf("MCP request failed: %w", err)
	}
	fmt.Fprintf(m.log, "← HTTP %d\n", status)
	return &mcpReply{status: status, header: header, body: body, version: version}, nil
}

// endSession asks the server to end the session (DELETE, best effort).
func (m *mcpCall) endSession(headers map[string]string) {
	req, err := http.NewRequest("DELETE", m.endpoint, nil)
	if err != nil {
		return
	}
	if m.authorize(req) != nil {
		return
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if resp, err := m.hc.Do(req); err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

// post sends one JSON-RPC message. For a request (wantID set) the answer is
// the JSON-RPC response with that id, also when the server answers with an
// SSE stream; otherwise the body as it came.
func (m *mcpCall) post(msg map[string]interface{}, headers map[string]string, wantID interface{}) (int, http.Header, []byte, error) {
	status, header, body, err := m.postOnce(msg, headers, wantID)
	// RFC 9449 §9: a resource server may ask for a nonce in the proof. The
	// request is sent once more with it.
	if err == nil && m.dpopKey != nil && status == http.StatusUnauthorized {
		if nonce := header.Get("DPoP-Nonce"); nonce != "" && nonce != m.dpopNonce {
			m.dpopNonce = nonce
			return m.postOnce(msg, headers, wantID)
		}
	}
	return status, header, body, err
}

func (m *mcpCall) postOnce(msg map[string]interface{}, headers map[string]string, wantID interface{}) (int, http.Header, []byte, error) {
	payload, _ := json.Marshal(msg)
	req, err := http.NewRequest("POST", m.endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, nil, err
	}
	if err := m.authorize(req); err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	// Streamable HTTP: the client accepts both media types.
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := m.hc.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	if wantID != nil && strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		body, err := readSSEResponse(resp.Body, wantID)
		return resp.StatusCode, resp.Header, body, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, resp.Header, body, err
}

// readSSEResponse reads an SSE stream until the JSON-RPC response with the
// given id arrives, and returns that message.
func readSSEResponse(r io.Reader, wantID interface{}) ([]byte, error) {
	want, _ := json.Marshal(wantID)
	reader := bufio.NewReader(r)
	var data strings.Builder
	var last []byte
	flush := func() []byte {
		if data.Len() == 0 {
			return nil
		}
		raw := []byte(data.String())
		data.Reset()
		var msg struct {
			ID json.RawMessage `json:"id"`
		}
		if json.Unmarshal(raw, &msg) != nil {
			return nil
		}
		last = raw
		if bytes.Equal(bytes.TrimSpace(msg.ID), want) {
			return raw
		}
		return nil
	}
	for {
		line, err := reader.ReadString('\n')
		trimmed := strings.TrimRight(line, "\r\n")
		switch {
		case trimmed == "" && line != "":
			if found := flush(); found != nil {
				return found, nil
			}
		case strings.HasPrefix(trimmed, "data:"):
			if data.Len() > 0 {
				data.WriteString("\n")
			}
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(trimmed, "data:"), " "))
		}
		if err != nil {
			if found := flush(); found != nil {
				return found, nil
			}
			if last != nil {
				return last, nil
			}
			if err == io.EOF {
				return nil, fmt.Errorf("the event stream ended without a response")
			}
			return nil, err
		}
	}
}

var mcpVersionPattern = regexp.MustCompile(`\d{4}-\d{2}-\d{2}`)

// mcpVersionRefusal tells whether the server refused the stateless request
// because of its protocol version, and which versions it lists.
//
// A server on MCP 2026-07-28 answers JSON-RPC error -32022 with
// data.supported. A server on an earlier revision (for example
// @modelcontextprotocol/sdk 1.x) answers HTTP 400 with a message such as
// "Bad Request: Unsupported protocol version: 2026-07-28 (supported
// versions: 2025-11-25, …)", or refuses a request that came without a
// handshake or session with HTTP 400.
func mcpVersionRefusal(r *mcpReply) (bool, []string) {
	var msg struct {
		Error *struct {
			Code    int             `json:"code"`
			Message string          `json:"message"`
			Data    json.RawMessage `json:"data"`
		} `json:"error"`
	}
	_ = json.Unmarshal(r.body, &msg)
	if msg.Error == nil {
		return r.status == http.StatusBadRequest, nil
	}
	var listed []string
	var data struct {
		Supported         []string `json:"supported"`
		SupportedVersions []string `json:"supportedVersions"`
	}
	if len(msg.Error.Data) > 0 && json.Unmarshal(msg.Error.Data, &data) == nil {
		listed = append(data.Supported, data.SupportedVersions...)
	}
	lower := strings.ToLower(msg.Error.Message)
	if len(listed) == 0 {
		if i := strings.Index(lower, "supported version"); i >= 0 {
			listed = mcpVersionPattern.FindAllString(msg.Error.Message[i:], -1)
		}
	}
	refused := msg.Error.Code == mcpUnsupportedProtocolVersion ||
		strings.Contains(lower, "protocol version") ||
		r.status == http.StatusBadRequest
	return refused, listed
}

// mcpPickHandshakeVersion returns the newest handshake version that the
// server lists, or the CLI's newest when the server lists none that the
// CLI speaks (initialize then lets the server name its own).
func mcpPickHandshakeVersion(listed []string) string {
	for _, v := range mcpHandshakeVersions {
		if containsString(listed, v) {
			return v
		}
	}
	return mcpHandshakeVersions[0]
}

func rpcRequest(id int, method string, params map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{"jsonrpc": "2.0", "id": id, "method": method, "params": params}
}

// copyParams copies params one level deep (and _meta), so that the
// stateless attempt's _meta never reaches the handshake request.
func copyParams(params map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(params))
	for k, v := range params {
		out[k] = v
	}
	if meta, ok := params["_meta"].(map[string]interface{}); ok {
		cp := make(map[string]interface{}, len(meta))
		for k, v := range meta {
			cp[k] = v
		}
		out["_meta"] = cp
	}
	return out
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}
