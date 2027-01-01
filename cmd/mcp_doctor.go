package cmd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/lumoauth/cli/internal/agentkey"
	"github.com/lumoauth/cli/internal/client"
	"github.com/lumoauth/cli/internal/config"
	"github.com/lumoauth/cli/internal/enrollment"
	"github.com/spf13/cobra"
)

// `lumo mcp doctor <url>` checks an MCP server from the outside, step by
// step, in the order in which a client meets the steps. It names the first
// step that fails together with the fix, and then says for each well-known
// client whether the server's settings fit it.

var mcpDoctorCmd = &cobra.Command{
	Use:   "doctor <resource-url>",
	Short: "Check an MCP server's authorization from the outside, step by step",
	Long: `Check the authorization of an MCP server the way a client meets it, and
name the first step that fails together with the fix.

The command needs no LumoAuth account and no 'lumo login'. It checks the MCP
server of any vendor, with any authorization server: steps 1 to 6 and the
first three refusals of step 8 send no credential.

<resource-url> is the address that clients use. The checks, in order:

  1. The address answers, over TLS.
  2. A call without a token is refused with HTTP 401, and the answer names
     the protected resource metadata (RFC 9728).
  3. The metadata can be read, and its resource is this address.
  4. The authorization server publishes its metadata (RFC 8414 or OpenID
     Connect discovery) under the same issuer, with PKCE S256, and says
     whether the authorization response carries iss (RFC 9207).
  5. How a client gets a client id: Client ID Metadata Documents, dynamic
     client registration, or a client that somebody registers by hand.
  6. Whether the server requires DPoP (RFC 9449).
  7. A token for the server can be issued, and it names the server as its
     audience (RFC 8707).
  8. Calls that the server must refuse: a random token, a token without a
     signature, a token signed with a foreign key, a valid token for another
     audience, a bound token without its proof or with a proof from another
     key, and (with --check-expiry) an expired token.
  9. tools/list with the good token.

Step 7, the other refusals of step 8 and step 9 need a token. Without one
they are reported as skipped, and the status of the run does not change.
Give the run one of these:

  --interactive        You sign in through the browser, as a person does in
                       an MCP client (authorization code with PKCE). It
                       works with any authorization server. A LumoAuth
                       organization that accepts Client ID Metadata
                       Documents publishes a client for this CLI, and the
                       run uses it. Otherwise the run registers a client
                       when the authorization server registers clients
                       openly, and else it needs --client-id.
  --agent <agent-id>   For a server behind LumoAuth. The CLI requests the
                       token as that agent: with the key of an agent that
                       was enrolled on this machine ('lumo agents enroll'),
                       with the agent's client secret from
                       LUMOAUTH_AGENT_CLIENT_SECRET, or with a token that
                       the Admin API mints. When the server requires DPoP,
                       the minted token is bound to a key that exists only
                       for this run.

The last part compares the server's settings with Claude Code, Claude.ai
connectors, ChatGPT connectors, Cursor, VS Code with Copilot, Windsurf and
Codex. Each statement about a client names its source: a test with a dated
version, or the client's documentation. Where neither exists, the doctor
says "not verified".

The command prints no token, key or secret. It exits with status 1 when a
check fails; warnings and skipped checks do not change the status.`,
	Example: `  lumo mcp doctor http://localhost:3000/mcp
  lumo mcp doctor https://mcp.example.com/mcp --json
  lumo mcp doctor https://mcp.example.com/mcp --interactive
  lumo mcp doctor "$(lumo mcp servers list -o json | jq -r '.data[0].endpoint_url')"
  lumo mcp doctor https://mcp.example.com/mcp --agent "$(lumo agents enrollments -o json | jq -r '.[0].agent_id')"`,
	Args: cobra.ExactArgs(1),
	RunE: runMcpDoctor,
}

func init() {
	f := mcpDoctorCmd.Flags()
	f.String("agent", "", "Request the token as this agent (agent id)")
	f.String("scope", "", "Scope of the token (default: the scope that the server's 401 names)")
	f.Bool("interactive", false, "Sign in through the browser to get the token")
	f.String("client-id", "", "With --interactive: the client id to sign in with (a registered public client, or the address of a Client ID Metadata Document). Default: the client that the authorization server publishes for this CLI")
	f.Int("callback-port", 0, "With --interactive: the port on 127.0.0.1 for the redirect (default: a free port)")
	f.Bool("check-expiry", false, "Also wait until a token has expired and check that the server refuses it (about two minutes; needs a token from the Admin API)")
	f.Bool("json", false, "Print the result as JSON (same as -o json)")
	mcpCmd.AddCommand(mcpDoctorCmd)
}

// mcpDoctorReport is the result, in the form of --json.
type mcpDoctorReport struct {
	OK           bool               `json:"ok"`
	Resource     string             `json:"resource"`
	Checks       []mcpDoctorCheck   `json:"checks"`
	FirstFailure *mcpDoctorCheck    `json:"first_failure"`
	Summary      map[string]int     `json:"summary"`
	Server       mcpServerFacts     `json:"server"`
	Clients      []mcpClientVerdict `json:"clients"`
	ClientData   string             `json:"client_data_updated,omitempty"`
	Version      string             `json:"version"`
}

func buildMcpDoctorReport(d *mcpDoctor) *mcpDoctorReport {
	r := &mcpDoctorReport{Resource: d.target, Checks: d.checks, Server: d.facts, Version: Version,
		Summary: map[string]int{"passed": 0, "failed": 0, "warnings": 0, "skipped": 0, "security_failures": 0}, Clients: []mcpClientVerdict{}}
	for i, c := range d.checks {
		switch c.Status {
		case mcpPass:
			r.Summary["passed"]++
		case mcpFail:
			r.Summary["failed"]++
			if c.Security {
				r.Summary["security_failures"]++
			}
			if r.FirstFailure == nil {
				r.FirstFailure = &d.checks[i]
			}
		case mcpWarn:
			r.Summary["warnings"]++
		case mcpSkip:
			r.Summary["skipped"]++
		}
	}
	r.OK = r.Summary["failed"] == 0
	if d.as != nil {
		if catalog, err := loadMcpClients(); err == nil {
			r.ClientData = catalog.Updated
			for _, c := range catalog.Clients {
				r.Clients = append(r.Clients, evaluateClient(c, d.facts))
			}
		}
	}
	return r
}

var mcpDoctorSteps = []struct{ id, title string }{
	{"address", "Address"},
	{"challenge", "Without a token"},
	{"metadata", "Protected resource metadata"},
	{"authorization_server", "Authorization server"},
	{"registration", "Client registration"},
	{"dpop", "DPoP"},
	{"token", "Token"},
	{"refusals", "Calls that the server must refuse"},
	{"call", "With a good token"},
}

func printMcpDoctorReport(w io.Writer, r *mcpDoctorReport) {
	icons := map[string]string{mcpPass: "✓", mcpFail: "✗", mcpWarn: "!", mcpSkip: "-", mcpInfo: "·"}
	fmt.Fprintf(w, "MCP server %s\n", r.Resource)
	for _, step := range mcpDoctorSteps {
		first := true
		for _, c := range r.Checks {
			if c.Step != step.id {
				continue
			}
			if first {
				fmt.Fprintf(w, "\n%s\n", step.title)
				first = false
			}
			fmt.Fprintf(w, "  %s %s\n", icons[c.Status], c.Name)
			if c.Detail != "" {
				fmt.Fprintf(w, "      %s\n", c.Detail)
			}
			if c.Fix != "" && c.Status != mcpPass {
				fmt.Fprintf(w, "      → %s\n", c.Fix)
			}
		}
	}
	fmt.Fprintf(w, "\n%d passed, %d failed, %d warnings, %d skipped\n", r.Summary["passed"], r.Summary["failed"], r.Summary["warnings"], r.Summary["skipped"])
	if f := r.FirstFailure; f != nil {
		kind := ""
		if f.Security {
			kind = " (security)"
		}
		fmt.Fprintf(w, "\nFirst problem%s: %s\n  %s\n", kind, f.Name, f.Detail)
		if f.Fix != "" {
			fmt.Fprintf(w, "  Fix: %s\n", f.Fix)
		}
		if f.Spec != "" {
			fmt.Fprintf(w, "  See: %s\n", f.Spec)
		}
	}
	if len(r.Clients) > 0 {
		fmt.Fprintf(w, "\nClients (client data of %s)\n", r.ClientData)
		for _, c := range r.Clients {
			fmt.Fprintf(w, "  %-22s %s\n", c.Name, c.Verdict)
			for _, reason := range c.Reasons {
				fmt.Fprintf(w, "      %s\n", reason)
			}
		}
	}
}

func runMcpDoctor(cmd *cobra.Command, args []string) error {
	p := getPrinter()
	asJSON, _ := cmd.Flags().GetBool("json")
	asJSON = asJSON || p.IsJSON()

	// The configuration is optional: the public checks need none.
	cfg, _ := getConfig()
	insecure := flagInsecure || (cfg != nil && cfg.Insecure)
	hc := noRedirectClient(client.NewHTTPClient(insecure, 30*time.Second))

	d := &mcpDoctor{target: strings.TrimSpace(args[0]), hc: hc, log: os.Stderr, sleep: time.Sleep, openBrowser: openBrowser}
	d.scope, _ = cmd.Flags().GetString("scope")
	d.checkExpiry, _ = cmd.Flags().GetBool("check-expiry")
	agentID, _ := cmd.Flags().GetString("agent")
	interactive, _ := cmd.Flags().GetBool("interactive")
	if agentID != "" && interactive {
		return fmt.Errorf("pass --agent or --interactive, not both")
	}
	d.noToken = fmt.Sprintf("Run the command again with a token source: lumo mcp doctor %s --interactive to sign in through the browser (any authorization server), or --agent <agent-id> for a server behind LumoAuth (any agent of the organization; an agent enrolled on this machine with 'lumo agents enroll' needs no Admin API credential).", d.target)
	switch {
	case agentID != "":
		d.tokenFor = func(resource, scope string, requireDpop bool) (*mcpToken, error) {
			return doctorAgentToken(d, cfg, agentID, resource, scope, requireDpop)
		}
	case interactive:
		clientID, _ := cmd.Flags().GetString("client-id")
		port, _ := cmd.Flags().GetInt("callback-port")
		d.tokenFor = func(resource, scope string, requireDpop bool) (*mcpToken, error) {
			if resource == "" {
				return nil, errors.New("a second sign-in would be needed")
			}
			return doctorInteractiveToken(d, clientID, port, resource, scope, requireDpop)
		}
	}
	d.beforeToken = func() {
		if d.tokenFor != nil {
			return
		}
		// Name the exact command when this machine holds a fitting agent.
		found, _ := enrollment.List()
		for _, st := range found {
			if st.Issuer == d.facts.Issuer {
				d.noToken = fmt.Sprintf("This machine holds an enrolled agent of that authorization server. Run: lumo mcp doctor %s --agent %s", d.target, st.AgentID)
				return
			}
		}
	}

	d.run()
	doctorReadRegistration(d, cfg)
	report := buildMcpDoctorReport(d)
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		printMcpDoctorReport(os.Stdout, report)
	}
	if !report.OK {
		os.Exit(ExitGeneral)
	}
	return nil
}

func configuredIssuer(cfg *config.Config) string {
	if cfg == nil || cfg.BaseURL == "" || cfg.OrgID == "" {
		return ""
	}
	return strings.TrimRight(cfg.BaseURL, "/") + "/orgs/" + url.PathEscape(cfg.OrgID) + "/api/v1"
}

// doctorAgentToken requests a token as an agent. A credential goes only to
// the authorization server that it belongs to: the stored token endpoint of
// an enrollment whose issuer is the server's issuer, or the organization
// that this CLI is signed in to when that is the server's issuer.
func doctorAgentToken(d *mcpDoctor, cfg *config.Config, agentID, resource, scope string, requireDpop bool) (*mcpToken, error) {
	issuer := d.facts.Issuer
	found, _ := enrollment.List()
	for _, st := range found {
		if st.AgentID == agentID && st.Issuer == issuer {
			return enrolledAgentToken(d.hc, st, resource, scope)
		}
	}
	if mine := configuredIssuer(cfg); mine != issuer {
		if mine == "" {
			return nil, fmt.Errorf("agent %s is not enrolled on this machine for %s, and this CLI is not signed in. Run 'lumo login', or 'lumo agents enroll'", agentID, issuer)
		}
		return nil, fmt.Errorf("the server's authorization server is %s, and this CLI is set to %s. Pass --org (or --profile) for the organization of the server", issuer, mine)
	}
	if secret := agentClientSecretFromEnv(); secret != "" {
		return secretAgentToken(d.hc, str(d.as, "token_endpoint"), agentID, secret, resource, scope)
	}
	c, err := getClient()
	if err != nil {
		return nil, err
	}
	ttl := 300
	if d.checkExpiry && d.token != nil {
		// The token for the expiry check: the shortest lifetime that the
		// Admin API gives.
		ttl = 60
	}
	var scopes []string
	if scope != "" {
		scopes = strings.Fields(scope)
	}
	return adminMintToken(c, agentID, resource, scopes, ttl, requireDpop)
}

// doctorReadRegistration reads the server's registration through the Admin
// API when this CLI is signed in to the organization that issues the
// server's tokens. It is best effort: without a credential the report just
// lacks these lines.
func doctorReadRegistration(d *mcpDoctor, cfg *config.Config) {
	if d.as == nil || !d.issuerOK || configuredIssuer(cfg) != d.facts.Issuer {
		return
	}
	c, err := getClient()
	if err != nil {
		return
	}
	resource := str(d.prm, "resource")
	resp, err := c.Get("/mcp/servers", url.Values{"search": {resource}, "limit": {"100"}})
	if err != nil {
		return
	}
	rows, err := listRows(resp)
	if err != nil {
		return
	}
	for _, s := range rows {
		if cell(s, "resource_uri") != resource {
			continue
		}
		serverID, state := cell(s, "server_id"), cell(s, "status")
		allowed, _ := s["allowed_client_ids"].([]interface{})
		d.facts.AllowedClients = len(allowed)
		detail := fmt.Sprintf("Registered in LumoAuth as %s (status %s).", serverID, state)
		status := mcpInfo
		fix := ""
		if len(allowed) > 0 {
			detail += fmt.Sprintf(" It issues tokens to %d listed clients only, so a client that registers by itself gets no token until its client id is on the list.", len(allowed))
		}
		if state != "active" {
			status, fix = mcpWarn, fmt.Sprintf("No token is issued for a server that is not active. Run: lumo mcp servers update %s --status active", serverID)
		}
		d.add(mcpDoctorCheck{ID: "registration.lumoauth", Step: "registration", Name: "Registration in LumoAuth", Status: status, Detail: detail, Fix: fix})
		d.add(doctorEnforcementCheck(s))
		return
	}
}

// doctorEnforcementCheck says whether the MCP server applies the per-tool
// grants and tool approvals that are switched on in LumoAuth. The server
// applies them when it asks LumoAuth with its server key. Where it never
// asked, the portal shows protections that are not in force: every tool
// runs for every caller with a valid token. That is a security failure.
func doctorEnforcementCheck(server map[string]interface{}) mcpDoctorCheck {
	check := mcpDoctorCheck{ID: "registration.enforcement", Step: "registration", Name: "The server applies the per-tool grants and tool approvals of LumoAuth"}
	grants, _ := server["tool_policy_enabled"].(bool)
	pinning, _ := server["tool_pinning_mode"].(string)
	note := mcpEnforcementNote(server)
	check.Detail, check.Fix = note.Text, note.Fix
	switch {
	case note.Text == "":
		check.Status = mcpSkip
		check.Detail = "The server checks no token, so it has no per-tool grants."
	case !note.Problem:
		check.Status = mcpPass
	case note.Unknown || cell(server, "check_in_state") == "stale":
		check.Status = mcpWarn
	case !grants && pinning != "enforce":
		// Nothing is switched on that the server would have to apply.
		check.Status = mcpWarn
	default:
		check.Status, check.Security = mcpFail, true
	}
	return check
}

// ── sign-in through the browser ────────────────────────────────────────

func pkcePair() (verifier, challenge string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

// doctorInteractiveToken runs the authorization code flow with PKCE on a
// loopback address, as an MCP client on a developer's machine does.
func doctorInteractiveToken(d *mcpDoctor, clientID string, port int, resource, scope string, requireDpop bool) (*mcpToken, error) {
	authzEP, tokenEP := str(d.as, "authorization_endpoint"), str(d.as, "token_endpoint")
	if !safeEndpoint(authzEP) || !safeEndpoint(tokenEP) {
		return nil, errors.New("the authorization server's metadata names no usable authorization and token endpoint")
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, fmt.Errorf("could not listen on 127.0.0.1:%d for the redirect: %w", port, err)
	}
	defer ln.Close()
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/callback", ln.Addr().(*net.TCPAddr).Port)

	cleanup := func() {}
	if clientID == "" {
		clientID = cliMetadataClientID(d.as)
	}
	if clientID != "" && clientID == cliMetadataClientID(d.as) {
		fmt.Fprintf(d.log, "Signing in as the LumoAuth CLI, with the client that the authorization server publishes (%s).\n", clientID)
	}
	if clientID == "" {
		if d.facts.DCR != "open" || !safeEndpoint(str(d.as, "registration_endpoint")) {
			return nil, fmt.Errorf("--interactive needs a client id: the authorization server publishes no client for this CLI (lumoauth_cli_client_id) and does not register clients openly. Register a public client with the redirect address http://127.0.0.1/callback (any port), and pass --client-id")
		}
		clientID, cleanup, err = doctorRegisterClient(d, redirectURI)
		if err != nil {
			return nil, err
		}
	}
	defer cleanup()

	verifier, challenge, err := pkcePair()
	if err != nil {
		return nil, err
	}
	state := doctorRandomHex(16)
	var dpopKey *agentkey.Key
	q := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirectURI},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "state": {state}, "resource": {resource},
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	if requireDpop || len(strList(d.as, "dpop_signing_alg_values_supported")) > 0 {
		if dpopKey, err = agentkey.Generate(); err != nil {
			return nil, err
		}
		q.Set("dpop_jkt", dpopKey.Thumbprint())
	}
	sep := "?"
	if strings.Contains(authzEP, "?") {
		sep = "&"
	}
	authURL := authzEP + sep + q.Encode()

	type callback struct{ code, state, iss, errCode, errDesc string }
	got := make(chan callback, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		v := r.URL.Query()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "lumo mcp doctor received the answer. You can close this window.")
		select {
		case got <- callback{v.Get("code"), v.Get("state"), v.Get("iss"), v.Get("error"), v.Get("error_description")}:
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	fmt.Fprintf(d.log, "Open this address in your browser to sign in:\n  %s\n", authURL)
	if d.openBrowser != nil {
		_ = d.openBrowser(authURL)
	}
	var cb callback
	select {
	case cb = <-got:
	case <-time.After(5 * time.Minute):
		return nil, errors.New("nobody finished the sign-in within five minutes")
	}
	if cb.errCode != "" {
		return nil, &oauthTokenError{Status: http.StatusFound, Code: cb.errCode, Description: redactSecrets(cb.errDesc)}
	}
	if cb.state != state || cb.code == "" {
		return nil, errors.New("the redirect did not carry the state of this sign-in; the answer was not used")
	}
	// RFC 9207: when the server says that it sends iss, the value must be
	// its issuer. A client that skips this check can be led to send the
	// code to another server.
	if d.facts.IssParameter == "yes" {
		if cb.iss == d.facts.Issuer {
			d.add(mcpDoctorCheck{ID: "token.iss_response", Step: "token", Name: "The authorization response carries the issuer", Status: mcpPass, Detail: "iss is " + cb.iss + ".", Spec: "RFC 9207 §2"})
		} else {
			d.add(mcpDoctorCheck{ID: "token.iss_response", Step: "token", Name: "The authorization response carries the issuer", Status: mcpFail, Security: true,
				Detail: fmt.Sprintf("The metadata advertises the iss parameter, and the response carried %q in place of %q. Claude Code, ChatGPT and Codex refuse such a response.", cb.iss, d.facts.Issuer),
				Fix:    "Make the authorization server add iss=<issuer> to every authorization response.", Spec: "RFC 9207 §2"})
			return nil, errors.New("the authorization response did not carry the issuer; the code was not used")
		}
	}
	ans, err := requestToken(d.hc, tokenEP, func() (url.Values, error) {
		return url.Values{"grant_type": {"authorization_code"}, "code": {cb.code}, "redirect_uri": {redirectURI},
			"client_id": {clientID}, "code_verifier": {verifier}, "resource": {resource}}, nil
	}, dpopKey)
	if err != nil {
		return nil, err
	}
	tok := &mcpToken{value: ans.AccessToken, expiresIn: ans.ExpiresIn, scope: ans.Scope, source: "a sign-in through the browser (authorization code with PKCE)"}
	if strings.EqualFold(ans.TokenType, "DPoP") {
		tok.dpopKey = dpopKey
		tok.source += ", DPoP-bound"
	}
	return tok, nil
}

// cliMetadataClientID is the client that a LumoAuth authorization server
// publishes for this CLI: the address of a Client ID Metadata Document with
// loopback redirect addresses (discovery member lumoauth_cli_client_id,
// present while the organization accepts metadata documents). The value is
// used only when it is an address of the issuer itself, so that metadata
// cannot make the CLI present a document of another host as its own.
func cliMetadataClientID(as map[string]interface{}) string {
	id, issuer := str(as, "lumoauth_cli_client_id"), strings.TrimRight(str(as, "issuer"), "/")
	if id == "" || issuer == "" || !safeEndpoint(id) || !strings.HasPrefix(id, issuer+"/") {
		return ""
	}
	return id
}

// doctorRegisterClient registers a public client for one sign-in (RFC 7591)
// and returns a function that deletes it again when the server supports
// that (RFC 7592).
func doctorRegisterClient(d *mcpDoctor, redirectURI string) (string, func(), error) {
	body, _ := json.Marshal(map[string]interface{}{
		"client_name": "lumo mcp doctor", "redirect_uris": []string{redirectURI}, "application_type": "native",
		"token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code"}, "response_types": []string{"code"},
	})
	req, err := http.NewRequest("POST", str(d.as, "registration_endpoint"), strings.NewReader(string(body)))
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := d.hc.Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("client registration failed: %w", err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	var created struct {
		ClientID string `json:"client_id"`
		URI      string `json:"registration_client_uri"`
		Token    string `json:"registration_access_token"`
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &created) != nil || created.ClientID == "" {
		return "", nil, fmt.Errorf("the authorization server did not register a client for the sign-in (HTTP %d). Pass --client-id", resp.StatusCode)
	}
	cleanup := func() {
		if created.URI == "" || created.Token == "" || !safeEndpoint(created.URI) {
			fmt.Fprintf(d.log, "The client %q that this run registered stays registered: delete it at the authorization server.\n", "lumo mcp doctor")
			return
		}
		if del, err := http.NewRequest("DELETE", created.URI, nil); err == nil {
			del.Header.Set("Authorization", "Bearer "+created.Token)
			if r, err := d.hc.Do(del); err == nil {
				r.Body.Close()
			}
		}
	}
	return created.ClientID, cleanup, nil
}
