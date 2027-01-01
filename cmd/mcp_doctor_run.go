package cmd

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/lumoauth/cli/internal/agentkey"
)

// The checks of `lumo mcp doctor`, in the order in which an MCP client meets
// them. Every check talks to the server from the outside, as a client does.
// No check prints a token, a key or a secret: details name status codes,
// header parameters and metadata values only, and text that a server sent
// passes redactSecrets first.

// Statuses of a check.
const (
	mcpPass = "pass"
	mcpFail = "fail"
	mcpWarn = "warn"
	mcpSkip = "skip"
	mcpInfo = "info"
)

// mcpDoctorCheck is one line of the report.
type mcpDoctorCheck struct {
	ID     string `json:"id"`
	Step   string `json:"step"`
	Name   string `json:"name"`
	Status string `json:"status"`
	// Security marks a failed check that weakens the protection of the
	// server (for example a call without a token that was answered).
	Security bool   `json:"security,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Fix      string `json:"fix,omitempty"`
	Spec     string `json:"spec,omitempty"`
}

// mcpServerFacts is what the doctor saw of the server's settings. The
// client matrix is computed from it.
type mcpServerFacts struct {
	Resource            string   `json:"resource"`
	LocalAddress        bool     `json:"local_address"`
	HTTPS               bool     `json:"https"`
	Port                string   `json:"port"`
	ChallengeSchemes    []string `json:"challenge_schemes,omitempty"`
	MetadataInChallenge bool     `json:"resource_metadata_in_challenge"`
	Issuer              string   `json:"issuer,omitempty"`
	RequiresDPoP        string   `json:"requires_dpop"` // yes | no | unknown
	CIMD                string   `json:"client_id_metadata_documents"`
	DCR                 string   `json:"dynamic_client_registration"` // open | needs_token | closed | none | unknown
	PKCES256            string   `json:"pkce_s256"`
	IssParameter        string   `json:"iss_parameter"`
	PublicClients       string   `json:"public_clients"` // "none" among the token endpoint auth methods
	AllowedClients      int      `json:"allowed_clients"`
	ProtocolVersion     string   `json:"protocol_version,omitempty"`
}

// mcpDoctor carries the state of one run.
type mcpDoctor struct {
	target string
	hc     *http.Client // follows no redirect
	log    io.Writer

	// tokenFor returns a token for the resource; nil when the run has no
	// source. resource "" asks for a token for another audience.
	tokenFor func(resource, scope string, requireDpop bool) (*mcpToken, error)
	// noToken explains, as a fix, how to give the run a token source.
	noToken     string
	scope       string
	checkExpiry bool
	sleep       func(time.Duration)
	// beforeToken runs after discovery and before the token step.
	beforeToken func()
	openBrowser func(string) error

	checks []mcpDoctorCheck
	facts  mcpServerFacts

	// Discovered values.
	challengeScope string
	prmURLs        []string
	prm            map[string]interface{}
	as             map[string]interface{}
	resourceOK     bool
	issuerOK       bool
	token          *mcpToken
}

func (d *mcpDoctor) add(c mcpDoctorCheck) { d.checks = append(d.checks, c) }

func (d *mcpDoctor) failed(step string) bool {
	for _, c := range d.checks {
		if c.Step == step && c.Status == mcpFail {
			return true
		}
	}
	return false
}

// noRedirectClient returns a copy of hc that follows no redirect: a client
// that followed one would carry a token to an address that nobody checked.
func noRedirectClient(hc *http.Client) *http.Client {
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(host, "[]"))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// isLocalHost tells whether a service on the public internet can reach the
// host: loopback, private and link-local addresses and the reserved test
// names cannot be reached.
func isLocalHost(host string) bool {
	if isLoopbackHost(host) {
		return true
	}
	h := strings.ToLower(strings.Trim(host, "[]"))
	for _, suffix := range []string{".test", ".local", ".internal", ".lan", ".home.arpa", ".example", ".invalid"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
	}
	return !strings.Contains(h, ".")
}

// run executes every step and returns the checks.
func (d *mcpDoctor) run() {
	u, ok := d.checkAddress()
	if !ok {
		return
	}
	if !d.checkChallenge(u) {
		return
	}
	if !d.checkResourceMetadata(u) {
		return
	}
	if d.checkAuthorizationServer() {
		d.checkRegistration()
		d.checkDPoP()
	}
	if d.beforeToken != nil {
		d.beforeToken()
	}
	d.checkToken()
	d.checkRefusals()
	d.checkCall()
}

// ── step 1: the address ────────────────────────────────────────────────

func (d *mcpDoctor) checkAddress() (*url.URL, bool) {
	u, err := url.Parse(d.target)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		d.add(mcpDoctorCheck{ID: "address.url", Step: "address", Name: "The address is a URL", Status: mcpFail,
			Detail: fmt.Sprintf("%q is not an http or https URL.", d.target),
			Fix:    "Pass the address that the client uses, for example https://mcp.example.com/mcp."})
		return nil, false
	}
	d.facts.Resource = d.target
	d.facts.HTTPS = u.Scheme == "https"
	d.facts.LocalAddress = isLocalHost(u.Hostname())
	d.facts.Port = u.Port()
	d.facts.RequiresDPoP, d.facts.CIMD, d.facts.DCR, d.facts.PKCES256, d.facts.IssParameter, d.facts.PublicClients = "unknown", "unknown", "unknown", "unknown", "unknown", "unknown"
	if u.Fragment != "" {
		d.add(mcpDoctorCheck{ID: "address.fragment", Step: "address", Name: "The address has no fragment", Status: mcpFail,
			Detail: "A resource address must not contain a fragment (#...).", Fix: "Remove the fragment from the address.", Spec: "RFC 8707 §2"})
		return nil, false
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		d.add(mcpDoctorCheck{ID: "address.tls", Step: "address", Name: "The address uses TLS", Status: mcpFail, Security: true,
			Detail: "The address uses http. Every token for this server would travel in clear text.",
			Fix:    "Serve the MCP server over https. Plain http is acceptable only on localhost.", Spec: "RFC 9700 §2.6"})
		return nil, false
	}
	return u, true
}

// ── step 2: a call without a token ─────────────────────────────────────

var (
	challengeScheme = regexp.MustCompile(`(?i)(?:^|,)\s*(Bearer|DPoP)(?:\s|$)`)
	challengeParam  = regexp.MustCompile(`([A-Za-z_]+)\s*=\s*"([^"]*)"`)
)

// parseChallenges reads the WWW-Authenticate header values: the schemes
// (Bearer, DPoP) and the parameters, the first value of each name.
func parseChallenges(values []string) (schemes []string, params map[string]string) {
	params = map[string]string{}
	for _, v := range values {
		for _, m := range challengeScheme.FindAllStringSubmatch(v, -1) {
			s := "Bearer"
			if strings.EqualFold(m[1], "dpop") {
				s = "DPoP"
			}
			if !containsString(schemes, s) {
				schemes = append(schemes, s)
			}
		}
		for _, m := range challengeParam.FindAllStringSubmatch(v, -1) {
			name := strings.ToLower(m[1])
			if _, seen := params[name]; !seen {
				params[name] = m[2]
			}
		}
	}
	return schemes, params
}

// rpcOutcome tells whether a reply carries a JSON-RPC result, which means
// that the server did the work that was asked.
func rpcOutcome(r *mcpReply) (hasResult bool, tools int) {
	var msg struct {
		Result *struct {
			Tools []json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	if r == nil || json.Unmarshal(r.body, &msg) != nil || msg.Result == nil {
		return false, 0
	}
	return true, len(msg.Result.Tools)
}

func (d *mcpDoctor) call(c *mcpCall) (*mcpReply, error) {
	c.hc, c.endpoint, c.log = d.hc, d.target, io.Discard
	return c.run("auto", "tools/list", map[string]interface{}{})
}

func transportProblem(err error) (detail, fix string) {
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	msg := err.Error()
	switch {
	case errors.As(err, &unknownAuthority), strings.Contains(msg, "certificate signed by unknown authority"):
		return "The TLS certificate is signed by an authority that this machine does not trust.",
			"For a local server with a self-signed certificate, run the command with --insecure. A server that other people use needs a certificate from a public authority."
	case errors.As(err, &hostname):
		return "The TLS certificate is for another host name.", "Use a certificate that names the host of this address."
	case errors.As(err, &certInvalid), strings.Contains(msg, "certificate has expired"):
		return "The TLS certificate is not valid (expired, or not yet valid).", "Renew the certificate."
	case strings.Contains(msg, "server gave HTTP response to HTTPS client"):
		return "The server speaks plain http on this port, and the address says https.", "Use the http address on localhost, or put TLS in front of the server."
	case strings.Contains(msg, "connection refused"):
		return "Nothing accepts connections at this address.", "Start the server, and check the host and the port."
	case strings.Contains(msg, "no such host"):
		return "The host name does not resolve.", "Check the host name."
	case strings.Contains(msg, "Client.Timeout"), strings.Contains(msg, "deadline exceeded"):
		return "The server did not answer in time.", "Check that the server is up, and that no firewall drops the request."
	}
	return "The request failed: " + redactSecrets(msg), "Check the address and the server's log."
}

func (d *mcpDoctor) checkChallenge(u *url.URL) bool {
	reply, err := d.call(&mcpCall{noAuth: true})
	if err != nil {
		detail, fix := transportProblem(err)
		var netErr net.Error
		if !errors.As(err, &netErr) && strings.Contains(err.Error(), "initialize answered") {
			detail, fix = "The address answers, but not as an MCP server: "+redactSecrets(err.Error())+".", "Pass the address of the MCP endpoint itself (often it ends in /mcp)."
		}
		d.add(mcpDoctorCheck{ID: "address.reach", Step: "address", Name: "The server answers at this address", Status: mcpFail, Detail: detail, Fix: fix})
		return false
	}
	d.facts.ProtocolVersion = reply.version
	if reply.status >= 300 && reply.status < 400 {
		d.add(mcpDoctorCheck{ID: "address.reach", Step: "address", Name: "The server answers at this address", Status: mcpFail,
			Detail: fmt.Sprintf("The address answers with a redirect (HTTP %d) to %s. MCP clients do not follow a redirect with a token.", reply.status, reply.header.Get("Location")),
			Fix:    "Give clients the final address, and register that address as the resource URI."})
		return false
	}
	if reply.status == http.StatusNotFound || reply.status == http.StatusMethodNotAllowed || reply.status >= 500 {
		d.add(mcpDoctorCheck{ID: "address.reach", Step: "address", Name: "The server answers at this address", Status: mcpFail,
			Detail: fmt.Sprintf("The address answered HTTP %d to an MCP request.", reply.status),
			Fix:    "Pass the address of the MCP endpoint itself (often it ends in /mcp), and check the server's log."})
		return false
	}
	d.add(mcpDoctorCheck{ID: "address.reach", Step: "address", Name: "The server answers at this address", Status: mcpPass,
		Detail: fmt.Sprintf("HTTP %d to a request without a token.", reply.status)})

	if hasResult, _ := rpcOutcome(reply); reply.status >= 200 && reply.status < 300 && hasResult {
		d.add(mcpDoctorCheck{ID: "challenge.no_token", Step: "challenge", Name: "A call without a token is refused", Status: mcpFail, Security: true,
			Detail: "The server answered tools/list without any token. Anybody who can reach the address can call it.",
			Fix:    "Check the token before the request reaches a tool. The LumoAuth packages do it for every request: lumoauth-fastmcp (LumoAuthProvider) in Python, @lumoauth/mcp (auth.protect()) in TypeScript, or 'npx lumoauth secure' in front of a server whose code stays as it is.",
			Spec:   "MCP authorization; RFC 6750 §3"})
		return false
	}
	if reply.status != http.StatusUnauthorized {
		d.add(mcpDoctorCheck{ID: "challenge.no_token", Step: "challenge", Name: "A call without a token is refused", Status: mcpFail,
			Detail: fmt.Sprintf("The server answered HTTP %d to a request without a token. Clients start the sign-in only after HTTP 401.", reply.status),
			Fix:    "Answer a request without a token with HTTP 401 and a WWW-Authenticate header.", Spec: "RFC 9728 §5.1"})
		return false
	}
	d.add(mcpDoctorCheck{ID: "challenge.no_token", Step: "challenge", Name: "A call without a token is refused", Status: mcpPass, Detail: "HTTP 401."})

	wellKnown := fmt.Sprintf("%s://%s/.well-known/oauth-protected-resource%s", u.Scheme, u.Host, strings.TrimRight(u.EscapedPath(), "/"))
	headerFix := fmt.Sprintf(`Send this header with the 401: WWW-Authenticate: Bearer resource_metadata="%s"`, wellKnown)
	schemes, params := parseChallenges(reply.header.Values("WWW-Authenticate"))
	d.facts.ChallengeSchemes = schemes
	d.challengeScope = params["scope"]
	switch {
	case len(reply.header.Values("WWW-Authenticate")) == 0:
		d.add(mcpDoctorCheck{ID: "challenge.header", Step: "challenge", Name: "The 401 names the protected resource metadata", Status: mcpWarn,
			Detail: "The 401 has no WWW-Authenticate header. Some clients then try the well-known address; others stop here.",
			Fix:    headerFix, Spec: "RFC 9728 §5.1"})
	case params["resource_metadata"] == "":
		d.add(mcpDoctorCheck{ID: "challenge.header", Step: "challenge", Name: "The 401 names the protected resource metadata", Status: mcpWarn,
			Detail: "The WWW-Authenticate header has no resource_metadata parameter. Some clients then try the well-known address; others stop here.",
			Fix:    headerFix, Spec: "RFC 9728 §5.1"})
	default:
		d.facts.MetadataInChallenge = true
		detail := "WWW-Authenticate: " + strings.Join(schemes, ", ") + ", resource_metadata present"
		if d.challengeScope != "" {
			detail += ", scope \"" + d.challengeScope + "\""
		}
		d.add(mcpDoctorCheck{ID: "challenge.header", Step: "challenge", Name: "The 401 names the protected resource metadata", Status: mcpPass, Detail: detail + ".", Spec: "RFC 9728 §5.1"})
	}
	d.prmCandidates(u, params["resource_metadata"])
	return true
}

// ── step 3: protected resource metadata ────────────────────────────────

func (d *mcpDoctor) getJSON(target string) (int, map[string]interface{}, error) {
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := d.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil, nil
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(body, &doc); err != nil {
		return resp.StatusCode, nil, fmt.Errorf("the answer is not a JSON object")
	}
	return resp.StatusCode, doc, nil
}

func (d *mcpDoctor) prmCandidates(u *url.URL, fromChallenge string) {
	var prmURLs []string
	if fromChallenge != "" {
		prmURLs = append(prmURLs, fromChallenge)
	}
	origin := u.Scheme + "://" + u.Host
	if p := strings.TrimRight(u.EscapedPath(), "/"); p != "" {
		prmURLs = append(prmURLs, origin+"/.well-known/oauth-protected-resource"+p)
	}
	d.prmURLs = append(prmURLs, origin+"/.well-known/oauth-protected-resource")
}

func str(doc map[string]interface{}, key string) string {
	v, _ := doc[key].(string)
	return v
}

func strList(doc map[string]interface{}, key string) []string {
	raw, _ := doc[key].([]interface{})
	var out []string
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// resourcePrefixMatch is the looser rule of the MCP TypeScript SDK
// (checkResourceAllowed, read in version 1.32.2): the same origin, and the
// metadata's path is a prefix of the path that the client uses.
func resourcePrefixMatch(used, configured string) bool {
	a, errA := url.Parse(used)
	b, errB := url.Parse(configured)
	if errA != nil || errB != nil || !strings.EqualFold(a.Scheme, b.Scheme) || !strings.EqualFold(a.Host, b.Host) {
		return false
	}
	ap, bp := strings.TrimRight(a.Path, "/")+"/", strings.TrimRight(b.Path, "/")+"/"
	return strings.HasPrefix(ap, bp)
}

func (d *mcpDoctor) checkResourceMetadata(u *url.URL) bool {
	var used string
	var tried []string
	for _, candidate := range d.prmURLs {
		cu, err := url.Parse(candidate)
		if err != nil || (cu.Scheme != "https" && !(cu.Scheme == "http" && isLoopbackHost(cu.Hostname()))) {
			tried = append(tried, candidate+" (not https)")
			continue
		}
		status, doc, err := d.getJSON(candidate)
		if err != nil || doc == nil {
			if err != nil {
				tried = append(tried, candidate+" ("+redactSecrets(err.Error())+")")
			} else {
				tried = append(tried, fmt.Sprintf("%s (HTTP %d)", candidate, status))
			}
			continue
		}
		d.prm, used = doc, candidate
		break
	}
	if d.prm == nil {
		d.add(mcpDoctorCheck{ID: "metadata.document", Step: "metadata", Name: "The protected resource metadata can be read", Status: mcpFail,
			Detail: "No protected resource metadata document was found. Tried: " + strings.Join(tried, "; ") + ".",
			Fix:    fmt.Sprintf("Serve a JSON document at %s with \"resource\": \"%s\" and \"authorization_servers\". The LumoAuth packages serve it for you; LumoAuth also hosts one per registered server ('lumo mcp discovery').", d.prmURLs[len(d.prmURLs)-1], d.target),
			Spec:   "RFC 9728 §3"})
		return false
	}
	d.add(mcpDoctorCheck{ID: "metadata.document", Step: "metadata", Name: "The protected resource metadata can be read", Status: mcpPass, Detail: used, Spec: "RFC 9728 §3"})

	resource := str(d.prm, "resource")
	switch {
	case resource == d.target:
		d.resourceOK = true
		d.add(mcpDoctorCheck{ID: "metadata.resource", Step: "metadata", Name: "The metadata names the address that the client uses", Status: mcpPass, Detail: "resource is " + resource + ".", Spec: "RFC 9728 §3.3"})
	case resource != "" && resourcePrefixMatch(d.target, resource):
		d.resourceOK = true
		d.add(mcpDoctorCheck{ID: "metadata.resource", Step: "metadata", Name: "The metadata names the address that the client uses", Status: mcpWarn,
			Detail: fmt.Sprintf("resource is %q, and the client uses %q. Clients on the MCP TypeScript SDK accept a resource that is a path prefix of the address; a client that compares the two strings refuses it.", resource, d.target),
			Fix:    "Give clients exactly the address that the metadata names, or register the server with the address that clients use.", Spec: "RFC 9728 §3.3"})
	default:
		d.add(mcpDoctorCheck{ID: "metadata.resource", Step: "metadata", Name: "The metadata names the address that the client uses", Status: mcpFail, Security: true,
			Detail: fmt.Sprintf("resource is %q, and the client uses %q. A client must not use metadata for another resource: its token would be for the wrong audience.", resource, d.target),
			Fix:    "Make the two equal: scheme, host, port and path. In LumoAuth the value is the server's resource URI ('lumo mcp servers get'); in the LumoAuth packages it is the resource setting of the provider.",
			Spec:   "RFC 9728 §3.3"})
	}

	servers := strList(d.prm, "authorization_servers")
	if len(servers) == 0 {
		d.add(mcpDoctorCheck{ID: "metadata.authorization_servers", Step: "metadata", Name: "The metadata names an authorization server", Status: mcpFail,
			Detail: "authorization_servers is missing or empty, so a client cannot find where to sign in.",
			Fix:    "Add \"authorization_servers\": [\"<issuer>\"] with the issuer of the authorization server. For LumoAuth that is the issuer of your organization.", Spec: "RFC 9728 §2"})
		return false
	}
	detail := servers[0]
	if len(servers) > 1 {
		detail += fmt.Sprintf(" (%d are listed; clients commonly use the first)", len(servers))
	}
	d.facts.Issuer = servers[0]
	d.add(mcpDoctorCheck{ID: "metadata.authorization_servers", Step: "metadata", Name: "The metadata names an authorization server", Status: mcpPass, Detail: detail, Spec: "RFC 9728 §2"})
	return true
}

// ── step 4: the authorization server ───────────────────────────────────

// asMetadataURLs returns the discovery addresses of an issuer in the order
// of the MCP authorization specification.
func asMetadataURLs(issuer string) []string {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return nil
	}
	origin := u.Scheme + "://" + u.Host
	path := strings.TrimRight(u.EscapedPath(), "/")
	if path == "" {
		return []string{origin + "/.well-known/oauth-authorization-server", origin + "/.well-known/openid-configuration"}
	}
	return []string{
		origin + "/.well-known/oauth-authorization-server" + path,
		origin + "/.well-known/openid-configuration" + path,
		origin + path + "/.well-known/openid-configuration",
	}
}

func safeEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Host != "" && (u.Scheme == "https" || (u.Scheme == "http" && isLoopbackHost(u.Hostname())))
}

func (d *mcpDoctor) checkAuthorizationServer() bool {
	issuer := d.facts.Issuer
	if !safeEndpoint(issuer) {
		d.add(mcpDoctorCheck{ID: "as.metadata", Step: "authorization_server", Name: "The authorization server publishes its metadata", Status: mcpFail, Security: true,
			Detail: fmt.Sprintf("The issuer %q is not an https address.", issuer), Fix: "Name an https issuer in authorization_servers.", Spec: "RFC 8414 §2"})
		return false
	}
	var used string
	var tried []string
	var unreachable error
	answered := false
	for _, candidate := range asMetadataURLs(issuer) {
		status, doc, err := d.getJSON(candidate)
		if err != nil || doc == nil {
			if err != nil && status == 0 {
				// No HTTP answer at all: the connection or TLS failed.
				unreachable = err
				tried = append(tried, candidate+" ("+redactSecrets(err.Error())+")")
			} else if err != nil {
				answered = true
				tried = append(tried, candidate+" ("+redactSecrets(err.Error())+")")
			} else {
				answered = true
				tried = append(tried, fmt.Sprintf("%s (HTTP %d)", candidate, status))
			}
			continue
		}
		d.as, used = doc, candidate
		break
	}
	if d.as == nil && unreachable != nil && !answered {
		// The authorization server gave no answer to any request. The cause
		// is the connection, not the issuer value.
		detail, fix := transportProblem(unreachable)
		d.add(mcpDoctorCheck{ID: "as.metadata", Step: "authorization_server", Name: "The authorization server publishes its metadata", Status: mcpFail,
			Detail: fmt.Sprintf("The authorization server %s could not be reached. %s", issuer, detail),
			Fix:    fix, Spec: "RFC 8414 §3"})
		return false
	}
	if d.as == nil {
		d.add(mcpDoctorCheck{ID: "as.metadata", Step: "authorization_server", Name: "The authorization server publishes its metadata", Status: mcpFail,
			Detail: "No metadata document was found. Tried: " + strings.Join(tried, "; ") + ".",
			Fix:    "Check the issuer in authorization_servers of the protected resource metadata: it must be the exact issuer of the authorization server. For LumoAuth that is the issuer of your organization, without a trailing slash.", Spec: "RFC 8414 §3"})
		return false
	}
	d.add(mcpDoctorCheck{ID: "as.metadata", Step: "authorization_server", Name: "The authorization server publishes its metadata", Status: mcpPass, Detail: used, Spec: "RFC 8414 §3"})

	if got := str(d.as, "issuer"); got == issuer {
		d.issuerOK = true
		d.add(mcpDoctorCheck{ID: "as.issuer", Step: "authorization_server", Name: "The issuer in the metadata is the issuer that was asked for", Status: mcpPass, Detail: got, Spec: "RFC 8414 §3.3"})
	} else {
		d.add(mcpDoctorCheck{ID: "as.issuer", Step: "authorization_server", Name: "The issuer in the metadata is the issuer that was asked for", Status: mcpFail, Security: true,
			Detail: fmt.Sprintf("The server's metadata names the issuer %q, and the document found there says %q. A client must refuse this metadata.", issuer, got),
			Fix:    "Put the exact issuer value of the authorization server in authorization_servers (compare character by character, also the trailing slash).", Spec: "RFC 8414 §3.3"})
	}

	authz, tokenEP := str(d.as, "authorization_endpoint"), str(d.as, "token_endpoint")
	if safeEndpoint(tokenEP) && (authz == "" || safeEndpoint(authz)) && tokenEP != "" {
		d.add(mcpDoctorCheck{ID: "as.endpoints", Step: "authorization_server", Name: "The sign-in and token endpoints use TLS", Status: mcpPass})
	} else {
		d.add(mcpDoctorCheck{ID: "as.endpoints", Step: "authorization_server", Name: "The sign-in and token endpoints use TLS", Status: mcpFail, Security: true,
			Detail: "authorization_endpoint or token_endpoint is missing or is not an https address.", Fix: "Serve both endpoints over https.", Spec: "RFC 8414 §2"})
	}

	methods := strList(d.as, "code_challenge_methods_supported")
	switch {
	case containsString(methods, "S256") && !containsString(methods, "plain"):
		d.facts.PKCES256 = "yes"
		d.add(mcpDoctorCheck{ID: "as.pkce", Step: "authorization_server", Name: "PKCE with S256 is offered", Status: mcpPass, Spec: "RFC 7636; MCP authorization"})
	case containsString(methods, "S256"):
		d.facts.PKCES256 = "yes"
		d.add(mcpDoctorCheck{ID: "as.pkce", Step: "authorization_server", Name: "PKCE with S256 is offered", Status: mcpWarn,
			Detail: "S256 is offered, and so is the method plain, which protects nothing when the request is read.", Fix: "Offer S256 only.", Spec: "RFC 9700 §2.1.1"})
	default:
		d.facts.PKCES256 = "no"
		d.add(mcpDoctorCheck{ID: "as.pkce", Step: "authorization_server", Name: "PKCE with S256 is offered", Status: mcpFail, Security: true,
			Detail: "code_challenge_methods_supported does not list S256. MCP clients must refuse an authorization server that does not advertise it.",
			Fix:    "Switch on PKCE with S256 at the authorization server.", Spec: "RFC 7636; MCP authorization"})
	}

	if v, ok := d.as["resource_indicators_supported"].(bool); ok && v {
		d.add(mcpDoctorCheck{ID: "as.resource", Step: "authorization_server", Name: "The resource parameter is honoured", Status: mcpPass, Detail: "The metadata says resource_indicators_supported.", Spec: "RFC 8707"})
	} else {
		d.add(mcpDoctorCheck{ID: "as.resource", Step: "authorization_server", Name: "The resource parameter is honoured", Status: mcpInfo,
			Detail: "RFC 8707 defines no metadata field, and this server states none. The token step shows whether the token names the resource as its audience.", Spec: "RFC 8707"})
	}

	if v, ok := d.as["authorization_response_iss_parameter_supported"].(bool); ok && v {
		d.facts.IssParameter = "yes"
		d.add(mcpDoctorCheck{ID: "as.iss", Step: "authorization_server", Name: "The authorization response carries iss", Status: mcpPass, Detail: "authorization_response_iss_parameter_supported is true.", Spec: "RFC 9207"})
	} else {
		d.facts.IssParameter = "no"
		d.add(mcpDoctorCheck{ID: "as.iss", Step: "authorization_server", Name: "The authorization response carries iss", Status: mcpWarn,
			Detail: "The metadata does not advertise the iss parameter. A client that talks to several authorization servers then cannot tell which one answered.",
			Fix:    "Switch on the iss parameter of the authorization response at the authorization server.", Spec: "RFC 9207"})
	}
	if containsString(strList(d.as, "token_endpoint_auth_methods_supported"), "none") {
		d.facts.PublicClients = "yes"
	} else if _, listed := d.as["token_endpoint_auth_methods_supported"]; listed {
		d.facts.PublicClients = "no"
	}
	return true
}

// ── step 5: how a client gets a client id ──────────────────────────────

func (d *mcpDoctor) checkRegistration() {
	if v, ok := d.as["client_id_metadata_document_supported"].(bool); ok && v {
		d.facts.CIMD = "yes"
		d.add(mcpDoctorCheck{ID: "registration.cimd", Step: "registration", Name: "Client ID Metadata Documents", Status: mcpPass,
			Detail: "Offered: a client that publishes a metadata document needs no registration.", Spec: "MCP authorization (CIMD)"})
	} else {
		d.facts.CIMD = "no"
		d.add(mcpDoctorCheck{ID: "registration.cimd", Step: "registration", Name: "Client ID Metadata Documents", Status: mcpInfo, Detail: "Not offered.", Spec: "MCP authorization (CIMD)"})
	}

	endpoint := str(d.as, "registration_endpoint")
	if endpoint == "" {
		d.facts.DCR = "none"
		d.add(mcpDoctorCheck{ID: "registration.dcr", Step: "registration", Name: "Dynamic client registration", Status: mcpInfo, Detail: "Not offered.", Spec: "RFC 7591"})
	} else if !safeEndpoint(endpoint) {
		d.facts.DCR = "unknown"
		d.add(mcpDoctorCheck{ID: "registration.dcr", Step: "registration", Name: "Dynamic client registration", Status: mcpFail, Security: true,
			Detail: "registration_endpoint is not an https address.", Fix: "Serve the registration endpoint over https.", Spec: "RFC 7591"})
	} else {
		d.probeRegistration(endpoint)
	}
	if d.facts.CIMD != "yes" && d.facts.DCR != "open" {
		d.add(mcpDoctorCheck{ID: "registration.automatic", Step: "registration", Name: "A client can register without a person", Status: mcpWarn,
			Detail: "Neither path is open, so every client needs a client id that somebody registers by hand and enters in the client.",
			Fix:    "Offer Client ID Metadata Documents at the authorization server: they need no open registration endpoint. In LumoAuth they are on by default."})
	}
}

// probeRegistration sends a registration that no server accepts (its
// redirect address is not a URI) and reads from the refusal whether the
// endpoint is open to anybody.
func (d *mcpDoctor) probeRegistration(endpoint string) {
	payload := `{"client_name":"lumo mcp doctor probe","redirect_uris":["not a uri"]}`
	req, err := http.NewRequest("POST", endpoint, strings.NewReader(payload))
	if err != nil {
		d.facts.DCR = "unknown"
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := d.hc.Do(req)
	if err != nil {
		d.facts.DCR = "unknown"
		d.add(mcpDoctorCheck{ID: "registration.dcr", Step: "registration", Name: "Dynamic client registration", Status: mcpWarn,
			Detail: "The registration endpoint is advertised and did not answer.", Spec: "RFC 7591"})
		return
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusBadRequest:
		d.facts.DCR = "open"
		d.add(mcpDoctorCheck{ID: "registration.dcr", Step: "registration", Name: "Dynamic client registration", Status: mcpPass,
			Detail: "Open: the endpoint judged a registration that came without a credential.", Spec: "RFC 7591"})
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		d.facts.DCR = "needs_token"
		d.add(mcpDoctorCheck{ID: "registration.dcr", Step: "registration", Name: "Dynamic client registration", Status: mcpInfo,
			Detail: fmt.Sprintf("Advertised, and closed to a client without an initial access token (HTTP %d). MCP clients carry no such token.", resp.StatusCode), Spec: "RFC 7591 §3"})
	case resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK:
		d.facts.DCR = "open"
		var created struct {
			URI   string `json:"registration_client_uri"`
			Token string `json:"registration_access_token"`
		}
		_ = json.Unmarshal(body, &created)
		removed := false
		if created.URI != "" && created.Token != "" && safeEndpoint(created.URI) {
			if del, err := http.NewRequest("DELETE", created.URI, nil); err == nil {
				del.Header.Set("Authorization", "Bearer "+created.Token)
				if r, err := d.hc.Do(del); err == nil {
					r.Body.Close()
					removed = r.StatusCode >= 200 && r.StatusCode < 300
				}
			}
		}
		detail := "The endpoint registered a client whose redirect address is not a URI."
		if removed {
			detail += " The doctor deleted that client again."
		} else {
			detail += " That client (\"lumo mcp doctor probe\") stays registered: delete it at the authorization server."
		}
		d.add(mcpDoctorCheck{ID: "registration.dcr", Step: "registration", Name: "Dynamic client registration", Status: mcpWarn,
			Detail: detail, Fix: "Make the registration endpoint validate redirect_uris.", Spec: "RFC 7591 §2"})
	default:
		d.facts.DCR = "closed"
		d.add(mcpDoctorCheck{ID: "registration.dcr", Step: "registration", Name: "Dynamic client registration", Status: mcpInfo,
			Detail: fmt.Sprintf("Advertised, and the endpoint answered HTTP %d to a registration.", resp.StatusCode), Spec: "RFC 7591"})
	}
}

// ── step 6: DPoP ───────────────────────────────────────────────────────

func (d *mcpDoctor) checkDPoP() {
	required, stated := d.prm["dpop_bound_access_tokens_required"].(bool)
	schemes := d.facts.ChallengeSchemes
	dpopOnly := len(schemes) == 1 && schemes[0] == "DPoP"
	algs := strList(d.as, "dpop_signing_alg_values_supported")
	switch {
	case (stated && required) || dpopOnly:
		d.facts.RequiresDPoP = "yes"
		if len(algs) == 0 {
			d.add(mcpDoctorCheck{ID: "dpop.required", Step: "dpop", Name: "DPoP", Status: mcpFail,
				Detail: "The server requires DPoP-bound tokens, and its authorization server advertises no DPoP algorithm. No client can get a token that the server accepts.",
				Fix:    "Switch on DPoP at the authorization server, or do not require it at the MCP server.", Spec: "RFC 9449 §5.1"})
			return
		}
		detail := "Required: a token works only together with a proof from the key that it was issued to."
		if containsString(schemes, "Bearer") {
			d.add(mcpDoctorCheck{ID: "dpop.required", Step: "dpop", Name: "DPoP", Status: mcpWarn,
				Detail: "The metadata says that DPoP is required, and the 401 also offers the Bearer scheme. A client cannot tell which one holds.",
				Fix:    "Offer only the DPoP scheme in WWW-Authenticate when DPoP is required.", Spec: "RFC 9449 §7.1"})
			return
		}
		d.add(mcpDoctorCheck{ID: "dpop.required", Step: "dpop", Name: "DPoP", Status: mcpPass, Detail: detail, Spec: "RFC 9449"})
	default:
		d.facts.RequiresDPoP = "no"
		detail := "Not required: the server accepts bearer tokens, which work from any machine that holds a copy."
		if len(algs) > 0 {
			detail += " The authorization server offers DPoP, so a client that sends proofs gets a bound token."
		}
		d.add(mcpDoctorCheck{ID: "dpop.required", Step: "dpop", Name: "DPoP", Status: mcpInfo, Detail: detail, Spec: "RFC 9449"})
	}
}

// ── step 7: a token ────────────────────────────────────────────────────

// jwtClaims decodes the payload of a JWT without checking it. The doctor
// reads only aud, exp, iat and cnf from it, and prints none of the token.
func jwtClaims(token string) map[string]interface{} {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]interface{}
	if json.Unmarshal(raw, &claims) != nil {
		return nil
	}
	return claims
}

func audienceContains(claims map[string]interface{}, resource string) bool {
	switch aud := claims["aud"].(type) {
	case string:
		return aud == resource
	case []interface{}:
		for _, a := range aud {
			if s, _ := a.(string); s == resource {
				return true
			}
		}
	}
	return false
}

func (d *mcpDoctor) checkToken() {
	name := "A token for this server can be issued"
	if !d.resourceOK || !d.issuerOK {
		d.add(mcpDoctorCheck{ID: "token.issue", Step: "token", Name: name, Status: mcpSkip,
			Detail: "Not tried: the metadata checks above failed, and the doctor sends no credential to an authorization server that it could not confirm."})
		return
	}
	if d.tokenFor == nil {
		d.add(mcpDoctorCheck{ID: "token.issue", Step: "token", Name: name, Status: mcpSkip,
			Detail: "Not tried: this run has nothing to request a token with, so the checks that need a token are skipped.", Fix: d.noToken})
		return
	}
	resource := str(d.prm, "resource")
	scope := d.scope
	if scope == "" {
		scope = d.challengeScope
	}
	token, err := d.tokenFor(resource, scope, d.facts.RequiresDPoP == "yes")
	if err != nil {
		fix := "Check that the agent is active and that the server's settings let it request a token ('lumo mcp servers get')."
		var te *oauthTokenError
		if errors.As(err, &te) {
			switch te.Code {
			case "invalid_scope":
				fix = "The agent does not hold the requested scope. Pass --scope with a scope that is both a capability of the agent and a scope of the server."
			case "invalid_target":
				fix = "The authorization server does not know this resource. Register the server with exactly this resource URI ('lumo mcp servers create')."
			case "invalid_client":
				fix = "The authorization server did not accept the agent's credential. For an enrolled agent, check that it was not revoked; else enroll again with 'lumo agents enroll --replace'."
			case "invalid_dpop_proof":
				fix = "The authorization server refused the DPoP proof. Check this machine's clock."
			}
		}
		d.add(mcpDoctorCheck{ID: "token.issue", Step: "token", Name: name, Status: mcpFail, Detail: redactSecrets(err.Error()), Fix: fix})
		return
	}
	d.token = token
	detail := "From " + token.source + "."
	if token.expiresIn > 0 {
		detail += fmt.Sprintf(" It expires in %d seconds.", token.expiresIn)
	}
	d.add(mcpDoctorCheck{ID: "token.issue", Step: "token", Name: name, Status: mcpPass, Detail: detail})

	if d.facts.RequiresDPoP == "yes" && !token.bound() {
		d.add(mcpDoctorCheck{ID: "token.bound", Step: "token", Name: "The token is bound to a key", Status: mcpFail,
			Detail: "The server requires DPoP, and this token source gives a bearer token.", Fix: d.noToken})
	}
	claims := jwtClaims(token.value)
	if claims == nil {
		d.add(mcpDoctorCheck{ID: "token.audience", Step: "token", Name: "The token names this server as its audience", Status: mcpInfo,
			Detail: "The token is not a JWT, so its audience cannot be read from the outside. The check with a token for another audience below shows whether the server tells them apart.", Spec: "RFC 8707"})
		return
	}
	if audienceContains(claims, resource) {
		d.add(mcpDoctorCheck{ID: "token.audience", Step: "token", Name: "The token names this server as its audience", Status: mcpPass, Detail: "aud is " + resource + ".", Spec: "RFC 8707 §2; RFC 9068"})
	} else {
		d.add(mcpDoctorCheck{ID: "token.audience", Step: "token", Name: "The token names this server as its audience", Status: mcpFail, Security: true,
			Detail: "The token's aud claim does not name the resource. Such a token is good for other servers too.",
			Fix:    "Make the authorization server put the resource of the request in aud (RFC 8707), and register the MCP server there.", Spec: "RFC 8707 §2"})
	}
	if token.bound() {
		cnf, _ := claims["cnf"].(map[string]interface{})
		if jkt, _ := cnf["jkt"].(string); jkt == token.dpopKey.Thumbprint() {
			d.add(mcpDoctorCheck{ID: "token.bound", Step: "token", Name: "The token is bound to a key", Status: mcpPass, Detail: "cnf.jkt is the thumbprint of the key of this run.", Spec: "RFC 9449 §6"})
		} else {
			d.add(mcpDoctorCheck{ID: "token.bound", Step: "token", Name: "The token is bound to a key", Status: mcpFail, Security: true,
				Detail: "The token request carried a DPoP proof, and the token has no cnf.jkt claim for that key.", Fix: "Check the DPoP settings of the authorization server.", Spec: "RFC 9449 §6"})
		}
	}
}

// ── step 8: calls that the server must refuse ──────────────────────────

func doctorRandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// refusal runs one call that must be refused and records the outcome.
func (d *mcpDoctor) refusal(id, name, what, fix, spec string, c *mcpCall) {
	reply, err := d.call(c)
	if err != nil {
		// A server that answers a bad token with an HTTP error other than
		// 401 still did no work for it.
		if strings.Contains(err.Error(), "initialize answered") {
			d.add(mcpDoctorCheck{ID: id, Step: "refusals", Name: name, Status: mcpWarn,
				Detail: "The server refused " + what + ", but not with HTTP 401: " + redactSecrets(err.Error()) + ".",
				Fix:    "Answer a token that is not valid with HTTP 401 and WWW-Authenticate error=\"invalid_token\".", Spec: "RFC 6750 §3.1"})
			return
		}
		d.add(mcpDoctorCheck{ID: id, Step: "refusals", Name: name, Status: mcpSkip, Detail: "The request failed: " + redactSecrets(err.Error())})
		return
	}
	if hasResult, _ := rpcOutcome(reply); reply.status >= 200 && reply.status < 300 && hasResult {
		d.add(mcpDoctorCheck{ID: id, Step: "refusals", Name: name, Status: mcpFail, Security: true,
			Detail: "The server answered tools/list for " + what + ".", Fix: fix, Spec: spec})
		return
	}
	switch reply.status {
	case http.StatusUnauthorized:
		d.add(mcpDoctorCheck{ID: id, Step: "refusals", Name: name, Status: mcpPass, Detail: "HTTP 401.", Spec: spec})
	case http.StatusForbidden:
		d.add(mcpDoctorCheck{ID: id, Step: "refusals", Name: name, Status: mcpPass, Detail: "HTTP 403. HTTP 401 would let a client ask for a new token.", Spec: spec})
	default:
		d.add(mcpDoctorCheck{ID: id, Step: "refusals", Name: name, Status: mcpWarn,
			Detail: fmt.Sprintf("The server did not do the work for %s, and it answered HTTP %d in place of 401.", what, reply.status),
			Fix:    "Answer a token that is not valid with HTTP 401 and WWW-Authenticate error=\"invalid_token\".", Spec: "RFC 6750 §3.1"})
	}
}

func (d *mcpDoctor) checkRefusals() {
	verifyFix := "Verify every token before the request reaches a tool: the signature against the issuer's keys, the issuer, the audience (this server's resource URI) and the expiry. The LumoAuth packages (lumoauth-fastmcp, @lumoauth/mcp) do all four."
	resource := str(d.prm, "resource")
	issuer := d.facts.Issuer
	now := time.Now().Unix()
	claims := map[string]interface{}{"iss": issuer, "sub": "lumo-mcp-doctor", "aud": resource, "iat": now, "exp": now + 300, "jti": doctorRandomHex(8), "scope": d.challengeScope}

	d.refusal("refusals.random", "A token that nobody issued is refused", "a random string as the token", verifyFix, "RFC 6750 §3.1",
		&mcpCall{authorization: "Bearer lumo-doctor-" + doctorRandomHex(16)})

	header, _ := json.Marshal(map[string]string{"alg": "none", "typ": "at+jwt"})
	payload, _ := json.Marshal(claims)
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
	d.refusal("refusals.unsigned", "A token without a signature is refused", "a token with alg \"none\" and the right issuer and audience", verifyFix+" Accept only the signature algorithms that the issuer uses, never \"none\".", "RFC 8725 §3.1",
		&mcpCall{authorization: "Bearer " + unsigned})

	if forgeKey, err := agentkey.Generate(); err == nil {
		if forged, err := forgeKey.SignJWT(map[string]interface{}{"typ": "at+jwt", "kid": forgeKey.Thumbprint()}, claims); err == nil {
			d.refusal("refusals.forged", "A token signed with a foreign key is refused", "a token with the right issuer and audience that a key of the doctor signed", verifyFix, "RFC 9068 §4",
				&mcpCall{authorization: "Bearer " + forged})
		}
	}

	if d.token == nil {
		d.add(mcpDoctorCheck{ID: "refusals.audience", Step: "refusals", Name: "A token for another audience is refused", Status: mcpSkip,
			Detail: "Needs a token from the same authorization server.", Fix: d.noToken})
		return
	}

	// A real token of the same issuer for another audience: the server must
	// tell it from its own.
	if d.tokenFor != nil {
		other, err := d.tokenFor("", "", d.facts.RequiresDPoP == "yes")
		switch {
		case err != nil:
			d.add(mcpDoctorCheck{ID: "refusals.audience", Step: "refusals", Name: "A token for another audience is refused", Status: mcpSkip,
				Detail: "The authorization server issued no token without the resource: " + redactSecrets(err.Error())})
		case audienceContains(jwtClaims(other.value), resource):
			d.add(mcpDoctorCheck{ID: "refusals.audience", Step: "refusals", Name: "A token for another audience is refused", Status: mcpSkip,
				Detail: "The token that was requested without the resource names this server too, so it is no token for another audience."})
		default:
			d.refusal("refusals.audience", "A token for another audience is refused", "a valid token of the same issuer that was issued for another audience",
				"Check the aud claim: accept a token only when it names this server's resource URI. Without that check, a token that any other service of the organization receives also opens this server.", "RFC 8707 §2; RFC 9068 §4",
				&mcpCall{token: other.value, dpopKey: other.dpopKey})
		}
	}

	if d.token.bound() {
		d.refusal("refusals.no_proof", "A bound token without a proof is refused", "a DPoP-bound token that was sent as a bearer token without a proof",
			"Check the DPoP proof of every request with a bound token (cnf.jkt). Without that check, a copy of the token works from any machine.", "RFC 9449 §7",
			&mcpCall{authorization: "Bearer " + d.token.value})
		if otherKey, err := agentkey.Generate(); err == nil {
			d.refusal("refusals.wrong_key", "A bound token with a proof from another key is refused", "a DPoP-bound token with a proof that another key signed",
				"Compare the thumbprint of the proof's key with cnf.jkt of the token.", "RFC 9449 §7.1",
				&mcpCall{token: d.token.value, dpopKey: otherKey})
		}
	}
	d.checkExpired()
}

func (d *mcpDoctor) checkExpired() {
	name := "An expired token is refused"
	if !d.checkExpiry {
		d.add(mcpDoctorCheck{ID: "refusals.expired", Step: "refusals", Name: name, Status: mcpSkip,
			Detail: "Not checked: the doctor would have to wait until a token expires.", Fix: "Run the command again with --check-expiry (it waits about two minutes)."})
		return
	}
	// Only a token of the Admin API can be asked for with a short lifetime.
	short, err := d.tokenFor(str(d.prm, "resource"), firstNonEmpty(d.scope, d.challengeScope), d.facts.RequiresDPoP == "yes")
	if err != nil || short.expiresIn <= 0 || short.expiresIn > 120 {
		detail := "The token source gives no token that expires within two minutes."
		if err == nil && short.expiresIn > 0 {
			detail = fmt.Sprintf("The token of this source lives %d seconds; the doctor does not wait that long.", short.expiresIn)
		}
		d.add(mcpDoctorCheck{ID: "refusals.expired", Step: "refusals", Name: name, Status: mcpSkip, Detail: detail})
		return
	}
	// Servers allow for clock differences, commonly 60 seconds.
	wait := time.Duration(short.expiresIn+65) * time.Second
	fmt.Fprintf(d.log, "Waiting %d seconds until a token has expired…\n", int(wait.Seconds()))
	d.sleep(wait)
	d.refusal("refusals.expired", name, "a token that expired more than a minute ago",
		"Check the exp claim of every token, with at most a minute of tolerance for clock differences.", "RFC 9068 §4",
		&mcpCall{token: short.value, dpopKey: short.dpopKey})
}

// ── step 9: the real call ──────────────────────────────────────────────

func (d *mcpDoctor) checkCall() {
	name := "tools/list with a good token"
	if d.token == nil {
		d.add(mcpDoctorCheck{ID: "call.tools_list", Step: "call", Name: name, Status: mcpSkip, Detail: "Needs a token.", Fix: d.noToken})
		return
	}
	reply, err := d.call(&mcpCall{token: d.token.value, dpopKey: d.token.dpopKey})
	if err != nil {
		d.add(mcpDoctorCheck{ID: "call.tools_list", Step: "call", Name: name, Status: mcpFail, Detail: redactSecrets(err.Error()), Fix: "Check the server's log for this request."})
		return
	}
	if hasResult, tools := rpcOutcome(reply); reply.status >= 200 && reply.status < 300 && hasResult {
		d.facts.ProtocolVersion = reply.version
		d.add(mcpDoctorCheck{ID: "call.tools_list", Step: "call", Name: name, Status: mcpPass,
			Detail: fmt.Sprintf("The server accepted the token and listed %d tools (MCP %s).", tools, reply.version)})
		return
	}
	_, params := parseChallenges(reply.header.Values("WWW-Authenticate"))
	detail := fmt.Sprintf("The server answered HTTP %d to a token that its authorization server issued for it.", reply.status)
	if params["error"] != "" {
		detail += " It says: " + redactSecrets(params["error"])
		if params["error_description"] != "" {
			detail += " (" + redactSecrets(params["error_description"]) + ")"
		}
		detail += "."
	}
	fix := "Compare the server's settings with the token: the issuer that it trusts must be " + d.facts.Issuer + ", and the audience that it expects must be " + str(d.prm, "resource") + "."
	if reply.status == http.StatusForbidden {
		fix = "The token is valid, and it lacks a scope that the server asks for. Pass --scope with that scope."
	}
	d.add(mcpDoctorCheck{ID: "call.tools_list", Step: "call", Name: name, Status: mcpFail, Detail: detail, Fix: fix})
}
