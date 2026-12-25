// Package enrollment implements agent enrollment by code and the store of
// enrolled agents on this machine.
//
// The server contract is agent-guard SPEC §8.2. The client contract (the
// two requests, the polling rules and the files on disk) is
// sdk-contract/vectors/agent-enrollment.json: the CLI writes the same files
// as the SDKs, so that an SDK's agent client loads an enrollment made with
// `lumo agents enroll` and the other way round.
//
// Both requests carry no credential. The private key never leaves the
// machine and is never printed; the enrollment code is used for the poll
// and nothing else.
package enrollment

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/lumoauth/cli/internal/agentkey"
)

// EnvHome and EnvAgentProfile are the names that the SDKs read for the
// store (sdk-contract/env.json). The store reads only these, never an
// older CLI name: an SDK would not find an enrollment stored elsewhere.
const (
	EnvHome         = "LUMOAUTH_HOME"
	EnvAgentProfile = "LUMOAUTH_AGENT_PROFILE"
	DefaultProfile  = "default"
)

var profilePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Stored is `<profile>.json`: public values only.
type Stored struct {
	Version               int      `json:"version"`
	BaseURL               string   `json:"base_url"`
	OrgID                 *string  `json:"org_id"`
	CustomDomain          *string  `json:"custom_domain"`
	Profile               string   `json:"profile"`
	AgentID               string   `json:"agent_id"`
	ClientID              string   `json:"client_id"`
	Issuer                string   `json:"issuer"`
	TokenEndpoint         string   `json:"token_endpoint"`
	KeyID                 string   `json:"key_id"`
	KeyAlg                string   `json:"key_alg"`
	KeyFile               string   `json:"key_file"`
	Capabilities          []string `json:"capabilities"`
	CanActOnBehalfOfUsers bool     `json:"can_act_on_behalf_of_users"`
	OwnerUserID           *string  `json:"owner_user_id"`
	AgentURL              string   `json:"agent_url"`
	EnrolledAt            string   `json:"enrolled_at"`
	dir                   string
}

// Dir returns the directory that holds the enrollment.
func (s *Stored) Dir() string { return s.dir }

// JSONPath and KeyPath return the two files of the enrollment.
func (s *Stored) JSONPath() string { return filepath.Join(s.dir, s.Profile+".json") }
func (s *Stored) KeyPath() string  { return filepath.Join(s.dir, s.KeyFile) }

// Org returns the organization id, or "" with a custom domain.
func (s *Stored) Org() string {
	if s.OrgID == nil {
		return ""
	}
	return *s.OrgID
}

// Key loads the private key of the enrollment and checks that it is the
// key that the enrollment names.
func (s *Stored) Key() (*agentkey.Key, error) {
	if s.KeyFile == "" || strings.ContainsAny(s.KeyFile, `/\`) {
		return nil, fmt.Errorf("%s: key_file must be a file name in the same directory", s.JSONPath())
	}
	key, err := agentkey.Load(s.KeyPath())
	if err != nil {
		return nil, err
	}
	if s.KeyID != "" && key.Thumbprint() != s.KeyID {
		return nil, fmt.Errorf("%s does not hold the key that %s names (key_id). Enroll again with --replace", s.KeyPath(), s.JSONPath())
	}
	return key, nil
}

// Home returns the directory of LumoAuth's files on this machine.
func Home() string {
	if v := os.Getenv(EnvHome); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".lumoauth"
	}
	return filepath.Join(home, ".lumoauth")
}

// ProfileName resolves the profile: the given name, else
// LUMOAUTH_AGENT_PROFILE, else "default".
func ProfileName(given string) (string, error) {
	name := strings.TrimSpace(given)
	if name == "" {
		name = os.Getenv(EnvAgentProfile)
	}
	if name == "" {
		name = DefaultProfile
	}
	if !profilePattern.MatchString(name) {
		return "", fmt.Errorf("agent profile %q is not valid: use letters, digits, '.', '_' and '-', at most 64 characters, starting with a letter or a digit", name)
	}
	return name, nil
}

// Deployment returns the directory name of a base URL: its host in lower
// case, with ":<port>" written as "_<port>" when the URL names a port.
func Deployment(baseURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%q is not a base URL", baseURL)
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		// An IPv6 literal: keep it readable and free of path characters.
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" {
		host += "_" + port
	}
	return host, nil
}

// StoreDir returns `<home>/agents/<deployment>/<organization>`.
func StoreDir(baseURL, orgID string) (string, error) {
	dep, err := Deployment(baseURL)
	if err != nil {
		return "", err
	}
	if orgID == "" {
		orgID = "_"
	}
	if strings.ContainsAny(orgID, `/\`) || orgID == "." || orgID == ".." {
		return "", fmt.Errorf("organization id %q cannot name a directory", orgID)
	}
	return filepath.Join(Home(), "agents", dep, orgID), nil
}

// Load reads the stored enrollment for a deployment, organization and
// profile. It returns (nil, nil) when none is stored.
func Load(baseURL, orgID, profile string) (*Stored, error) {
	dir, err := StoreDir(baseURL, orgID)
	if err != nil {
		return nil, err
	}
	return loadFile(filepath.Join(dir, profile+".json"))
}

func loadFile(path string) (*Stored, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var s Stored
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("%s cannot be read: %w", path, err)
	}
	if s.Version != 1 {
		return nil, fmt.Errorf("%s has version %d; this lumo reads version 1. Run 'lumo upgrade'", path, s.Version)
	}
	if s.AgentID == "" || s.Issuer == "" || s.TokenEndpoint == "" {
		return nil, fmt.Errorf("%s is incomplete (agent_id, issuer and token_endpoint are required)", path)
	}
	s.dir = filepath.Dir(path)
	if s.Profile == "" {
		s.Profile = strings.TrimSuffix(filepath.Base(path), ".json")
	}
	if s.KeyFile == "" {
		s.KeyFile = s.Profile + ".key.pem"
	}
	return &s, nil
}

// List returns every enrollment stored under the home directory, sorted by
// path. A file that cannot be read is returned in problems.
func List() (found []*Stored, problems []error) {
	matches, _ := filepath.Glob(filepath.Join(Home(), "agents", "*", "*", "*.json"))
	sort.Strings(matches)
	for _, m := range matches {
		s, err := loadFile(m)
		if err != nil {
			problems = append(problems, err)
			continue
		}
		if s != nil {
			found = append(found, s)
		}
	}
	return found, problems
}

// FindByAgent returns the stored enrollment of an agent id for a deployment
// and organization, whatever its profile, or nil.
func FindByAgent(baseURL, orgID, agentID string) (*Stored, error) {
	dir, err := StoreDir(baseURL, orgID)
	if err != nil {
		return nil, err
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	sort.Strings(matches)
	for _, m := range matches {
		s, err := loadFile(m)
		if err != nil || s == nil {
			continue
		}
		if s.AgentID == agentID {
			return s, nil
		}
	}
	return nil, nil
}

// Capability is one entry of the checklist that the approval page shows.
type Capability struct {
	Scope   string `json:"scope"`
	Risk    string `json:"risk"`
	Label   string `json:"label"`
	Checked bool   `json:"checked"`
}

// ParseCapabilities turns plain scopes into checklist entries with the
// defaults of the contract: risk read, label = the scope, ticked. The
// server grades each scope itself and ticks only what it reads as a plain
// read, so these defaults ask for nothing that the approver does not see.
func ParseCapabilities(scopes []string) ([]Capability, error) {
	var out []Capability
	seen := map[string]bool{}
	for _, raw := range scopes {
		scope := strings.TrimSpace(raw)
		if scope == "" {
			continue
		}
		if strings.Contains(scope, ".") && !strings.Contains(scope, ":") {
			return nil, fmt.Errorf("capability %q is in dot form. Write it as <resource>:<action>, for example %q", scope, strings.Replace(scope, ".", ":", 1))
		}
		if seen[scope] {
			return nil, fmt.Errorf("capability %q is listed twice", scope)
		}
		seen[scope] = true
		out = append(out, Capability{Scope: scope, Risk: "read", Label: scope, Checked: true})
	}
	if len(out) == 0 {
		return nil, errors.New("name at least one capability, for example --capabilities documents:read")
	}
	if len(out) > 200 {
		return nil, errors.New("at most 200 capabilities fit in one enrollment")
	}
	return out, nil
}

// Request is the input of Start.
type Request struct {
	BaseURL      string
	OrgID        string
	Name         string
	Host         string // openclaw | hermes | other
	HostLabel    string
	Capabilities []Capability
	Delegation   bool
}

// Started is what the person needs to see, plus the state of the poll.
type Started struct {
	UserCode                string
	VerificationURI         string
	VerificationURIComplete string
	KeyFingerprint          string
	PreTicked               *int
	ExpiresIn               int
	Interval                int

	enrollmentCode string
	base           string
	deadline       time.Time
}

// Result is the answer of an approved enrollment (delivered once).
type Result struct {
	AgentID               string   `json:"agent_id"`
	ClientID              string   `json:"client_id"`
	Issuer                string   `json:"issuer"`
	TokenEndpoint         string   `json:"token_endpoint"`
	KeyID                 string   `json:"key_id"`
	Capabilities          []string `json:"capabilities"`
	CanActOnBehalfOfUsers bool     `json:"can_act_on_behalf_of_users"`
	OwnerUserID           *string  `json:"owner_user_id"`
	AgentURL              string   `json:"agent_url"`
}

// APIError is an error answer of the enrollment endpoints.
type APIError struct {
	Status      int
	Code        string
	Description string
	RetryAfter  string
}

func (e *APIError) Error() string {
	msg := e.Description
	if msg == "" {
		msg = e.Code
	}
	if msg == "" {
		return fmt.Sprintf("HTTP %d", e.Status)
	}
	return fmt.Sprintf("%s (HTTP %d %s)", msg, e.Status, e.Code)
}

// ErrDenied and ErrExpired are the two ends of a wait without a result.
var (
	ErrDenied  = errors.New("the enrollment was refused on the approval page")
	ErrExpired = errors.New("the enrollment code expired before anybody approved it")
)

func apiBase(baseURL, orgID string) string {
	return strings.TrimRight(baseURL, "/") + "/orgs/" + url.PathEscape(orgID) + "/api/v1"
}

func postJSON(hc *http.Client, target string, body interface{}) (int, http.Header, []byte, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return 0, nil, nil, err
	}
	req, err := http.NewRequest("POST", target, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, nil, err
	}
	// No credential on purpose: the server refuses a request that has one.
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, resp.Header, data, err
}

func apiError(status int, header http.Header, body []byte) *APIError {
	var parsed struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
		Message          string `json:"message"`
	}
	_ = json.Unmarshal(body, &parsed)
	desc := parsed.ErrorDescription
	if desc == "" {
		desc = parsed.Message
	}
	return &APIError{Status: status, Code: parsed.Error, Description: desc, RetryAfter: header.Get("Retry-After")}
}

// Start sends the public key and the checklist, and checks that the server
// registered the key that this machine holds.
func Start(hc *http.Client, key *agentkey.Key, r Request) (*Started, error) {
	jwk := key.PublicJWK()
	body := map[string]interface{}{
		"name": r.Name,
		"host": r.Host,
		"jwks": map[string]interface{}{"keys": []map[string]string{{
			"kty": jwk["kty"], "crv": jwk["crv"], "x": jwk["x"], "y": jwk["y"],
			"kid": key.Thumbprint(), "use": "sig", "alg": "ES256",
		}}},
		"capabilities": r.Capabilities,
		"delegation":   r.Delegation,
	}
	if r.HostLabel != "" {
		body["host_label"] = r.HostLabel
	}
	base := apiBase(r.BaseURL, r.OrgID)
	status, header, data, err := postJSON(hc, base+"/agents/enrollments", body)
	if err != nil {
		return nil, fmt.Errorf("could not reach %s: %w", r.BaseURL, err)
	}
	if status != http.StatusCreated {
		return nil, apiError(status, header, data)
	}
	var ans struct {
		EnrollmentCode          string `json:"enrollment_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		KeyFingerprint          string `json:"key_fingerprint"`
		PreTicked               *int   `json:"pre_ticked"`
		ExpiresIn               int    `json:"expires_in"`
		Interval                int    `json:"interval"`
	}
	if err := json.Unmarshal(data, &ans); err != nil || ans.EnrollmentCode == "" || ans.UserCode == "" {
		return nil, errors.New("the server's answer to the enrollment request could not be read")
	}
	if ans.KeyFingerprint != key.Fingerprint() {
		return nil, errors.New("the server answered with another key fingerprint than the key that this machine created. Nothing was stored; do not approve this code")
	}
	if ans.Interval <= 0 {
		ans.Interval = 5
	}
	if ans.ExpiresIn <= 0 {
		ans.ExpiresIn = 900
	}
	return &Started{
		UserCode: ans.UserCode, VerificationURI: ans.VerificationURI, VerificationURIComplete: ans.VerificationURIComplete,
		KeyFingerprint: ans.KeyFingerprint, PreTicked: ans.PreTicked, ExpiresIn: ans.ExpiresIn, Interval: ans.Interval,
		enrollmentCode: ans.EnrollmentCode, base: base, deadline: time.Now().Add(time.Duration(ans.ExpiresIn) * time.Second),
	}, nil
}

// Wait polls until a person approved or refused, or the code expired.
// sleep is time.Sleep in production.
func (s *Started) Wait(hc *http.Client, sleep func(time.Duration)) (*Result, error) {
	interval := time.Duration(s.Interval) * time.Second
	for {
		sleep(interval)
		if time.Now().After(s.deadline) {
			return nil, ErrExpired
		}
		status, header, data, err := postJSON(hc, s.base+"/agents/enrollments/token", map[string]string{"enrollment_code": s.enrollmentCode})
		if err != nil {
			// A transport error is not an answer and changes nothing on
			// the server: poll again until the time is over.
			continue
		}
		if status == http.StatusOK {
			var res Result
			if err := json.Unmarshal(data, &res); err != nil || res.AgentID == "" || res.Issuer == "" || res.TokenEndpoint == "" {
				return nil, errors.New("the server approved the enrollment, but its answer is incomplete. Nothing was stored")
			}
			return &res, nil
		}
		apiErr := apiError(status, header, data)
		switch apiErr.Code {
		case "authorization_pending":
		case "slow_down":
			interval += 5 * time.Second
		case "access_denied":
			return nil, ErrDenied
		case "expired_token":
			return nil, ErrExpired
		default:
			return nil, apiErr
		}
	}
}

// Save stores an approved enrollment: the key file first, then the JSON
// file. It refuses to replace a stored enrollment unless replace is set.
func Save(baseURL, orgID, profile string, key *agentkey.Key, res *Result, replace bool, now time.Time) (*Stored, error) {
	dir, err := StoreDir(baseURL, orgID)
	if err != nil {
		return nil, err
	}
	// The contract: org_id is null with a custom domain, and custom_domain
	// is null without one.
	trimmed := strings.TrimRight(baseURL, "/")
	var org, customDomain *string
	if orgID != "" {
		org = &orgID
	} else {
		customDomain = &trimmed
	}
	keyID := res.KeyID
	if keyID == "" {
		keyID = key.Thumbprint()
	}
	clientID := res.ClientID
	if clientID == "" {
		clientID = res.AgentID
	}
	stored := &Stored{
		Version: 1, BaseURL: trimmed, OrgID: org, CustomDomain: customDomain, Profile: profile,
		AgentID: res.AgentID, ClientID: clientID, Issuer: res.Issuer, TokenEndpoint: res.TokenEndpoint,
		KeyID: keyID, KeyAlg: "ES256", KeyFile: profile + ".key.pem",
		Capabilities: res.Capabilities, CanActOnBehalfOfUsers: res.CanActOnBehalfOfUsers,
		OwnerUserID: res.OwnerUserID, AgentURL: res.AgentURL,
		EnrolledAt: now.UTC().Format(time.RFC3339), dir: dir,
	}
	if stored.Capabilities == nil {
		stored.Capabilities = []string{}
	}
	if !replace {
		for _, p := range []string{stored.JSONPath(), stored.KeyPath()} {
			if _, err := os.Lstat(p); err == nil {
				return nil, fmt.Errorf("%s exists already", p)
			}
		}
	}
	if err := key.Save(stored.KeyPath(), replace); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := agentkey.WriteFileExclusive(stored.JSONPath(), append(data, '\n'), replace); err != nil {
		return nil, err
	}
	return stored, nil
}

// Exists reports whether an enrollment (or half of one) is stored for the
// profile, and returns the path that exists.
func Exists(baseURL, orgID, profile string) (string, error) {
	dir, err := StoreDir(baseURL, orgID)
	if err != nil {
		return "", err
	}
	for _, name := range []string{profile + ".json", profile + ".key.pem"} {
		p := filepath.Join(dir, name)
		if _, err := os.Lstat(p); err == nil {
			return p, nil
		}
	}
	return "", nil
}

// Remove deletes the two files of a stored enrollment. The agent itself
// stays registered in LumoAuth.
func Remove(s *Stored) error {
	var firstErr error
	for _, p := range []string{s.JSONPath(), s.KeyPath()} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
