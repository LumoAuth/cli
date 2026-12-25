package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/lumoauth/cli/internal/agentkey"
	"github.com/lumoauth/cli/internal/client"
	"github.com/lumoauth/cli/internal/config"
	"github.com/lumoauth/cli/internal/enrollment"
)

// Token sources of `lumo mcp test` and `lumo mcp doctor`. Each returns an
// access token for one MCP server and, when the token is DPoP-bound
// (RFC 9449), the key that it is bound to. Token values and keys are never
// printed: callers print only the source, the scope and the lifetime.

// EnvAgentClientSecret is the agent's client secret in the environment
// (sdk-contract/env.json). The CLI reads it only to request a token as the
// agent itself; it is never a flag, so that it never lands in a shell
// history or a process list.
const (
	envAgentClientSecret       = "LUMOAUTH_AGENT_CLIENT_SECRET"
	envAgentClientSecretLegacy = "AGENT_CLIENT_SECRET"
)

func agentClientSecretFromEnv() string {
	if v := os.Getenv(envAgentClientSecret); v != "" {
		return v
	}
	return os.Getenv(envAgentClientSecretLegacy)
}

// mcpToken is an access token for an MCP server.
type mcpToken struct {
	value     string
	dpopKey   *agentkey.Key // nil for a bearer token
	expiresIn int
	scope     string
	source    string // how it was obtained, for the report
}

// bound tells whether the token is DPoP-bound.
func (t *mcpToken) bound() bool { return t != nil && t.dpopKey != nil }

// oauthTokenError is an error answer of a token endpoint.
type oauthTokenError struct {
	Status      int
	Code        string
	Description string
}

func (e *oauthTokenError) Error() string {
	switch {
	case e.Description != "" && e.Code != "":
		return fmt.Sprintf("%s (HTTP %d %s)", e.Description, e.Status, e.Code)
	case e.Code != "":
		return fmt.Sprintf("HTTP %d %s", e.Status, e.Code)
	}
	return fmt.Sprintf("HTTP %d", e.Status)
}

type oauthTokenAnswer struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope"`
}

// requestToken posts a token request. buildForm is called once per attempt,
// because a client assertion is single-use. With a DPoP key the request
// carries a proof, and a use_dpop_nonce answer is retried once with the
// server's nonce (RFC 9449 §8).
func requestToken(hc *http.Client, tokenEndpoint string, buildForm func() (url.Values, error), dpopKey *agentkey.Key) (*oauthTokenAnswer, error) {
	nonce := ""
	for attempt := 0; attempt < 2; attempt++ {
		form, err := buildForm()
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequest("POST", tokenEndpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		if dpopKey != nil {
			proof, err := dpopKey.Proof("POST", tokenEndpoint, "", nonce)
			if err != nil {
				return nil, err
			}
			req.Header.Set("DPoP", proof)
		}
		resp, err := hc.Do(req)
		if err != nil {
			return nil, fmt.Errorf("token request failed: %w", err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			var ans oauthTokenAnswer
			if err := json.Unmarshal(body, &ans); err != nil || ans.AccessToken == "" {
				return nil, fmt.Errorf("the token endpoint answered 200 without an access_token")
			}
			return &ans, nil
		}
		var e struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &e)
		if e.Error == "use_dpop_nonce" && dpopKey != nil && nonce == "" {
			if nonce = resp.Header.Get("DPoP-Nonce"); nonce != "" {
				continue
			}
		}
		return nil, &oauthTokenError{Status: resp.StatusCode, Code: e.Error, Description: redactSecrets(e.ErrorDescription)}
	}
	return nil, fmt.Errorf("the token endpoint kept asking for a new DPoP nonce")
}

// enrolledAgentToken requests a token as an agent that was enrolled on this
// machine: a client assertion signed with the stored key, and a DPoP proof
// from a key that exists only in this process.
func enrolledAgentToken(hc *http.Client, st *enrollment.Stored, resource, scope string) (*mcpToken, error) {
	identityKey, err := st.Key()
	if err != nil {
		return nil, err
	}
	dpopKey, err := agentkey.Generate()
	if err != nil {
		return nil, err
	}
	ans, err := requestToken(hc, st.TokenEndpoint, func() (url.Values, error) {
		assertion, err := identityKey.ClientAssertion(st.ClientID, st.Issuer, st.KeyID)
		if err != nil {
			return nil, err
		}
		form := url.Values{
			"grant_type":            {"client_credentials"},
			"client_id":             {st.ClientID},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {assertion},
		}
		if resource != "" {
			form.Set("resource", resource)
		}
		if scope != "" {
			form.Set("scope", scope)
		}
		return form, nil
	}, dpopKey)
	if err != nil {
		return nil, err
	}
	return &mcpToken{value: ans.AccessToken, dpopKey: dpopKey, expiresIn: ans.ExpiresIn, scope: ans.Scope,
		source: "the key of the enrollment on this machine (" + st.JSONPath() + "), DPoP-bound"}, nil
}

// secretAgentToken requests a token as an agent with a client secret, bound
// to a DPoP key that exists only in this process.
func secretAgentToken(hc *http.Client, tokenEndpoint, agentID, secret, resource, scope string) (*mcpToken, error) {
	dpopKey, err := agentkey.Generate()
	if err != nil {
		return nil, err
	}
	ans, err := requestToken(hc, tokenEndpoint, func() (url.Values, error) {
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {agentID}, "client_secret": {secret}}
		if resource != "" {
			form.Set("resource", resource)
		}
		if scope != "" {
			form.Set("scope", scope)
		}
		return form, nil
	}, dpopKey)
	if err != nil {
		return nil, err
	}
	return &mcpToken{value: ans.AccessToken, dpopKey: dpopKey, expiresIn: ans.ExpiresIn, scope: ans.Scope,
		source: "the agent's client secret from " + envAgentClientSecret + ", DPoP-bound"}, nil
}

// adminMintToken mints a token for an agent through the Admin API
// (POST /agents/{id}/token). With bind, the token is bound to a key that is
// made here and stored nowhere (dpopJkt). The server refuses a bearer token
// for an MCP server that requires DPoP and for an agent that takes only
// DPoP-bound tokens.
func adminMintToken(c *client.Client, agentID, resource string, scopes []string, ttl int, bind bool) (*mcpToken, error) {
	// Field names follow the admin API: expiresIn, scopes, resource, dpopJkt.
	body := map[string]interface{}{"expiresIn": ttl}
	if len(scopes) > 0 {
		body["scopes"] = scopes
	}
	if resource != "" {
		body["resource"] = resource
	}
	var key *agentkey.Key
	if bind {
		var err error
		if key, err = agentkey.Generate(); err != nil {
			return nil, err
		}
		body["dpopJkt"] = key.Thumbprint()
	}
	resp, err := c.Post(fmt.Sprintf("/agents/%s/token", url.PathEscape(agentID)), body)
	if err != nil {
		// The agent itself may take only DPoP-bound tokens, which the CLI
		// cannot know in advance. The refusal names the field; the second
		// request sends a key. It never goes the other way: a refused bound
		// token is not asked again as a bearer token.
		if !bind && mintNeedsKey(err) {
			return adminMintToken(c, agentID, resource, scopes, ttl, true)
		}
		return nil, err
	}
	var token struct {
		Data struct {
			AccessToken string   `json:"accessToken"`
			TokenType   string   `json:"tokenType"`
			DpopJkt     string   `json:"dpopJkt"`
			ExpiresIn   int      `json:"expiresIn"`
			Scopes      []string `json:"scopes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp, &token); err != nil {
		return nil, err
	}
	if token.Data.AccessToken == "" {
		return nil, fmt.Errorf("token mint succeeded but access_token missing in response")
	}
	minted := &mcpToken{value: token.Data.AccessToken, expiresIn: token.Data.ExpiresIn, scope: strings.Join(token.Data.Scopes, " "),
		source: "the Admin API (a bearer token minted for the agent)"}
	if key == nil {
		return minted, nil
	}
	// The answer must say that the token is bound to the key of this
	// request. A token that is not bound is not used as if it were.
	if !strings.EqualFold(token.Data.TokenType, "DPoP") || token.Data.DpopJkt != key.Thumbprint() {
		return nil, fmt.Errorf("LumoAuth answered the mint for agent %s with a token that is not bound to the key that this command sent (token type %q). The token was not used. Use an agent whose key is on this machine: lumo agents enroll", agentID, token.Data.TokenType)
	}
	minted.dpopKey = key
	minted.source = "the Admin API (a token minted for the agent and bound to a key that exists only for this command)"
	return minted, nil
}

// mintNeedsKey reports whether the Admin API refused a bearer mint because
// the agent or the MCP server takes only DPoP-bound tokens.
func mintNeedsKey(err error) bool {
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		return false
	}
	return strings.Contains(apiErr.Message+" "+apiErr.ErrorDescription, "dpopJkt")
}

// agentTokenForServer picks the token source for an agent and one MCP
// server, in this order:
//
//  1. the agent's enrollment on this machine (no secret; DPoP-bound),
//  2. the agent's client secret from LUMOAUTH_AGENT_CLIENT_SECRET
//     (DPoP-bound to a key of this process),
//  3. a token minted through the Admin API: a bearer token, or, when the
//     server or the agent requires DPoP, a token bound to a key that this
//     process makes and never stores.
//
// resource may be empty: the token is then for LumoAuth's own API.
func agentTokenForServer(c *client.Client, cfg *config.Config, hc *http.Client, agentID, resource string, requireDpop bool, scope string, ttl int) (*mcpToken, error) {
	st, err := enrollment.FindByAgent(cfg.BaseURL, cfg.OrgID, agentID)
	if err != nil {
		return nil, err
	}
	if st != nil {
		return enrolledAgentToken(hc, st, resource, scope)
	}
	if secret := agentClientSecretFromEnv(); secret != "" {
		tokenEndpoint := fmt.Sprintf("%s/orgs/%s/api/v1/oauth/token", strings.TrimRight(cfg.BaseURL, "/"), url.PathEscape(cfg.OrgID))
		return secretAgentToken(hc, tokenEndpoint, agentID, secret, resource, scope)
	}
	if c == nil {
		return nil, fmt.Errorf("no credential for the Admin API: run 'lumo login', or enroll an agent on this machine with 'lumo agents enroll'")
	}
	var scopes []string
	if scope != "" {
		scopes = strings.Fields(scope)
	}
	return adminMintToken(c, agentID, resource, scopes, ttl, requireDpop)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

var (
	jwtLike    = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`)
	secretLike = regexp.MustCompile(`\b(lmk|agk|lat|lrt|sk)_[A-Za-z0-9_-]{8,}`)
)

// redactSecrets removes anything that looks like a token or a key from text
// that a server sent and that the CLI is about to show.
func redactSecrets(s string) string {
	s = jwtLike.ReplaceAllString(s, "[token removed]")
	return secretLike.ReplaceAllString(s, "[secret removed]")
}
