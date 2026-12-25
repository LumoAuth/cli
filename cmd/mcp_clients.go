package cmd

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
)

// What the well-known MCP clients do, as data. mcp_clients.json is the one
// place for these facts. A fact is in the file only with its source: a run
// of the client against a test server ("tested", with the date and the
// version) or the client's own documentation ("documentation", with the
// address, the date and the sentence). Anything else has the value
// "unknown", and the doctor then says "not verified" in place of a guess.
//
//go:embed mcp_clients.json
var mcpClientsJSON []byte

type mcpClientFact struct {
	Value    string `json:"value"` // yes | no | unknown (runs_from: local | vendor | unknown)
	Evidence string `json:"evidence"`
	Date     string `json:"date,omitempty"`
	Version  string `json:"version,omitempty"`
	Source   string `json:"source,omitempty"`
	Quote    string `json:"quote,omitempty"`
	Note     string `json:"note,omitempty"`
}

type mcpClient struct {
	ID               string                   `json:"id"`
	Name             string                   `json:"name"`
	Label            string                   `json:"label,omitempty"`
	DocumentedAs     string                   `json:"documented_as,omitempty"`
	Renamed          string                   `json:"renamed,omitempty"`
	Facts            map[string]mcpClientFact `json:"facts"`
	RedirectURIs     string                   `json:"redirect_uris,omitempty"`
	Transports       string                   `json:"transports,omitempty"`
	PreregisteredHow string                   `json:"preregistered_how,omitempty"`
}

type mcpClientCatalog struct {
	Updated string      `json:"updated"`
	Note    string      `json:"note"`
	Clients []mcpClient `json:"clients"`
}

func loadMcpClients() (*mcpClientCatalog, error) {
	var catalog mcpClientCatalog
	if err := json.Unmarshal(mcpClientsJSON, &catalog); err != nil {
		return nil, fmt.Errorf("the client data of this build cannot be read: %w", err)
	}
	return &catalog, nil
}

func (c mcpClient) fact(key string) mcpClientFact {
	if f, ok := c.Facts[key]; ok && f.Value != "" {
		return f
	}
	return mcpClientFact{Value: "unknown", Evidence: "none"}
}

// basis says where a fact comes from, in the words of the report.
func (f mcpClientFact) basis() string {
	switch f.Evidence {
	case "tested":
		return fmt.Sprintf("tested on %s with %s", f.Date, f.Version)
	case "documentation":
		return "from the client's documentation, read on " + f.Date
	}
	return "not verified"
}

// Verdicts of the client matrix.
const (
	clientFits        = "fits"
	clientManualStep  = "fits with a manual step"
	clientCannot      = "cannot connect"
	clientNotVerified = "not verified"
)

type mcpClientVerdict struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Verdict string   `json:"verdict"`
	Reasons []string `json:"reasons"`
	// Basis lists the facts that the verdict rests on, with their sources.
	Basis []mcpClientBasis `json:"basis"`
}

type mcpClientBasis struct {
	Fact     string `json:"fact"`
	Value    string `json:"value"`
	Evidence string `json:"evidence"`
	Date     string `json:"date,omitempty"`
	Version  string `json:"version,omitempty"`
	Source   string `json:"source,omitempty"`
}

// evaluateClient compares the server's settings with one client. It makes a
// claim only from verified facts: a deciding fact that is unknown gives
// "not verified", never "fits".
func evaluateClient(c mcpClient, s mcpServerFacts) mcpClientVerdict {
	v := mcpClientVerdict{ID: c.ID, Name: firstNonEmpty(c.Label, c.Name)}
	use := func(key string) mcpClientFact {
		f := c.fact(key)
		v.Basis = append(v.Basis, mcpClientBasis{Fact: key, Value: f.Value, Evidence: f.Evidence, Date: f.Date, Version: f.Version, Source: f.Source})
		return f
	}
	cannot, manual, unverified := false, false, false

	// 1. Can the client reach the address at all?
	if from := c.fact("runs_from"); from.Value == "vendor" {
		use("runs_from")
		switch {
		case s.LocalAddress:
			cannot = true
			v.Reasons = append(v.Reasons, fmt.Sprintf("%s calls the server from its vendor's network, and this address is reachable only from this machine or network (%s). Run the doctor on the public address of the server.", c.Name, from.basis()))
		case !s.HTTPS:
			cannot = true
			v.Reasons = append(v.Reasons, fmt.Sprintf("%s needs a public https address (%s).", c.Name, from.basis()))
		}
		if p := c.fact("port_443_only"); p.Value == "yes" && s.Port != "" && s.Port != "443" && !s.LocalAddress {
			use("port_443_only")
			cannot = true
			v.Reasons = append(v.Reasons, fmt.Sprintf("%s connects only on port 443, and this address names port %s (%s).", c.Name, s.Port, p.basis()))
		}
	}

	// 2. DPoP.
	if s.RequiresDPoP == "yes" {
		switch f := use("dpop"); f.Value {
		case "no":
			cannot = true
			v.Reasons = append(v.Reasons, fmt.Sprintf("The server requires DPoP. %s sends no DPoP proof, so it gets no token that the server accepts (%s).", c.Name, f.basis()))
		case "yes":
			v.Reasons = append(v.Reasons, fmt.Sprintf("%s sends DPoP proofs (%s).", c.Name, f.basis()))
		default:
			unverified = true
			v.Reasons = append(v.Reasons, fmt.Sprintf("The server requires DPoP. Whether %s sends DPoP proofs is not verified: its documentation does not mention DPoP.", c.Name))
		}
	}

	// 3. PKCE.
	if s.PKCES256 == "no" {
		if f := use("pkce_s256"); f.Value == "yes" {
			cannot = true
			v.Reasons = append(v.Reasons, fmt.Sprintf("%s uses PKCE with S256, and the authorization server does not advertise it (%s).", c.Name, f.basis()))
		}
	}

	// 4. How the client gets a client id.
	cimd, dcr, pre := c.fact("cimd"), c.fact("dcr"), c.fact("preregistered")
	switch {
	case s.CIMD == "yes" && cimd.Value == "yes" && s.PublicClients != "no":
		use("cimd")
		v.Reasons = append(v.Reasons, fmt.Sprintf("It registers by itself with its Client ID Metadata Document (%s).", cimd.basis()))
	case s.DCR == "open" && dcr.Value == "yes":
		use("dcr")
		v.Reasons = append(v.Reasons, fmt.Sprintf("It registers by itself with dynamic client registration (%s).", dcr.basis()))
	case pre.Value == "yes":
		use("preregistered")
		manual = true
		reason := fmt.Sprintf("The server offers no registration path that %s is verified to use, so register a client for it by hand and give it the client id (%s).", c.Name, pre.basis())
		if c.PreregisteredHow != "" {
			reason += " How: " + c.PreregisteredHow
		}
		if c.RedirectURIs != "" {
			reason += " Redirect address to register: " + c.RedirectURIs + "."
		}
		v.Reasons = append(v.Reasons, reason)
	case cimd.Value == "unknown" || dcr.Value == "unknown" || pre.Value == "unknown":
		unverified = true
		v.Reasons = append(v.Reasons, fmt.Sprintf("How %s gets a client id at this authorization server is not verified.", c.Name))
	default:
		cannot = true
		v.Reasons = append(v.Reasons, fmt.Sprintf("The authorization server offers no registration path that %s supports.", c.Name))
	}

	// 5. An allow list of clients at the server.
	if s.AllowedClients > 0 && !cannot {
		manual = true
		v.Reasons = append(v.Reasons, fmt.Sprintf("The server issues tokens to %d listed clients only. Add the client id that %s uses to that list ('lumo mcp servers update --allowed-client').", s.AllowedClients, c.Name))
	}

	switch {
	case cannot:
		v.Verdict = clientCannot
	case unverified:
		v.Verdict = clientNotVerified
	case manual:
		v.Verdict = clientManualStep
	default:
		v.Verdict = clientFits
	}
	if c.Renamed != "" {
		v.Reasons = append(v.Reasons, c.Renamed)
	}
	return v
}

// evaluateClients returns the matrix. It is empty when the doctor did not
// get as far as the authorization server: there is then nothing to compare.
func evaluateClients(s mcpServerFacts) ([]mcpClientVerdict, error) {
	catalog, err := loadMcpClients()
	if err != nil {
		return nil, err
	}
	var out []mcpClientVerdict
	for _, c := range catalog.Clients {
		out = append(out, evaluateClient(c, s))
	}
	return out, nil
}

// firstSentence shortens a reason for the table view.
func firstSentence(s string) string {
	if i := strings.Index(s, ". "); i > 0 {
		return s[:i+1]
	}
	return s
}
