package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/lumoauth/cli/internal/client"
	"github.com/spf13/cobra"
)

// `lumo agents identity-providers`: the registrations of "Users from your
// identity provider". A registration names an outside issuer whose tokens
// the organization accepts as proof of the user that an agent acts for.
// Admin API:
//
//	GET    /external-user-issuers
//	POST   /external-user-issuers
//	GET    /external-user-issuers/{id}
//	PATCH  /external-user-issuers/{id}
//	DELETE /external-user-issuers/{id}
//
// The three writes carry #[RequiresFreshAuth] on the server: a bearer token
// needs an auth_time in the last 10 minutes (401
// insufficient_user_authentication), and an API key is exempt. The device
// grant of 'lumo login' puts no auth_time into the access token, so such a
// token never passes. These routes take no step-up challenge, so the
// commands have no --mfa-challenge.

// idpPreset is one starting point of the server's registration form: the
// form of the issuer and of the JWKS address of an identity provider, with
// {placeholder} parts, and notes about its tokens.
type idpPreset struct {
	key     string
	label   string
	issuer  string
	jwksURI string
	notes   []string
}

const idpPresetCustom = "custom"

// idpPresets is a copy of ExternalUserIssuerPresets::PRESETS of the server.
// The Admin API does not serve the presets, so the CLI holds them.
// TestIdentityProviderPresetsMatchTheServer compares the two when the server
// repository is next to this one.
var idpPresets = []idpPreset{
	{"clerk", "Clerk", "https://{frontend-api-host}", "https://{frontend-api-host}/.well-known/jwks.json", []string{
		`The issuer is the Frontend API URL of your Clerk instance, without a slash at the end.`,
		`The session token of Clerk has no "aud" claim. Create a JWT template that sets "aud", and exchange a token of that template.`,
		`A Clerk token lasts 60 seconds unless the template says otherwise, so the agent must exchange it at once.`,
	}},
	{"auth0", "Auth0", "https://{your-auth0-domain}/", "https://{your-auth0-domain}/.well-known/jwks.json", []string{
		`The examples of Auth0 show the issuer with a slash at the end. Copy the "iss" value from one of your tokens.`,
		`Request the access token for one of your APIs. Its "aud" claim then holds the identifier of that API.`,
		`Choose RS256 for the API in Auth0. A token that is signed with HS256 is refused.`,
	}},
	{"supabase", "Supabase", "https://{project-ref}.supabase.co/auth/v1", "https://{project-ref}.supabase.co/auth/v1/.well-known/jwks.json", []string{
		`The project must sign with an asymmetric signing key (ES256 or RS256). A project that signs with the shared secret publishes no keys.`,
		`The "aud" claim of a signed-in user is "authenticated".`,
	}},
	{"firebase", "Firebase", "https://securetoken.google.com/{project-id}", "", []string{
		`Exchange the Firebase ID token. Its "aud" claim is your Firebase project ID.`,
		`Firebase documents its public keys as X.509 certificates. Enter the address of a JSON Web Key Set yourself, or paste the keys.`,
	}},
	{"cognito", "Amazon Cognito", "https://cognito-idp.{region}.amazonaws.com/{user-pool-id}", "https://cognito-idp.{region}.amazonaws.com/{user-pool-id}/.well-known/jwks.json", []string{
		`A Cognito access token carries "client_id" and no "aud", unless the request had a resource binding. An ID token carries "aud": the app client ID.`,
		`Cognito signs ID tokens and access tokens with different keys and marks them in "token_use". Require that claim with the value that you exchange.`,
	}},
	{"entra", "Microsoft Entra ID", "https://login.microsoftonline.com/{tenant-id}/v2.0", "https://login.microsoftonline.com/{tenant-id}/discovery/v2.0/keys", []string{
		`This is the issuer of v2.0 tokens. The "aud" claim of a v2.0 access token is the client ID of your API.`,
		`The "sub" claim is different for each application of the same person. Always exchange tokens that were issued for the same application.`,
	}},
	{"okta", "Okta", "https://{your-okta-domain}/oauth2/{authorization-server-id}", "https://{your-okta-domain}/oauth2/{authorization-server-id}/v1/keys", []string{
		`Use a custom authorization server. The one that Okta creates for you has the ID "default" and the audience "api://default".`,
		`Okta says that only Okta should validate access tokens of the org authorization server, so do not register that one.`,
	}},
	{idpPresetCustom, "Another identity provider", "", "", []string{
		`Enter the "iss" value of a token exactly as the token carries it, and the address where the provider publishes its keys.`,
	}},
}

func findIdpPreset(key string) (idpPreset, bool) {
	key = strings.ToLower(strings.TrimSpace(key))
	for _, p := range idpPresets {
		if p.key == key {
			return p, true
		}
	}
	return idpPreset{}, false
}

func idpPresetKeys() string {
	keys := make([]string, len(idpPresets))
	for i, p := range idpPresets {
		keys[i] = p.key
	}
	return strings.Join(keys, ", ")
}

var idpPlaceholderRe = regexp.MustCompile(`\{[a-z0-9-]+\}`)

// idpPresetJwksURI fills the JWKS address of a preset from a real issuer.
// It reads each {placeholder} part of the issuer form from the issuer and
// puts the same text into the form of the JWKS address. It returns false
// when the issuer does not have the form of the preset, or when the preset
// has no JWKS address.
func idpPresetJwksURI(p idpPreset, issuer string) (string, bool) {
	if p.issuer == "" || p.jwksURI == "" {
		return "", false
	}
	names := idpPlaceholderRe.FindAllString(p.issuer, -1)
	pattern := "^"
	rest := p.issuer
	for _, name := range names {
		i := strings.Index(rest, name)
		pattern += regexp.QuoteMeta(rest[:i]) + `([^/?#\s{}]+)`
		rest = rest[i+len(name):]
	}
	pattern += regexp.QuoteMeta(rest) + "$"
	m := regexp.MustCompile(pattern).FindStringSubmatch(issuer)
	if m == nil {
		return "", false
	}
	uri := p.jwksURI
	for i, name := range names {
		uri = strings.ReplaceAll(uri, name, m[i+1])
	}
	return uri, true
}

func idpPresetHelp() string {
	var b strings.Builder
	for _, p := range idpPresets {
		form := p.issuer
		if form == "" {
			form = "any https issuer; name the keys yourself"
		} else if p.jwksURI == "" {
			form += " (name the keys yourself)"
		}
		fmt.Fprintf(&b, "  %-9s %s\n", p.key, form)
	}
	return strings.TrimRight(b.String(), "\n")
}

const idpModelNote = `An agent can exchange a token only when both of these are true: the agent is
on the list of the registration, and "Act on behalf of users" is on for the
agent. LumoAuth finds a user by issuer and subject only, never by email
address. The account of such a user cannot sign in to LumoAuth.`

const idpFreshSignInNote = `add, update and remove need an organization API key with the scope
admin:external-users:write. From a signed-in person the server asks for a
sign-in in the last 10 minutes, and a 'lumo login' token does not state when
the person signed in. The server refuses it with 401
insufficient_user_authentication. list and show work with an API key and
with a 'lumo login' token.`

var agentsIdpCmd = &cobra.Command{
	Use:     "identity-providers",
	Aliases: []string{"identity-provider", "idp", "idps"},
	Short:   "Manage the identity providers whose users your agents may act for",
	Long: `List, add, change and remove the registrations of "Users from your identity
provider".

Your users keep signing in with the identity provider that you already have,
for example Clerk, Auth0 or Supabase. A registration tells LumoAuth to accept
a token of that provider as proof of the user that an agent acts for. The
agent exchanges the token at the token endpoint of your organization (OAuth
token exchange, RFC 8693). The agent gets a LumoAuth token that names the
user and the agent.

` + idpModelNote + `

The plan of the organization sets how many identity providers it can
register.

Reading needs the permission idps.view. Adding, changing and removing need
idps.create, idps.edit and idps.delete. An API key needs the scope
admin:external-users:read or admin:external-users:write.

` + idpFreshSignInNote,
}

// idpID checks the id of a registration: a positive whole number.
func idpID(arg string) (string, error) {
	id := strings.TrimSpace(arg)
	if n, err := strconv.Atoi(id); err != nil || n < 1 {
		return "", fmt.Errorf("%q is not the id of an identity provider. The id is the number in the first column of 'lumo agents identity-providers list'", arg)
	}
	return id, nil
}

// idpKeysCell says where the keys of a registration come from.
func idpKeysCell(row map[string]interface{}) string {
	switch cell(row, "keySource") {
	case "jwks":
		count := 0
		if set, ok := row["jwks"].(map[string]interface{}); ok {
			if keys, ok := set["keys"].([]interface{}); ok {
				count = len(keys)
			}
		}
		return fmt.Sprintf("%d %s stored in the registration", count, plural(count, "key", "keys"))
	case "jwks_uri":
		return cell(row, "jwksUri")
	case "metadata":
		return "from the metadata of the issuer"
	}
	return cell(row, "keySource")
}

func idpShown(row map[string]interface{}, key string) string {
	shown, _ := visibleText(cell(row, key), false)
	return shown
}

func idpRequiredClaims(row map[string]interface{}) string {
	list, _ := row["requiredClaims"].([]interface{})
	parts := []string{}
	for _, item := range list {
		if pair, ok := item.(map[string]interface{}); ok {
			parts = append(parts, cell(pair, "claim")+"="+cell(pair, "value"))
		}
	}
	if len(parts) == 0 {
		return "-"
	}
	shown, _ := visibleText(strings.Join(parts, ", "), false)
	return shown
}

func idpCount(row map[string]interface{}, key string) int {
	n, _ := row[key].(float64)
	return int(n)
}

// idpPrint prints one registration as lines of "label: value".
func idpPrint(row map[string]interface{}) {
	display := cell(row, "displayClaim")
	if display == "-" {
		display = "none"
	}
	lines := [][2]string{
		{"ID", cell(row, "id")},
		{"Name", idpShown(row, "name")},
		{"Issuer", idpShown(row, "issuer")},
		{"Keys", idpKeysCell(row)},
		{"Audiences", idpShown(row, "audiences")},
		{"Authorized parties", idpShown(row, "authorizedParties")},
		{"Required claims", idpRequiredClaims(row)},
		{"Agents", idpShown(row, "agentIds")},
		{"Scopes", idpShown(row, "scopes")},
		{"Oldest token accepted", cell(row, "maxTokenAgeSeconds") + " seconds"},
		{"Longest token issued", cell(row, "tokenLifetimeSeconds") + " seconds"},
		{"Users", fmt.Sprintf("%d of at most %s", idpCount(row, "users"), cell(row, "maxUsers"))},
		{"Display claim", display},
		{"Enabled", cell(row, "enabled")},
		{"Created", cell(row, "createdAt")},
		{"Updated", cell(row, "updatedAt")},
	}
	for _, line := range lines {
		fmt.Printf("%-22s %s\n", line[0]+":", line[1])
	}
}

var agentsIdpListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List the registered identity providers",
	Long: `List the identity providers that the organization has registered, newest
first. The column "Users" counts the accounts that a registration has
created. An agent that is in no registration cannot act for such a user.`,
	Example: `  lumo agents identity-providers list`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get("/external-user-issuers", nil)
		if err != nil {
			return err
		}
		p := getPrinter()
		if !p.IsTable() {
			p.PrintResult(resp)
			return nil
		}
		rows, err := listRows(resp)
		if err != nil {
			return err
		}
		table := make([][]string, len(rows))
		for i, r := range rows {
			agents, _ := r["agentIds"].([]interface{})
			table[i] = []string{
				cell(r, "id"),
				truncate(idpShown(r, "name"), 28),
				truncate(idpShown(r, "issuer"), 48),
				strings.ReplaceAll(cell(r, "keySource"), "_", " "),
				strconv.Itoa(len(agents)),
				cell(r, "users"),
				cell(r, "enabled"),
			}
		}
		p.PrintTable([]string{"ID", "Name", "Issuer", "Keys", "Agents", "Users", "Enabled"}, table)
		if len(rows) == 0 {
			p.PrintNote("No identity provider is registered. Add one: lumo agents identity-providers add --help")
		}
		return nil
	},
}

var agentsIdpShowCmd = &cobra.Command{
	Use:     "show <id>",
	Aliases: []string{"get"},
	Short:   "Show one registered identity provider",
	Long: `Show one registration: the issuer, where its keys come from, the accepted
audiences, the agents that may use it, the scopes that a token for such a
user may carry at most, and the number of accounts that it has created.

With -o json the answer also holds the public keys that are stored in the
registration.`,
	Example: `  lumo agents identity-providers show "$(lumo agents identity-providers list -o json | jq -r '.data[0].id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id, err := idpID(args[0])
		if err != nil {
			return err
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Get(fmt.Sprintf("/external-user-issuers/%s", pathID(id)), nil)
		if err != nil {
			return err
		}
		p := getPrinter()
		if !p.IsTable() {
			p.PrintResult(resp)
			return nil
		}
		row, err := dataObject(resp)
		if err != nil {
			return err
		}
		idpPrint(row)
		return nil
	},
}

// cleanList trims the values of a repeated flag and drops empty values and
// doubles. The order stays as typed.
func cleanList(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// idpKeysFromFlags reads --jwks-uri, --jwks-file and --keys-from-metadata.
// It returns the two members of the body (one of them nil, or both for the
// metadata of the issuer) and whether a flag was given at all.
func idpKeysFromFlags(cmd *cobra.Command) (jwks interface{}, jwksURI interface{}, given bool, err error) {
	uri, _ := cmd.Flags().GetString("jwks-uri")
	file, _ := cmd.Flags().GetString("jwks-file")
	metadata, _ := cmd.Flags().GetBool("keys-from-metadata")
	uri = strings.TrimSpace(uri)
	count := 0
	for _, set := range []bool{uri != "", file != "", metadata} {
		if set {
			count++
		}
	}
	switch {
	case count == 0:
		return nil, nil, false, nil
	case count > 1:
		return nil, nil, true, fmt.Errorf("give the keys in one way: --jwks-uri, --jwks-file or --keys-from-metadata")
	case uri != "":
		return nil, uri, true, nil
	case file != "":
		set, err := readJSONObject(file)
		if err != nil {
			return nil, nil, true, err
		}
		if _, ok := set["keys"].([]interface{}); !ok {
			return nil, nil, true, fmt.Errorf("%s is not a JSON Web Key Set: it has no \"keys\" list", file)
		}
		return set, nil, true, nil
	}
	return nil, nil, true, nil
}

// idpRequiredClaimsFromFlag reads --required-claim claim=value.
func idpRequiredClaimsFromFlag(cmd *cobra.Command) ([]map[string]string, error) {
	raw, _ := cmd.Flags().GetStringArray("required-claim")
	claims := []map[string]string{}
	for _, item := range raw {
		name, value, ok := strings.Cut(item, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || name == "" || value == "" {
			return nil, fmt.Errorf("--required-claim %q is not in the form claim=value, for example --required-claim token_use=access", item)
		}
		claims = append(claims, map[string]string{"claim": name, "value": value})
	}
	return claims, nil
}

// idpCommonFields puts the flags that add and update share into the body.
// Only a flag that was given is sent.
func idpCommonFields(cmd *cobra.Command, body map[string]interface{}) error {
	flags := cmd.Flags()
	if flags.Changed("name") {
		name, _ := flags.GetString("name")
		body["name"] = strings.TrimSpace(name)
	}
	if flags.Changed("audience") {
		v, _ := flags.GetStringArray("audience")
		body["audiences"] = cleanList(v)
	}
	if flags.Changed("authorized-party") {
		v, _ := flags.GetStringArray("authorized-party")
		body["authorizedParties"] = cleanList(v)
	}
	if flags.Changed("required-claim") {
		claims, err := idpRequiredClaimsFromFlag(cmd)
		if err != nil {
			return err
		}
		body["requiredClaims"] = claims
	}
	if flags.Changed("agent") {
		v, _ := flags.GetStringSlice("agent")
		body["agentIds"] = cleanList(v)
	}
	if flags.Changed("scope") {
		v, _ := flags.GetStringSlice("scope")
		body["scopes"] = cleanList(v)
	}
	for flag, field := range map[string]string{"max-token-age": "maxTokenAgeSeconds", "token-lifetime": "tokenLifetimeSeconds", "max-users": "maxUsers"} {
		if flags.Changed(flag) {
			v, _ := flags.GetInt(flag)
			body[field] = v
		}
	}
	if flags.Changed("display-claim") {
		v, _ := flags.GetString("display-claim")
		switch v = strings.TrimSpace(v); v {
		case "none", "":
			body["displayClaim"] = nil
		case "email", "name", "preferred_username":
			body["displayClaim"] = v
		default:
			return fmt.Errorf("--display-claim is one of email, name, preferred_username or none, not %q", v)
		}
	}
	return nil
}

// idpFieldFlags maps a field that the server refused to the flag that sets it.
var idpFieldFlags = map[string]string{
	"name": "--name", "issuer": "--issuer", "jwks": "--jwks-file", "jwksUri": "--jwks-uri",
	"audiences": "--audience", "authorizedParties": "--authorized-party", "requiredClaims": "--required-claim",
	"agentIds": "--agent", "scopes": "--scope", "maxTokenAgeSeconds": "--max-token-age",
	"tokenLifetimeSeconds": "--token-lifetime", "maxUsers": "--max-users", "displayClaim": "--display-claim",
}

// idpRefusal says a refusal of a write in the words of this command: the
// plan limit with its numbers, and the flag of a refused field.
func idpRefusal(c *client.Client, err error, nothing string) error {
	return idpRefusalWithKeys(c, err, nothing, "")
}

// idpRefusalWithKeys is idpRefusal for a request whose JWKS address the
// command made from a preset: a refusal of that address names it.
func idpRefusalWithKeys(c *client.Client, err error, nothing, presetURI string) error {
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch {
	case apiErr.Code == "plan_limit_reached" && apiErr.Limit == "external_user_issuers":
		text := "The plan of this organization has no room for one more registered identity provider. " + nothing
		if apiErr.Included > 0 {
			text = fmt.Sprintf("The plan of this organization includes %d registered identity %s, and %d %s registered. %s",
				apiErr.Included, plural(apiErr.Included, "provider", "providers"), apiErr.Current, plural(apiErr.Current, "is", "are"), nothing)
		}
		return &ownHintError{
			err:  &saidOtherwise{text, apiErr},
			hint: "Remove a registration that you no longer use with 'lumo agents identity-providers remove', or see what each plan includes at " + client.BillingURL(c.Config().BaseURL, c.Config().OrgID),
		}
	case apiErr.StatusCode == 400:
		field, _ := apiErr.Details["field"].(string)
		if field == "jwksUri" && presetURI != "" {
			return withNextStep(err, "the preset made the address "+presetURI+" from the issuer. Check --issuer, or name the keys with --jwks-uri, --jwks-file or --keys-from-metadata. "+nothing)
		}
		if idpFieldFlags[field] != "" {
			return withNextStep(err, "correct "+idpFieldFlags[field]+" and run the command again. "+nothing)
		}
	}
	return err
}

// idpPrintWritten prints the registration after add or update, and the
// given extra lines under it.
func idpPrintWritten(row map[string]interface{}, more ...[2]string) {
	lines := append([][2]string{
		{"Issuer", idpShown(row, "issuer")},
		{"Keys", idpKeysCell(row)},
		{"Audiences", idpShown(row, "audiences")},
		{"Agents", idpShown(row, "agentIds")},
		{"Scopes", idpShown(row, "scopes")},
	}, more...)
	for _, line := range lines {
		fmt.Printf("  %-13s %s\n", line[0]+":", line[1])
	}
}

var agentsIdpAddCmd = &cobra.Command{
	Use:     "add",
	Aliases: []string{"create"},
	Short:   "Register an identity provider",
	Long: `Register an identity provider. From then on, an agent on the list can
exchange a token of that provider for a LumoAuth token that names the user.

A registration has five parts:

  --issuer      The "iss" value of the tokens, exactly as a token carries it.
                LumoAuth compares it character for character, and it cannot be
                changed later.
  the keys      Where LumoAuth reads the public keys that verify a token. A
                preset fills the address from the issuer. Without a preset,
                give one of --jwks-uri, --jwks-file or --keys-from-metadata.
  --audience    At least one. The "aud" claim of a token must hold one of them.
  --agent       The agents that may exchange a token of this provider. Without
                an agent, no agent can. There is no value for "every agent".
  --scope       At least one, in the form resource:action. A token for such a
                user carries a scope only when this list names it and the
                capabilities of the agent cover it.

--preset names your identity provider. The command then checks that the
issuer has the form of that provider, fills the address of the keys, and
prints what to know about its tokens. The presets and their issuer forms:

` + idpPresetHelp() + `

A key flag that you give replaces the address of the preset. --name is the
name of the preset unless you give one.

` + idpModelNote + `

The plan of the organization sets how many identity providers it can
register. You can list only scopes that you may give to an agent yourself,
and adding an agent needs the permission agents.edit.

` + idpFreshSignInNote,
	Example: `  lumo agents identity-providers add --preset auth0 --issuer https://acme.us.auth0.com/ --audience https://api.acme.com --agent "$(lumo agents list -o json | jq -r '.data[0].agentId')" --scope invoices:read`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		flags := cmd.Flags()
		presetKey, _ := flags.GetString("preset")
		preset := idpPreset{key: idpPresetCustom}
		if presetKey != "" {
			var ok bool
			if preset, ok = findIdpPreset(presetKey); !ok {
				return fmt.Errorf("--preset %q is not known. The presets are: %s", presetKey, idpPresetKeys())
			}
		}
		issuer, _ := flags.GetString("issuer")
		issuer = strings.TrimSpace(issuer)
		if issuer == "" {
			return fmt.Errorf("--issuer is required: the \"iss\" value of a token of your identity provider, exactly as the token carries it")
		}
		if idpPlaceholderRe.MatchString(issuer) {
			return fmt.Errorf("--issuer still holds the placeholder %s. Replace it with the value of your identity provider", idpPlaceholderRe.FindString(issuer))
		}

		body := map[string]interface{}{"issuer": issuer}
		if err := idpCommonFields(cmd, body); err != nil {
			return err
		}
		if _, ok := body["name"]; !ok {
			if preset.key == idpPresetCustom {
				return fmt.Errorf("--name is required without a preset: a name for your own lists and the audit log")
			}
			body["name"] = preset.label
		}
		if list, _ := body["audiences"].([]string); len(list) == 0 {
			return fmt.Errorf("give --audience at least once: the \"aud\" value of the tokens that your agents will exchange")
		}
		if list, _ := body["scopes"].([]string); len(list) == 0 {
			return fmt.Errorf("give --scope at least once, in the form resource:action: the scopes that a token for such a user may carry at most")
		}

		jwks, jwksURI, given, err := idpKeysFromFlags(cmd)
		if err != nil {
			return err
		}
		presetURI := ""
		if !given {
			uri, ok := idpPresetJwksURI(preset, issuer)
			switch {
			case ok:
				jwksURI, presetURI = uri, uri
			case preset.key == idpPresetCustom:
				return fmt.Errorf("say where the keys come from: --jwks-uri, --jwks-file or --keys-from-metadata")
			case preset.jwksURI == "":
				return fmt.Errorf("the preset %s has no address for the keys. Give --jwks-uri, --jwks-file or --keys-from-metadata", preset.key)
			default:
				return fmt.Errorf("the issuer does not have the form that %s uses: %s\n  Copy the \"iss\" value of one of your tokens. If your issuer has another form, give --jwks-uri, --jwks-file or --keys-from-metadata", preset.label, preset.issuer)
			}
		}
		if jwks != nil {
			body["jwks"] = jwks
		}
		if jwksURI != nil {
			body["jwksUri"] = jwksURI
		}
		if disabled, _ := flags.GetBool("disabled"); disabled {
			body["enabled"] = false
		}

		c, err := getClient()
		if err != nil {
			return err
		}
		resp, err := c.Post("/external-user-issuers", body)
		if err != nil {
			return idpRefusalWithKeys(c, err, "Nothing was registered.", presetURI)
		}
		p := getPrinter()
		if !p.IsTable() {
			p.PrintResult(resp)
			return nil
		}
		row, err := dataObject(resp)
		if err != nil {
			return err
		}
		p.PrintSuccess(fmt.Sprintf("Identity provider %s registered: %s", cell(row, "id"), idpShown(row, "name")))
		idpPrintWritten(row)
		if row["enabled"] == false {
			p.PrintNote("The registration is switched off. Switch it on: lumo agents identity-providers update " + cell(row, "id") + " --enable")
		}
		if agents, _ := row["agentIds"].([]interface{}); len(agents) == 0 {
			p.PrintNote("No agent is on the list, so no agent can exchange a token yet. Add one with 'lumo agents identity-providers update " + cell(row, "id") + " --add-agent' and the id of the agent.")
		}
		if preset.key != idpPresetCustom {
			p.PrintNote("About " + preset.label + " tokens:")
			for _, note := range preset.notes {
				p.PrintNote("  - " + note)
			}
		}
		return nil
	},
}

// idpAgentsChange applies --add-agent and --remove-agent to the stored list.
func idpAgentsChange(c *client.Client, id string, add, remove []string) ([]string, error) {
	resp, err := c.Get(fmt.Sprintf("/external-user-issuers/%s", pathID(id)), nil)
	if err != nil {
		return nil, err
	}
	row, err := dataObject(resp)
	if err != nil {
		return nil, err
	}
	stored, _ := row["agentIds"].([]interface{})
	drop := map[string]bool{}
	for _, a := range remove {
		drop[a] = true
	}
	current := []string{}
	for _, item := range stored {
		if s, ok := item.(string); ok {
			current = append(current, s)
		}
	}
	for _, a := range remove {
		found := false
		for _, s := range current {
			if s == a {
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("agent %s is not on the list of identity provider %s. Nothing was changed", a, id)
		}
	}
	list := []string{}
	for _, s := range current {
		if !drop[s] {
			list = append(list, s)
		}
	}
	return cleanList(append(list, add...)), nil
}

var agentsIdpUpdateCmd = &cobra.Command{
	Use:     "update <id>",
	Aliases: []string{"set"},
	Short:   "Change a registered identity provider",
	Long: `Change a registration. Only what you name is changed. The issuer cannot be
changed: remove the registration and add a new one.

A list flag replaces the whole list: --audience, --authorized-party,
--required-claim, --agent and --scope. Name every value that stays.
--add-agent and --remove-agent change the list of agents by one agent and
keep the others.

Some changes end the tokens that agents hold for the users of this provider:
a change of the keys, the audiences, the authorized parties, the required
claims or the scopes, and --disable. Taking an agent off the list ends the
tokens of that agent. The command prints how many tokens were ended. The
agents get new tokens with their next exchange.

--enable asks the plan of the organization. No other change does.

` + idpFreshSignInNote,
	Example: `  lumo agents identity-providers update "$(lumo agents identity-providers list -o json | jq -r '.data[0].id')" --add-agent "$(lumo agents list -o json | jq -r '.data[0].agentId')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id, err := idpID(args[0])
		if err != nil {
			return err
		}
		flags := cmd.Flags()
		body := map[string]interface{}{}
		if err := idpCommonFields(cmd, body); err != nil {
			return err
		}
		for field, flag := range map[string]string{"audiences": "--audience", "scopes": "--scope"} {
			if list, sent := body[field].([]string); sent && len(list) == 0 {
				return fmt.Errorf("%s needs at least one value: a registration without one accepts no token", flag)
			}
		}
		for flag, field := range map[string]string{"clear-authorized-parties": "authorizedParties", "clear-required-claims": "requiredClaims", "no-agents": "agentIds"} {
			if on, _ := flags.GetBool(flag); on {
				if _, both := body[field]; both {
					return fmt.Errorf("--%s and a new list for the same part do not go together", flag)
				}
				body[field] = []string{}
			}
		}
		jwks, jwksURI, given, err := idpKeysFromFlags(cmd)
		if err != nil {
			return err
		}
		if given {
			// Both members always go out, so that the new source replaces
			// the stored one whatever it was.
			body["jwks"] = jwks
			body["jwksUri"] = jwksURI
		}
		enable, _ := flags.GetBool("enable")
		disable, _ := flags.GetBool("disable")
		switch {
		case enable && disable:
			return fmt.Errorf("--enable and --disable do not go together")
		case enable:
			body["enabled"] = true
		case disable:
			body["enabled"] = false
		}
		add, _ := flags.GetStringSlice("add-agent")
		remove, _ := flags.GetStringSlice("remove-agent")
		add, remove = cleanList(add), cleanList(remove)
		if len(add)+len(remove) > 0 {
			if _, both := body["agentIds"]; both {
				return fmt.Errorf("--add-agent and --remove-agent change the stored list; --agent and --no-agents replace it. Use one way")
			}
		} else if len(body) == 0 {
			return fmt.Errorf("nothing to change: name at least one flag. See 'lumo agents identity-providers update --help'")
		}

		c, err := getClient()
		if err != nil {
			return err
		}
		if len(add)+len(remove) > 0 {
			list, err := idpAgentsChange(c, id, add, remove)
			if err != nil {
				return err
			}
			body["agentIds"] = list
		}
		resp, err := c.Patch(fmt.Sprintf("/external-user-issuers/%s", pathID(id)), body)
		if err != nil {
			return idpRefusal(c, err, "Nothing was changed.")
		}
		p := getPrinter()
		if !p.IsTable() {
			p.PrintResult(resp)
			return nil
		}
		var answer struct {
			Data          map[string]interface{} `json:"data"`
			Changed       []string               `json:"changed"`
			RevokedTokens int                    `json:"revokedTokens"`
		}
		if err := json.Unmarshal(resp, &answer); err != nil {
			return fmt.Errorf("unexpected answer: %w", err)
		}
		if len(answer.Changed) == 0 {
			p.PrintSuccess(fmt.Sprintf("Identity provider %s already has these values. Nothing was changed", id))
			return nil
		}
		sort.Strings(answer.Changed)
		p.PrintSuccess(fmt.Sprintf("Identity provider %s changed: %s", id, strings.ReplaceAll(strings.Join(answer.Changed, ", "), "_", " ")))
		idpPrintWritten(answer.Data,
			[2]string{"Enabled", cell(answer.Data, "enabled")},
			[2]string{"Tokens ended", strconv.Itoa(answer.RevokedTokens)})
		return nil
	},
}

var agentsIdpRemoveCmd = &cobra.Command{
	Use:     "remove <id>",
	Aliases: []string{"rm", "delete"},
	Short:   "Remove a registered identity provider",
	Long: `Remove a registration. From then on the token endpoint refuses the tokens of
this identity provider, and the tokens that agents hold for its users are
ended.

The accounts of its users stay in the users list. No agent can get a token
for them, and they cannot sign in. A later registration of the same issuer
starts with new accounts. To stop the exchange and keep the registration and
its accounts, run 'lumo agents identity-providers update' with --disable.

The command asks for confirmation on a terminal and needs --yes in a script.

` + idpFreshSignInNote,
	Example: `  lumo agents identity-providers remove "$(lumo agents identity-providers list -o json | jq -r '.data[0].id')" --yes`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id, err := idpID(args[0])
		if err != nil {
			return err
		}
		yes, _ := cmd.Flags().GetBool("yes")
		if !yes && !isInteractive() {
			return fmt.Errorf("refusing to remove identity provider %s without confirmation; re-run with --yes", id)
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		if !yes {
			// The question names the registration, so that a wrong id is
			// noticed before anything is gone.
			resp, err := c.Get(fmt.Sprintf("/external-user-issuers/%s", pathID(id)), nil)
			if err != nil {
				return err
			}
			row, err := dataObject(resp)
			if err != nil {
				return err
			}
			users := idpCount(row, "users")
			fmt.Fprintf(os.Stderr, "Identity provider %s: %s (%s)\n", id, idpShown(row, "name"), idpShown(row, "issuer"))
			fmt.Fprintf(os.Stderr, "Agents get no more tokens for its users, and the tokens that they hold are ended.\n")
			if users > 0 {
				fmt.Fprintf(os.Stderr, "Its %d %s in the users list. A later registration of this issuer starts with new accounts.\n", users, plural(users, "account stays", "accounts stay"))
			} else {
				fmt.Fprintln(os.Stderr, "It has created no account.")
			}
			if !isYes(promptString("Remove it? [y/N]: ")) {
				fmt.Fprintln(os.Stderr, "Aborted. Nothing was removed.")
				return nil
			}
		}
		resp, err := c.Delete(fmt.Sprintf("/external-user-issuers/%s", pathID(id)))
		if err != nil {
			return err
		}
		p := getPrinter()
		if !p.IsTable() {
			p.PrintResult(resp)
			return nil
		}
		var answer struct {
			RevokedTokens int `json:"revokedTokens"`
			AccountsKept  int `json:"accountsKept"`
		}
		if err := json.Unmarshal(resp, &answer); err != nil {
			return fmt.Errorf("unexpected answer: %w", err)
		}
		p.PrintSuccess(fmt.Sprintf("Identity provider %s removed", id))
		fmt.Printf("  %-14s %d\n", "Tokens ended:", answer.RevokedTokens)
		fmt.Printf("  %-14s %d\n", "Accounts kept:", answer.AccountsKept)
		return nil
	},
}

func init() {
	for _, c := range []*cobra.Command{agentsIdpAddCmd, agentsIdpUpdateCmd} {
		f := c.Flags()
		f.String("name", "", "Name for your own lists and the audit log, at most 100 characters")
		f.String("jwks-uri", "", "https address of the JSON Web Key Set of the identity provider")
		f.String("jwks-file", "", "File with the public keys as a JSON Web Key Set ('-' reads stdin); the keys are stored in the registration")
		f.Bool("keys-from-metadata", false, "Read the address of the keys from the metadata that the issuer publishes; the metadata must name the same issuer")
		f.StringArray("audience", nil, "Accepted \"aud\" value, an exact string; repeat the flag for more")
		f.StringArray("authorized-party", nil, "Accepted \"azp\" value; repeat the flag for more. With a list, a token must carry one of them")
		f.StringArray("required-claim", nil, "claim=value that a token must carry, at most 5; repeat the flag for more")
		f.StringSlice("agent", nil, "Agent id (agt_…) that may exchange a token of this provider; repeat the flag or separate ids with commas")
		f.StringSlice("scope", nil, "Scope in the form resource:action that a token for such a user may carry at most; repeat the flag or separate scopes with commas")
		f.Int("max-token-age", 0, "Seconds after its \"iat\" that a token is still accepted: 60 to 3600 (default 600)")
		f.Int("token-lifetime", 0, "Longest lifetime in seconds of a token that an agent gets: 60 to 3600 (default 900)")
		f.Int("max-users", 0, "Most accounts that this registration may create: 1 to 100000 (default 1000)")
		f.String("display-claim", "", "Claim that is kept as text beside the user: email, name, preferred_username or none (default none). It is never used to find an account")
	}
	agentsIdpAddCmd.Flags().String("preset", "", "Your identity provider: "+idpPresetKeys())
	agentsIdpAddCmd.Flags().String("issuer", "", "The \"iss\" value of the tokens, exactly as a token carries it (required)")
	agentsIdpAddCmd.Flags().Bool("disabled", false, "Register the identity provider switched off")

	u := agentsIdpUpdateCmd.Flags()
	u.StringSlice("add-agent", nil, "Agent id to put on the list; the other agents stay")
	u.StringSlice("remove-agent", nil, "Agent id to take off the list; the tokens of that agent for these users are ended")
	u.Bool("no-agents", false, "Empty the list of agents: no agent can exchange a token")
	u.Bool("clear-authorized-parties", false, "Remove every authorized party: the \"azp\" claim is not checked")
	u.Bool("clear-required-claims", false, "Remove every required claim")
	u.Bool("enable", false, "Switch the registration on")
	u.Bool("disable", false, "Switch the registration off: every token of this provider is refused and the tokens that agents hold are ended")

	addYesFlag(agentsIdpRemoveCmd, "Remove the identity provider")

	agentsIdpCmd.AddCommand(agentsIdpListCmd, agentsIdpShowCmd, agentsIdpAddCmd, agentsIdpUpdateCmd, agentsIdpRemoveCmd)
	agentsCmd.AddCommand(agentsIdpCmd)
}
