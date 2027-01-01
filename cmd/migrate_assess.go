package cmd

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"
)

// `lumo migrate assess` reads a user export of another identity provider
// and reports what it holds. It sends no request and writes no file, and
// the report holds counts only: no name, no email address and no identifier
// of a person.
//
// The file formats were checked against the vendors' own pages on
// 2027-01-01:
//
// Auth0: the bulk user export job (POST /api/v2/jobs/users-exports) writes
// JSON as one user per line, with the fields that the job names. The fields
// are those of the user profile: user_id, email, email_verified, blocked,
// identities (provider, connection, isSocial), multifactor, app_metadata,
// user_metadata.
// https://auth0.com/docs/manage-users/user-migration/bulk-user-exports
// https://auth0.com/docs/manage-users/user-accounts/user-profiles/user-profile-structure
//
// Clerk: three exports.
//   - The Dashboard's CSV (Settings, User exports). Its columns are the ones
//     that Clerk's own CLI reads: github.com/clerk/cli,
//     packages/cli-core/src/commands/migrate/sources/clerk.ts.
//   - export.json of `clerk migrate export clerk`: {"clerkMigrate": 1,
//     "source": "clerk", "users": [...]} with the same names
//     (export/clerk.ts and lib/export-file.ts of the same repository).
//   - The answer of the Backend API's GET /v1/users: User objects as in
//     github.com/clerk/openapi-specs, bapi/2026-11-18.yml.
//
// https://clerk.com/docs/guides/development/migrating/export-from-clerk

var migrateAssessCmd = &cobra.Command{
	Use:   "assess",
	Short: "Report what a user export of Auth0 or Clerk holds, without an account",
	Long: `Reads a user export of Auth0 or Clerk and reports what it holds. The command
sends no request and writes no file. It needs no LumoAuth account and no
'lumo login'. The report holds counts only: it prints no name, no email
address and no identifier of a person.

The report says:
  - how many users the file holds, and how many have a verified email address;
  - how they sign in, as far as the file says: with a password, a social
    provider, an enterprise connection, or without a password;
  - which roles and organizations the file holds;
  - what can be moved to LumoAuth and what cannot;
  - the two ways forward. Keep your identity provider and let LumoAuth
    control what agents may do for those users: the feature
    "Users from your identity provider", which you set up with
    'lumo agents identity-providers add'. Or move the users with
    'lumo migrate'.

Which file to pass:

  --from auth0   The JSON file of a bulk user export: the Management API job
                 POST /api/v2/jobs/users-exports with "format": "json". The
                 file holds one user per line. A JSON array is read too, and
                 so is the .gz file as Auth0 delivers it. Export the field
                 "identities" to see how users sign in. The CSV format is not
                 read, because its column titles are chosen in the export.

  --from clerk   One of these three files. The command tells them apart.
                 1. The CSV of the Dashboard: Settings, User exports, Export
                    users. It says who has a password, and nothing about
                    social or enterprise sign-in.
                 2. export.json of 'clerk migrate export clerk'. It holds no
                    sign-in method.
                 3. The answer of the Backend API's GET /v1/users, saved as
                    a JSON array (all pages in one array, or one user per
                    line). Only this file says how users sign in, and it
                    holds their organizations and roles.`,
	Example: `  lumo migrate assess --from auth0 --file users.json
  lumo migrate assess --from clerk --file users.csv
  lumo migrate assess --from clerk --file clerk-users.json --output json`,
	Args: cobra.NoArgs,
	RunE: runMigrateAssess,
}

var (
	migrateAssessFrom string
	migrateAssessFile string
)

func init() {
	migrateAssessCmd.Flags().StringVar(&migrateAssessFrom, "from", "", "Identity provider that wrote the file: auth0 or clerk (required)")
	migrateAssessCmd.Flags().StringVar(&migrateAssessFile, "file", "", "Path to the export file (required)")
	_ = migrateAssessCmd.MarkFlagRequired("from")
	_ = migrateAssessCmd.MarkFlagRequired("file")
	migrateCmd.AddCommand(migrateAssessCmd)
}

// ── the report ─────────────────────────────────────────────────────────

type assessCount struct {
	Name  string `json:"name"`
	Users int    `json:"users"`
}

type assessUsers struct {
	Total            int `json:"total"`
	WithEmail        int `json:"with_email"`
	WithoutEmail     int `json:"without_email"`
	EmailVerified    int `json:"email_verified"`
	EmailNotVerified int `json:"email_not_verified"`
	// RepeatedEmails counts the users whose address another user of the
	// file holds too. LumoAuth keeps one account for an address.
	RepeatedEmails int `json:"repeated_emails"`
	Blocked        int `json:"blocked"`
}

type assessSignIn struct {
	// Stated is false when the file does not say how users sign in.
	Stated bool `json:"stated"`
	// ReadFrom names the field or column that the answer comes from.
	ReadFrom string `json:"read_from,omitempty"`
	// The numbers count users. A user with two methods counts in both.
	Password          int           `json:"password"`
	SocialUsers       int           `json:"social"`
	Social            []assessCount `json:"social_providers"`
	EnterpriseUsers   int           `json:"enterprise"`
	Enterprise        []assessCount `json:"enterprise_connections"`
	PasswordlessUsers int           `json:"passwordless"`
	Passwordless      []assessCount `json:"passwordless_methods"`
	Passkey           int           `json:"passkey"`
	Web3Wallet        int           `json:"web3_wallet"`
	SeveralWays       int           `json:"more_than_one_method"`
	NotStated         int           `json:"not_stated"`
	// Limits says what the file cannot tell.
	Limits []string `json:"limits,omitempty"`
}

type assessSecondFactor struct {
	Stated  bool          `json:"stated"`
	Users   int           `json:"users"`
	Methods []assessCount `json:"methods"`
}

type assessNamed struct {
	Stated   bool          `json:"stated"`
	ReadFrom string        `json:"read_from,omitempty"`
	Items    []assessCount `json:"items"`
	Users    int           `json:"users"`
}

type assessHashes struct {
	InFile     int           `json:"in_file"`
	Algorithms []assessCount `json:"algorithms"`
	Importable bool          `json:"importable"`
}

type assessWay struct {
	ID    string   `json:"id"`
	Title string   `json:"title"`
	Text  string   `json:"text"`
	Steps []string `json:"steps"`
}

type migrateAssessment struct {
	Source         string             `json:"source"`
	File           string             `json:"file"`
	Format         string             `json:"format"`
	Users          assessUsers        `json:"users"`
	SignIn         assessSignIn       `json:"sign_in"`
	SecondFactor   assessSecondFactor `json:"second_factor"`
	Roles          assessNamed        `json:"roles"`
	Organizations  assessNamed        `json:"organizations"`
	MetadataKeys   []assessCount      `json:"metadata_keys"`
	PasswordHashes assessHashes       `json:"password_hashes"`
	CanMove        []string           `json:"can_move"`
	CannotMove     []string           `json:"cannot_move"`
	WaysForward    []assessWay        `json:"ways_forward"`
}

// ── one user, as far as any of the files describes one ─────────────────

const (
	wayPassword     = "password"
	waySocial       = "social"
	wayEnterprise   = "enterprise"
	wayPasswordless = "passwordless"
	wayPasskey      = "passkey"
	wayWeb3         = "web3"
)

type signInWay struct{ kind, name string }

type assessedUser struct {
	email         string
	verified      bool
	blocked       bool
	ways          []signInWay
	waysStated    bool
	factors       []string
	factorsStated bool
	hashed        bool
	hasher        string
	roles         []string
	rolesStated   bool
	orgs          []string
	orgsStated    bool
	metadataKeys  []string
}

// assessedFile is what a parser returns.
type assessedFile struct {
	format string
	users  []assessedUser
	// readFrom names where the sign-in methods, roles and organizations
	// were read, for the report.
	signInFrom string
	rolesFrom  string
	orgsFrom   string
	limits     []string
}

func runMigrateAssess(cmd *cobra.Command, args []string) error {
	from := strings.ToLower(strings.TrimSpace(migrateAssessFrom))
	if from != "auth0" && from != "clerk" {
		return fmt.Errorf("--from must be auth0 or clerk, got %q", migrateAssessFrom)
	}
	report, err := assessExport(from, migrateAssessFile)
	if err != nil {
		return err
	}
	p := getPrinter()
	if !p.IsTable() {
		p.PrintResult(report)
		return nil
	}
	printAssessment(os.Stdout, report)
	return nil
}

// assessExport reads the file and builds the report. It is the whole
// command: it opens one file for reading and does nothing else.
func assessExport(from, file string) (*migrateAssessment, error) {
	raw, err := readIdentityExport(file)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", file, err)
	}
	var parsed *assessedFile
	if from == "auth0" {
		parsed, err = parseAuth0Export(raw)
	} else {
		parsed, err = parseClerkExport(raw)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return buildAssessment(from, filepath.Base(file), parsed), nil
}

// readIdentityExport returns the text of the file. Auth0 delivers its export
// compressed, so a gzip file is read as its content.
func readIdentityExport(file string) ([]byte, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	if len(raw) > 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		if raw, err = io.ReadAll(zr); err != nil {
			return nil, err
		}
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("the file is empty")
	}
	return raw, nil
}

type jsonRow = map[string]interface{}

// looksLikeJSON tells a JSON file from a CSV by its first character.
func looksLikeJSON(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')
}

// parseJSONRows reads an array of objects, an object that wraps one under
// one of the given names, or one object per line. It returns the wrapping
// object too, when there is one.
func parseJSONRows(raw []byte, wrappers ...string) ([]jsonRow, jsonRow, error) {
	var whole interface{}
	if err := json.Unmarshal(raw, &whole); err == nil {
		switch v := whole.(type) {
		case []interface{}:
			rows, err := objectRows(v)
			return rows, nil, err
		case map[string]interface{}:
			for _, name := range wrappers {
				if list, ok := v[name].([]interface{}); ok {
					rows, err := objectRows(list)
					return rows, v, err
				}
			}
			return []jsonRow{v}, nil, nil
		}
		return nil, nil, errors.New("the file is JSON, but it holds no list of users")
	}
	var rows []jsonRow
	for n, line := range bytes.Split(raw, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var row jsonRow
		if err := json.Unmarshal(line, &row); err != nil {
			return nil, nil, fmt.Errorf("line %d is not a JSON object: the file must hold a JSON array, or one user per line", n+1)
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil, nil, errors.New("the file holds no user")
	}
	return rows, nil, nil
}

func objectRows(list []interface{}) ([]jsonRow, error) {
	rows := make([]jsonRow, 0, len(list))
	for i, item := range list {
		row, ok := item.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("entry %d of the list is not a JSON object", i+1)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func rowString(row jsonRow, key string) string {
	s, _ := row[key].(string)
	return strings.TrimSpace(s)
}

// rowBool reads a boolean. An export that went through CSV holds "true".
func rowBool(row jsonRow, key string) bool {
	switch v := row[key].(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(strings.TrimSpace(v), "true")
	}
	return false
}

func rowList(row jsonRow, key string) []interface{} {
	list, _ := row[key].([]interface{})
	return list
}

func rowObject(row jsonRow, key string) jsonRow {
	obj, _ := row[key].(map[string]interface{})
	return obj
}

func hasAnyKey(row jsonRow, keys ...string) bool {
	for _, k := range keys {
		if _, ok := row[k]; ok {
			return true
		}
	}
	return false
}

func stringItems(list []interface{}) []string {
	var out []string
	for _, item := range list {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func metadataKeys(prefix string, obj jsonRow) []string {
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, prefix+"."+k)
	}
	return keys
}

// ── Auth0 ──────────────────────────────────────────────────────────────

// auth0EnterpriseStrategies are the connection strategies of Auth0 that sign
// a user in through a company's own directory. They are used only when a
// row has no identities and the provider is read from the prefix of
// user_id, where isSocial is not given.
var auth0EnterpriseStrategies = map[string]bool{
	"ad": true, "adfs": true, "auth0-adldap": true, "google-apps": true, "ip": true, "office365": true,
	"oidc": true, "okta": true, "pingfederate": true, "samlp": true, "sharepoint": true, "waad": true,
}

// auth0Way classifies one identity of an Auth0 user. The provider "auth0"
// is a database connection, where the user has a password. "email" and
// "sms" are the passwordless connections.
func auth0Way(provider, connection string, isSocial, socialStated bool) signInWay {
	switch {
	case provider == "auth0":
		return signInWay{wayPassword, connection}
	case provider == "email" || provider == "sms":
		return signInWay{wayPasswordless, provider}
	case socialStated && isSocial:
		return signInWay{waySocial, provider}
	case socialStated, auth0EnterpriseStrategies[provider]:
		name := provider
		if connection != "" && connection != provider {
			name = connection + " (" + provider + ")"
		}
		return signInWay{wayEnterprise, name}
	}
	return signInWay{waySocial, provider}
}

func parseAuth0Export(raw []byte) (*assessedFile, error) {
	if !looksLikeJSON(raw) {
		return nil, errors.New(`this is not a JSON file. 'lumo migrate assess --from auth0' reads the JSON format of a bulk user export ("format": "json", one user per line). Run the export again in JSON format, with the field "identities"`)
	}
	rows, _, err := parseJSONRows(raw, "users")
	if err != nil {
		return nil, err
	}
	first := rows[0]
	if hasAnyKey(first, "email_addresses", "primary_email_address", "primary_email_address_id", "clerkMigrate") && !hasAnyKey(first, "user_id", "identities") {
		return nil, errors.New("this looks like an export of Clerk. Pass --from clerk")
	}
	known := false
	for _, row := range rows {
		known = known || hasAnyKey(row, "user_id", "email", "identities", "email_verified", "app_metadata", "user_metadata")
	}
	if !known {
		return nil, errors.New("no row holds a field of an Auth0 user (user_id, email, identities). Pass the JSON file of a bulk user export")
	}

	out := &assessedFile{format: "Auth0 bulk user export, JSON"}
	fromIdentities, fromUserID := false, false
	for _, row := range rows {
		u := assessedUser{
			email:    strings.ToLower(rowString(row, "email")),
			verified: rowBool(row, "email_verified"),
			blocked:  rowBool(row, "blocked"),
		}
		if identities := rowList(row, "identities"); len(identities) > 0 {
			for _, item := range identities {
				identity, ok := item.(map[string]interface{})
				if !ok {
					continue
				}
				provider := rowString(identity, "provider")
				if provider == "" {
					continue
				}
				_, socialStated := identity["isSocial"]
				u.ways = append(u.ways, auth0Way(provider, rowString(identity, "connection"), rowBool(identity, "isSocial"), socialStated))
			}
			if len(u.ways) > 0 {
				u.waysStated, fromIdentities = true, true
			}
		}
		if !u.waysStated {
			// user_id is "<provider>|<id at the provider>".
			if provider, _, found := strings.Cut(rowString(row, "user_id"), "|"); found && provider != "" {
				u.ways = append(u.ways, auth0Way(provider, "", false, false))
				u.waysStated, fromUserID = true, true
			}
		}
		if _, ok := row["multifactor"]; ok {
			u.factorsStated = true
			u.factors = stringItems(rowList(row, "multifactor"))
		}
		for _, key := range []string{"passwordHash", "password_hash"} {
			if rowString(row, key) != "" {
				u.hashed = true
			}
		}
		if custom := rowObject(row, "custom_password_hash"); custom != nil {
			u.hashed = true
			u.hasher = rowString(custom, "algorithm")
		}
		app := rowObject(row, "app_metadata")
		u.metadataKeys = append(metadataKeys("app_metadata", app), metadataKeys("user_metadata", rowObject(row, "user_metadata"))...)
		// Auth0 keeps roles outside the user profile. Teams often copy them
		// into app_metadata; the report says where it read them.
		if roles, ok := app["roles"].([]interface{}); ok {
			u.rolesStated, u.roles = true, stringItems(roles)
			out.rolesFrom = "app_metadata.roles"
		} else if authz := rowObject(app, "authorization"); authz != nil {
			if roles, ok := authz["roles"].([]interface{}); ok {
				u.rolesStated, u.roles = true, stringItems(roles)
				out.rolesFrom = "app_metadata.authorization.roles"
			}
		}
		out.users = append(out.users, u)
	}
	switch {
	case fromIdentities && fromUserID:
		out.signInFrom = "the field identities, and the prefix of user_id where a row has no identities"
	case fromIdentities:
		out.signInFrom = "the field identities"
	case fromUserID:
		out.signInFrom = "the prefix of user_id"
		out.limits = append(out.limits, `The rows have no field "identities", so a user with several linked sign-in methods counts with the first one only. Export "identities" for the full answer.`)
	default:
		out.limits = append(out.limits, `The rows have neither "identities" nor "user_id". Run the export again with the field "identities" (JSON format).`)
	}
	return out, nil
}

// ── Clerk ──────────────────────────────────────────────────────────────

func parseClerkExport(raw []byte) (*assessedFile, error) {
	if !looksLikeJSON(raw) {
		return parseClerkCSV(raw)
	}
	rows, wrapper, err := parseJSONRows(raw, "users", "data")
	if err != nil {
		return nil, err
	}
	if wrapper != nil {
		if source, ok := wrapper["source"].(string); ok && source != "clerk" {
			return nil, fmt.Errorf("the Clerk CLI wrote this file from %q, not from Clerk. 'lumo migrate assess' reads exports of Clerk and of Auth0", source)
		}
	}
	if len(rows) == 0 {
		return nil, errors.New("the file holds no user")
	}
	first := rows[0]
	switch {
	case hasAnyKey(first, "email_addresses", "primary_email_address_id", "password_enabled", "external_accounts") || rowString(first, "object") == "user":
		return parseClerkAPIUsers(rows), nil
	case hasAnyKey(first, "primary_email_address", "verified_email_addresses", "unverified_email_addresses", "primary_phone_number", "verified_phone_numbers") || (wrapper != nil && hasAnyKey(first, "id")):
		return parseClerkCLIExport(rows), nil
	case hasAnyKey(first, "user_id", "identities"):
		return nil, errors.New("this looks like an export of Auth0. Pass --from auth0")
	}
	return nil, errors.New("no row holds a field of a Clerk user. Pass the Dashboard's CSV, export.json of 'clerk migrate export clerk', or the answer of GET /v1/users as a JSON array")
}

// clerkCell removes the TAB that the Dashboard puts before a value that a
// spreadsheet could run as a formula.
func clerkCell(value string) string {
	return strings.TrimSpace(strings.TrimPrefix(value, "\t"))
}

// clerkList reads a cell with several values: separated by commas, or a
// JSON array.
func clerkList(value string) []string {
	value = clerkCell(value)
	if value == "" {
		return nil
	}
	if strings.HasPrefix(value, "[") {
		var list []string
		if json.Unmarshal([]byte(value), &list) == nil {
			return list
		}
	}
	var out []string
	for _, part := range strings.Split(value, ",") {
		if part = clerkCell(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func parseClerkCSV(raw []byte) (*assessedFile, error) {
	reader := csv.NewReader(bytes.NewReader(raw))
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true
	records, err := reader.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("the file is neither JSON nor a CSV that can be read: %v", err)
	}
	if len(records) < 1 {
		return nil, errors.New("the file is empty")
	}
	column := map[string]int{}
	for i, name := range records[0] {
		column[strings.ToLower(strings.TrimSpace(name))] = i
	}
	if _, ok := column["id"]; !ok || !(hasColumn(column, "primary_email_address") || hasColumn(column, "verified_email_addresses") || hasColumn(column, "password_digest")) {
		return nil, errors.New("the CSV has not the columns of a Clerk Dashboard export (id, primary_email_address, verified_email_addresses, password_digest). Pass the file from Settings, User exports, Export users")
	}
	cell := func(record []string, name string) string {
		if i, ok := column[name]; ok && i < len(record) {
			return clerkCell(record[i])
		}
		return ""
	}
	out := &assessedFile{format: "Clerk Dashboard user export, CSV"}
	_, passwords := column["password_digest"]
	_, totp := column["totp_secret"]
	for _, record := range records[1:] {
		if len(record) == 0 || (len(record) == 1 && strings.TrimSpace(record[0]) == "") {
			continue
		}
		verified := clerkList(cell(record, "verified_email_addresses"))
		u := assessedUser{email: strings.ToLower(cell(record, "primary_email_address"))}
		// The primary address counts as verified when the column of verified
		// addresses lists it. A file without that column says it by the
		// column of unverified addresses.
		if u.email != "" {
			if hasColumn(column, "verified_email_addresses") {
				u.verified = containsFold(verified, u.email)
			} else {
				u.verified = !containsFold(clerkList(cell(record, "unverified_email_addresses")), u.email)
			}
		}
		if u.email == "" && len(verified) > 0 {
			u.email, u.verified = strings.ToLower(verified[0]), true
		}
		if u.email == "" {
			if unverified := clerkList(cell(record, "unverified_email_addresses")); len(unverified) > 0 {
				u.email = strings.ToLower(unverified[0])
			}
		}
		if passwords {
			u.waysStated = true
			if cell(record, "password_digest") != "" {
				u.ways = append(u.ways, signInWay{wayPassword, ""})
				u.hashed, u.hasher = true, cell(record, "password_hasher")
			}
		}
		if totp {
			u.factorsStated = true
			if cell(record, "totp_secret") != "" {
				u.factors = append(u.factors, "totp")
			}
		}
		out.users = append(out.users, u)
	}
	if len(out.users) == 0 {
		return nil, errors.New("the CSV holds a header and no user")
	}
	if passwords {
		out.signInFrom = "the column password_digest"
	}
	out.limits = append(out.limits,
		"The Dashboard's CSV says who has a password. It does not say who signs in with a social provider, an enterprise connection, a passkey or a code by email.",
		"For the full answer, save the answer of the Backend API's GET /v1/users as a JSON array and assess that file.")
	return out, nil
}

func containsFold(list []string, value string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), value) {
			return true
		}
	}
	return false
}

func hasColumn(column map[string]int, name string) bool {
	_, ok := column[name]
	return ok
}

// parseClerkCLIExport reads the users of `clerk migrate export clerk`. The
// file carries no password, no linked provider and no organization.
func parseClerkCLIExport(rows []jsonRow) *assessedFile {
	out := &assessedFile{format: "Clerk CLI export (clerk migrate export clerk), JSON"}
	for _, row := range rows {
		u := assessedUser{email: strings.ToLower(rowString(row, "primary_email_address")), blocked: rowBool(row, "banned")}
		// The Clerk CLI writes primary_email_address only for a verified
		// address (splitIdentifiers in export/clerk.ts).
		u.verified = u.email != ""
		if u.email == "" {
			if verified := stringItems(rowList(row, "verified_email_addresses")); len(verified) > 0 {
				u.email, u.verified = strings.ToLower(verified[0]), true
			} else if unverified := stringItems(rowList(row, "unverified_email_addresses")); len(unverified) > 0 {
				u.email = strings.ToLower(unverified[0])
			}
		}
		if digest := rowString(row, "password_digest"); digest != "" {
			u.hashed, u.hasher = true, rowString(row, "password_hasher")
			u.ways, u.waysStated = append(u.ways, signInWay{wayPassword, ""}), true
		}
		for _, name := range []string{"public_metadata", "private_metadata", "unsafe_metadata"} {
			u.metadataKeys = append(u.metadataKeys, metadataKeys(name, rowObject(row, name))...)
		}
		out.users = append(out.users, u)
	}
	out.limits = append(out.limits,
		"This file does not say how users sign in: the Clerk CLI exports no password, no linked provider and no passkey.",
		"For the full answer, save the answer of the Backend API's GET /v1/users as a JSON array and assess that file.")
	return out
}

// parseClerkAPIUsers reads User objects of the Backend API.
func parseClerkAPIUsers(rows []jsonRow) *assessedFile {
	out := &assessedFile{
		format:     "Clerk Backend API users (GET /v1/users), JSON",
		signInFrom: "the fields password_enabled, external_accounts, enterprise_accounts, saml_accounts, passkeys and web3_wallets",
	}
	for _, row := range rows {
		u := assessedUser{blocked: rowBool(row, "banned") || rowBool(row, "locked"), waysStated: true}
		primary := rowString(row, "primary_email_address_id")
		for i, item := range rowList(row, "email_addresses") {
			address, ok := item.(map[string]interface{})
			if !ok {
				continue
			}
			if rowString(address, "id") == primary || (primary == "" && i == 0) {
				u.email = strings.ToLower(rowString(address, "email_address"))
				u.verified = rowString(rowObject(address, "verification"), "status") == "verified"
			}
		}
		if rowBool(row, "password_enabled") {
			u.ways = append(u.ways, signInWay{wayPassword, ""})
		}
		for _, item := range rowList(row, "external_accounts") {
			if account, ok := item.(map[string]interface{}); ok {
				if provider := rowString(account, "provider"); provider != "" {
					u.ways = append(u.ways, signInWay{waySocial, provider})
				}
			}
		}
		enterprise := map[string]bool{}
		for _, field := range []string{"enterprise_accounts", "saml_accounts"} {
			for _, item := range rowList(row, field) {
				account, ok := item.(map[string]interface{})
				if !ok {
					continue
				}
				name := rowString(account, "provider")
				if protocol := rowString(account, "protocol"); protocol != "" && name != "" {
					name += " (" + protocol + ")"
				}
				if name == "" {
					name = "enterprise connection"
				}
				// The same account is listed under both fields.
				if id := rowString(account, "id"); id != "" {
					if enterprise[id] {
						continue
					}
					enterprise[id] = true
				}
				u.ways = append(u.ways, signInWay{wayEnterprise, name})
			}
		}
		if len(rowList(row, "passkeys")) > 0 {
			u.ways = append(u.ways, signInWay{wayPasskey, ""})
		}
		if len(rowList(row, "web3_wallets")) > 0 {
			u.ways = append(u.ways, signInWay{wayWeb3, ""})
		}
		if hasAnyKey(row, "two_factor_enabled", "totp_enabled", "backup_code_enabled") {
			u.factorsStated = true
			if rowBool(row, "totp_enabled") {
				u.factors = append(u.factors, "totp")
			}
			if rowBool(row, "backup_code_enabled") {
				u.factors = append(u.factors, "backup codes")
			}
			if rowBool(row, "two_factor_enabled") && len(u.factors) == 0 {
				u.factors = append(u.factors, "second factor")
			}
		}
		if _, ok := row["organization_memberships"]; ok {
			u.orgsStated, u.rolesStated = true, true
			for _, item := range rowList(row, "organization_memberships") {
				membership, ok := item.(map[string]interface{})
				if !ok {
					continue
				}
				org := rowObject(membership, "organization")
				if name := firstNonEmpty(rowString(org, "slug"), rowString(org, "name"), rowString(org, "id")); name != "" {
					u.orgs = append(u.orgs, name)
				}
				if role := rowString(membership, "role"); role != "" {
					u.roles = append(u.roles, role)
				}
			}
			out.orgsFrom, out.rolesFrom = "organization_memberships", "organization_memberships[].role"
		}
		for _, name := range []string{"public_metadata", "private_metadata", "unsafe_metadata"} {
			u.metadataKeys = append(u.metadataKeys, metadataKeys(name, rowObject(row, name))...)
		}
		out.users = append(out.users, u)
	}
	out.limits = append(out.limits, "The file does not say how a user without a password, a linked provider, a passkey or a wallet signs in. Such users count as \"not stated\".")
	return out
}

// ── from users to the report ───────────────────────────────────────────

type tally map[string]int

func (t tally) sorted() []assessCount {
	out := make([]assessCount, 0, len(t))
	for name, users := range t {
		out = append(out, assessCount{Name: name, Users: users})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Users != out[j].Users {
			return out[i].Users > out[j].Users
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func buildAssessment(from, file string, parsed *assessedFile) *migrateAssessment {
	r := &migrateAssessment{Source: from, File: file, Format: parsed.format}
	r.Users.Total = len(parsed.users)
	seen := map[string]int{}
	for _, u := range parsed.users {
		if u.email != "" {
			seen[u.email]++
		}
	}
	social, enterprise, passwordless := tally{}, tally{}, tally{}
	factors, roles, orgs, metadata, hashers := tally{}, tally{}, tally{}, tally{}, tally{}
	for _, u := range parsed.users {
		switch {
		case u.email == "":
			r.Users.WithoutEmail++
		default:
			r.Users.WithEmail++
			if u.verified {
				r.Users.EmailVerified++
			} else {
				r.Users.EmailNotVerified++
			}
			if seen[u.email] > 1 {
				r.Users.RepeatedEmails++
			}
		}
		if u.blocked {
			r.Users.Blocked++
		}

		r.SignIn.Stated = r.SignIn.Stated || u.waysStated
		// A user counts once for a kind and once for a name, however many
		// identities of that kind the file lists.
		kinds, names := map[string]bool{}, map[string]bool{}
		for _, w := range u.ways {
			kinds[w.kind] = true
			if key := w.kind + "\x00" + w.name; !names[key] {
				names[key] = true
				switch w.kind {
				case waySocial:
					social[w.name]++
				case wayEnterprise:
					enterprise[w.name]++
				case wayPasswordless:
					passwordless[w.name]++
				}
			}
		}
		if kinds[wayPassword] {
			r.SignIn.Password++
		}
		if kinds[waySocial] {
			r.SignIn.SocialUsers++
		}
		if kinds[wayEnterprise] {
			r.SignIn.EnterpriseUsers++
		}
		if kinds[wayPasswordless] {
			r.SignIn.PasswordlessUsers++
		}
		if kinds[wayPasskey] {
			r.SignIn.Passkey++
		}
		if kinds[wayWeb3] {
			r.SignIn.Web3Wallet++
		}
		switch {
		case len(kinds) == 0:
			r.SignIn.NotStated++
		case len(names) > 1:
			r.SignIn.SeveralWays++
		}

		r.SecondFactor.Stated = r.SecondFactor.Stated || u.factorsStated
		if len(u.factors) > 0 {
			r.SecondFactor.Users++
		}
		for _, f := range uniqueStrings(u.factors) {
			factors[f]++
		}
		if u.hashed {
			r.PasswordHashes.InFile++
			hashers[firstNonEmpty(u.hasher, "not named")]++
		}
		r.Roles.Stated = r.Roles.Stated || u.rolesStated
		if len(u.roles) > 0 {
			r.Roles.Users++
		}
		for _, role := range uniqueStrings(u.roles) {
			roles[role]++
		}
		r.Organizations.Stated = r.Organizations.Stated || u.orgsStated
		if len(u.orgs) > 0 {
			r.Organizations.Users++
		}
		for _, org := range uniqueStrings(u.orgs) {
			orgs[org]++
		}
		for _, key := range uniqueStrings(u.metadataKeys) {
			metadata[key]++
		}
	}
	r.SignIn.ReadFrom, r.SignIn.Limits = parsed.signInFrom, parsed.limits
	r.SignIn.Social, r.SignIn.Enterprise, r.SignIn.Passwordless = social.sorted(), enterprise.sorted(), passwordless.sorted()
	r.SecondFactor.Methods = factors.sorted()
	r.Roles.Items, r.Roles.ReadFrom = roles.sorted(), parsed.rolesFrom
	r.Organizations.Items, r.Organizations.ReadFrom = orgs.sorted(), parsed.orgsFrom
	r.MetadataKeys = metadata.sorted()
	r.PasswordHashes.Algorithms = hashers.sorted()
	r.CanMove, r.CannotMove = movable(from, r)
	r.WaysForward = waysForward(from, file)
	return r
}

func uniqueStrings(list []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range list {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func providerName(from string) string {
	if from == "clerk" {
		return "Clerk"
	}
	return "Auth0"
}

// movable says what reaches LumoAuth when the users are moved, and what
// does not. The statements follow what the Admin API's user creation
// takes: it has no field for an existing password hash.
func movable(from string, r *migrateAssessment) (can, cannot []string) {
	can = []string{
		"Email address, and whether it is verified.",
		"Name, username and the blocked state.",
	}
	if from == "auth0" {
		can[1] = "Name, username, picture, locale and the blocked state."
		can = append(can, "The Auth0 user_id, user_metadata and app_metadata. 'lumo migrate auth0' stores them in the traits of the user, so your application can still find a user by the Auth0 id.")
	} else {
		can = append(can, "The Clerk user id and the metadata, when you send them as traits of the user.")
	}

	hashes := "Password hashes. LumoAuth has no import for an existing hash, so no password is moved."
	if r.PasswordHashes.InFile > 0 {
		hashes += fmt.Sprintf(" The file holds %d of them.", r.PasswordHashes.InFile)
	}
	hashes += " A moved user sets a new password with \"Forgot password?\", or signs in without a password (magic link, social login, single sign-on, passkey)."
	cannot = []string{
		hashes,
		"Second factors: authenticator apps, passkeys and recovery codes. Each person enrolls again in LumoAuth.",
		"The link between a user and a social or enterprise provider. Set up the same providers in LumoAuth before these users sign in.",
		"Sessions and refresh tokens. Each person signs in again.",
	}
	if r.Roles.Users > 0 || r.Organizations.Users > 0 {
		cannot = append(cannot, "Roles and organizations. 'lumo migrate' creates users only. Create the roles with 'lumo roles create' and assign them with 'lumo users roles'.")
	}
	if r.Users.WithoutEmail > 0 {
		cannot = append(cannot, fmt.Sprintf("%d %s without an email address. A LumoAuth account needs one.", r.Users.WithoutEmail, plural(r.Users.WithoutEmail, "user", "users")))
	}
	if r.Users.RepeatedEmails > 0 {
		cannot = append(cannot, fmt.Sprintf("%d %s share an email address with another user of the file. LumoAuth keeps one account for an address in an organization.", r.Users.RepeatedEmails, plural(r.Users.RepeatedEmails, "user", "users")))
	}
	return can, cannot
}

func waysForward(from, file string) []assessWay {
	name := providerName(from)
	keep := assessWay{
		ID:    "keep_identity_provider",
		Title: "Keep " + name + ", and let LumoAuth control what agents may do for these users",
		Text: "No user is moved and no password changes. People keep signing in with " + name + ". " +
			"LumoAuth accepts a token of " + name + " as proof of the user that an agent acts for. " +
			"The feature is called \"Users from your identity provider\", and it is part of every plan.",
		Steps: []string{
			"Register " + name + " under \"Users from your identity provider\": the issuer, its keys, at least one audience, the agents that may use it and the scopes that such a user may carry at most. In the portal, the page has the same name in the menu. With the CLI and an organization API key: lumo agents identity-providers add --preset " + from + " (see 'lumo agents identity-providers add --help').",
			"Switch on \"Act on behalf of users\" for each agent of the registration.",
			"Your agent authenticates as itself and exchanges the user's " + name + " token at the token endpoint of your organization (OAuth token exchange, RFC 8693). The LumoAuth token that it gets names the user as \"sub\" and the agent as \"act\".",
			"The rules, the approvals and the records of LumoAuth then apply to what the agent does for that user. LumoAuth keeps an account for the user that cannot sign in.",
			"The guide: https://docs.lumoauth.dev/agents/users-from-your-identity-provider",
		},
	}
	move := assessWay{
		ID:    "move_users",
		Title: "Move the users to LumoAuth",
		Text:  "LumoAuth becomes the place where people sign in. Everything under \"What cannot be moved\" applies.",
	}
	if from == "auth0" {
		move.Steps = []string{
			"lumo login",
			"lumo migrate auth0 --file " + file + " --dry-run",
			"lumo migrate auth0 --file " + file + " --send-reset",
		}
	} else {
		move.Text += " 'lumo migrate' imports an Auth0 export only. For Clerk users, create each user with the CLI or the Admin API."
		move.Steps = []string{
			"lumo login",
			"Create each user with 'lumo users create', or with POST /admin/users from a script.",
		}
	}
	return []assessWay{keep, move}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// ── the text form ──────────────────────────────────────────────────────

func printAssessment(w io.Writer, r *migrateAssessment) {
	line := func(label string, n int) {
		fmt.Fprintf(w, "  %-42s %d\n", label, n)
	}
	sub := func(items []assessCount) {
		for _, c := range items {
			fmt.Fprintf(w, "    %-40s %d\n", safeLabel(c.Name), c.Users)
		}
	}
	fmt.Fprintf(w, "Assessment of %s\n", safeLabel(r.File))
	fmt.Fprintf(w, "  Read as: %s\n", r.Format)
	fmt.Fprintln(w, "  The command sent no request and wrote no file.")

	fmt.Fprintln(w, "\nUsers")
	line("Users in the file", r.Users.Total)
	line("With a verified email address", r.Users.EmailVerified)
	line("With an email address that is not verified", r.Users.EmailNotVerified)
	line("Without an email address", r.Users.WithoutEmail)
	if r.Users.RepeatedEmails > 0 {
		line("Sharing an address with another user", r.Users.RepeatedEmails)
	}
	line("Blocked", r.Users.Blocked)

	fmt.Fprintln(w, "\nHow they sign in")
	if !r.SignIn.Stated {
		fmt.Fprintln(w, "  The file does not say how users sign in.")
	} else {
		fmt.Fprintf(w, "  Read from %s. A user with two methods counts in both lines.\n", r.SignIn.ReadFrom)
		line("Password", r.SignIn.Password)
		line("Social provider", r.SignIn.SocialUsers)
		sub(r.SignIn.Social)
		line("Enterprise connection", r.SignIn.EnterpriseUsers)
		sub(r.SignIn.Enterprise)
		line("Passwordless (code or link)", r.SignIn.PasswordlessUsers)
		sub(r.SignIn.Passwordless)
		if r.SignIn.Passkey > 0 {
			line("Passkey", r.SignIn.Passkey)
		}
		if r.SignIn.Web3Wallet > 0 {
			line("Web3 wallet", r.SignIn.Web3Wallet)
		}
		line("More than one method", r.SignIn.SeveralWays)
		line("Not stated", r.SignIn.NotStated)
	}
	for _, limit := range r.SignIn.Limits {
		fmt.Fprintf(w, "  Note: %s\n", limit)
	}
	if r.SecondFactor.Stated {
		line("With a second factor", r.SecondFactor.Users)
		sub(r.SecondFactor.Methods)
	} else {
		fmt.Fprintln(w, "  The file does not say who has a second factor.")
	}

	fmt.Fprintln(w, "\nRoles and organizations")
	printNamed(w, "roles", "role", r.Roles, sub)
	printNamed(w, "organizations", "organization", r.Organizations, sub)
	if len(r.MetadataKeys) > 0 {
		fmt.Fprintln(w, "  Metadata keys (users that have the key):")
		sub(r.MetadataKeys)
	}

	fmt.Fprintln(w, "\nWhat can be moved to LumoAuth")
	for _, item := range r.CanMove {
		fmt.Fprintf(w, "  ✓ %s\n", item)
	}
	fmt.Fprintln(w, "\nWhat cannot be moved")
	for _, item := range r.CannotMove {
		fmt.Fprintf(w, "  ✗ %s\n", item)
	}

	fmt.Fprintln(w, "\nTwo ways forward")
	for i, way := range r.WaysForward {
		fmt.Fprintf(w, "\n  %d. %s\n     %s\n", i+1, way.Title, way.Text)
		for _, step := range way.Steps {
			fmt.Fprintf(w, "       - %s\n", step)
		}
	}
}

func printNamed(w io.Writer, many, one string, n assessNamed, sub func([]assessCount)) {
	switch {
	case !n.Stated:
		fmt.Fprintf(w, "  The file holds no %s.\n", many)
	case len(n.Items) == 0:
		fmt.Fprintf(w, "  The file has the field %s, and no user holds %s %s.\n", n.ReadFrom, article(one), one)
	default:
		fmt.Fprintf(w, "  %d %s in %s, held by %d %s:\n", len(n.Items), plural(len(n.Items), one, many), n.ReadFrom, n.Users, plural(n.Users, "user", "users"))
		sub(n.Items)
	}
}

func article(noun string) string {
	if strings.ContainsRune("aeiou", rune(noun[0])) {
		return "an"
	}
	return "a"
}

// safeLabel prints a name from the file as text: control characters could
// move the cursor or recolor the terminal.
func safeLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, s)
	if len(s) > 80 {
		s = s[:80] + "…"
	}
	return s
}
