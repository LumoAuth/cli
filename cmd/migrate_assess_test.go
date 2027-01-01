package cmd

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lumoauth/cli/internal/config"
)

// runWithoutAccount runs a command as a person who never ran `lumo login`:
// an empty configuration folder, no API key, no organization and no address
// in the environment.
func runWithoutAccount(t *testing.T, args ...string) fakeResult {
	t.Helper()
	home := t.TempDir()
	for _, name := range []string{"LUMOAUTH_HOME", "LUMOAUTH_CONFIG_DIR", "LUMO_CONFIG_DIR", "HOME"} {
		t.Setenv(name, home)
	}
	for _, name := range []string{config.EnvProfile, "LUMO_PROFILE", config.EnvAPIKey, "LUMO_API_KEY", config.EnvOrgID, "LUMO_ORG", "LUMO_ORG_ID", config.EnvURL, "LUMO_BASE_URL"} {
		t.Setenv(name, "")
	}
	config.SetProfileOverride("")

	oldOut, oldErr := os.Stdout, os.Stderr
	outR, outW, _ := os.Pipe()
	errR, errW, _ := os.Pipe()
	os.Stdout, os.Stderr = outW, errW
	var outBuf, errBuf bytes.Buffer
	done := make(chan struct{}, 2)
	go func() { _, _ = outBuf.ReadFrom(outR); done <- struct{}{} }()
	go func() { _, _ = errBuf.ReadFrom(errR); done <- struct{}{} }()

	resetCommandFlags(rootCmd)
	rootCmd.SetArgs(args)
	var res fakeResult
	res.err = rootCmd.Execute()

	outW.Close()
	errW.Close()
	<-done
	<-done
	os.Stdout, os.Stderr = oldOut, oldErr
	rootCmd.SetArgs(nil)
	resetCommandFlags(rootCmd)
	flagFormat = ""
	res.stdout, res.stderr = outBuf.String(), errBuf.String()

	// The configuration folder stays empty: the command stored nothing.
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Errorf("the command wrote into the configuration folder: %v", entries)
	}
	return res
}

func assessFixture(name string) string {
	return filepath.Join("testdata", "assess", name)
}

func assessJSON(t *testing.T, from, fixture string) migrateAssessment {
	t.Helper()
	res := runWithoutAccount(t, "migrate", "assess", "--from", from, "--file", assessFixture(fixture), "--output", "json")
	if res.err != nil {
		t.Fatalf("assess failed: %v\n%s", res.err, res.stderr)
	}
	var report migrateAssessment
	if err := json.Unmarshal([]byte(res.stdout), &report); err != nil {
		t.Fatalf("the output is not JSON: %v\n%s", err, res.stdout)
	}
	return report
}

func countOf(list []assessCount, name string) int {
	for _, c := range list {
		if c.Name == name {
			return c.Users
		}
	}
	return -1
}

// Every person in the fixtures is invented. The report must never print one
// of them: it holds counts only.
var inventedPeople = []string{
	"ada.example", "bo.sample", "cy.invented", "di.madeup", "el.fictional", "flo.nobody", "+1555",
	"jo.example", "kit.sample", "lee.invented", "mo.madeup", "ned.example", "oz.sample", "pat.invented",
	"quin.example", "rae.sample", "sol.invented", "tam.madeup", "Ada", "Quin", "inv0001", "user_inv",
	"INVENTEDTOTPSECRET", "$2a$10$",
}

func TestMigrateAssessAuth0(t *testing.T) {
	r := assessJSON(t, "auth0", "auth0-users.ndjson")
	if r.Source != "auth0" || r.File != "auth0-users.ndjson" || !strings.Contains(r.Format, "Auth0 bulk user export") {
		t.Errorf("header: %+v", r)
	}
	if u := r.Users; u.Total != 8 || u.WithEmail != 7 || u.WithoutEmail != 1 || u.EmailVerified != 6 || u.EmailNotVerified != 1 || u.RepeatedEmails != 2 || u.Blocked != 1 {
		t.Errorf("users: %+v", u)
	}
	s := r.SignIn
	if !s.Stated || s.ReadFrom != "the field identities" {
		t.Errorf("sign-in source: %+v", s)
	}
	if s.Password != 3 || s.SocialUsers != 2 || s.EnterpriseUsers != 2 || s.PasswordlessUsers != 2 || s.SeveralWays != 1 || s.NotStated != 0 {
		t.Errorf("sign-in counts: %+v", s)
	}
	if countOf(s.Social, "google-oauth2") != 1 || countOf(s.Social, "github") != 1 {
		t.Errorf("social: %+v", s.Social)
	}
	if countOf(s.Enterprise, "northwind-saml (samlp)") != 1 || countOf(s.Enterprise, "contoso-entra (waad)") != 1 {
		t.Errorf("enterprise: %+v", s.Enterprise)
	}
	if countOf(s.Passwordless, "email") != 1 || countOf(s.Passwordless, "sms") != 1 {
		t.Errorf("passwordless: %+v", s.Passwordless)
	}
	if !r.SecondFactor.Stated || r.SecondFactor.Users != 2 || countOf(r.SecondFactor.Methods, "guardian") != 2 {
		t.Errorf("second factor: %+v", r.SecondFactor)
	}
	if !r.Roles.Stated || r.Roles.ReadFrom != "app_metadata.roles" || r.Roles.Users != 2 || countOf(r.Roles.Items, "editor") != 2 || countOf(r.Roles.Items, "admin") != 1 {
		t.Errorf("roles: %+v", r.Roles)
	}
	if r.Organizations.Stated {
		t.Errorf("an Auth0 user export holds no organizations: %+v", r.Organizations)
	}
	if countOf(r.MetadataKeys, "app_metadata.plan") != 3 || countOf(r.MetadataKeys, "user_metadata.theme") != 1 {
		t.Errorf("metadata keys: %+v", r.MetadataKeys)
	}
	if r.PasswordHashes.Importable || r.PasswordHashes.InFile != 0 {
		t.Errorf("password hashes: %+v", r.PasswordHashes)
	}
	cannot := strings.Join(r.CannotMove, "\n")
	for _, want := range []string{"Password hashes", "Second factors", "Roles and organizations", "1 user without an email address", "2 users share an email address"} {
		if !strings.Contains(cannot, want) {
			t.Errorf("cannot_move lacks %q:\n%s", want, cannot)
		}
	}
	if len(r.WaysForward) != 2 || r.WaysForward[0].ID != "keep_identity_provider" || r.WaysForward[1].ID != "move_users" {
		t.Fatalf("ways forward: %+v", r.WaysForward)
	}
	if !strings.Contains(r.WaysForward[0].Text, `"Users from your identity provider"`) || !strings.Contains(strings.Join(r.WaysForward[0].Steps, " "), "RFC 8693") {
		t.Errorf("the first way must name the feature and the exchange: %+v", r.WaysForward[0])
	}
	// The steps are the ones of the feature as it is built: the command that
	// registers the provider, an audience, the switch of the agent, and what
	// the exchanged token names.
	keepSteps := strings.Join(r.WaysForward[0].Steps, " ")
	for _, want := range []string{
		"lumo agents identity-providers add --preset auth0", "at least one audience", `"Act on behalf of users"`,
		`names the user as "sub" and the agent as "act"`, "https://docs.lumoauth.dev/agents/users-from-your-identity-provider",
	} {
		if !strings.Contains(keepSteps, want) {
			t.Errorf("the first way lacks %q:\n%s", want, keepSteps)
		}
	}
	if strings.Contains(r.WaysForward[0].Text+keepSteps, "add-on") {
		t.Errorf("the first way names an add-on: %+v", r.WaysForward[0])
	}
	if steps := strings.Join(r.WaysForward[1].Steps, "\n"); !strings.Contains(steps, "lumo migrate auth0 --file auth0-users.ndjson --dry-run") {
		t.Errorf("the second way must name the import command: %s", steps)
	}
}

func TestMigrateAssessAuth0WithoutIdentities(t *testing.T) {
	r := assessJSON(t, "auth0", "auth0-users-no-identities.json")
	s := r.SignIn
	if r.Users.Total != 4 || r.Users.EmailVerified != 3 || !s.Stated || s.ReadFrom != "the prefix of user_id" {
		t.Errorf("report: %+v", r)
	}
	if s.Password != 1 || s.SocialUsers != 1 || s.EnterpriseUsers != 1 || s.PasswordlessUsers != 1 {
		t.Errorf("sign-in: %+v", s)
	}
	if len(s.Limits) != 1 || !strings.Contains(s.Limits[0], `Export "identities"`) {
		t.Errorf("the report must say what the file cannot tell: %v", s.Limits)
	}
	if r.SecondFactor.Stated || r.Roles.Stated {
		t.Errorf("the file holds neither second factors nor roles: %+v %+v", r.SecondFactor, r.Roles)
	}
}

func TestMigrateAssessClerkDashboardCSV(t *testing.T) {
	r := assessJSON(t, "clerk", "clerk-dashboard.csv")
	if !strings.Contains(r.Format, "Clerk Dashboard user export, CSV") {
		t.Errorf("format: %s", r.Format)
	}
	if u := r.Users; u.Total != 4 || u.EmailVerified != 3 || u.EmailNotVerified != 1 || u.WithoutEmail != 0 {
		t.Errorf("users: %+v", u)
	}
	s := r.SignIn
	if !s.Stated || s.Password != 2 || s.NotStated != 2 || s.SocialUsers != 0 || len(s.Limits) != 2 {
		t.Errorf("sign-in: %+v", s)
	}
	if r.PasswordHashes.InFile != 2 || countOf(r.PasswordHashes.Algorithms, "bcrypt") != 2 || r.PasswordHashes.Importable {
		t.Errorf("password hashes: %+v", r.PasswordHashes)
	}
	if !r.SecondFactor.Stated || r.SecondFactor.Users != 1 || countOf(r.SecondFactor.Methods, "totp") != 1 {
		t.Errorf("second factor: %+v", r.SecondFactor)
	}
	if !strings.Contains(r.CannotMove[0], "The file holds 2 of them") {
		t.Errorf("the report must say that the hashes of the file are not moved: %s", r.CannotMove[0])
	}
	if steps := strings.Join(r.WaysForward[1].Steps, "\n"); strings.Contains(steps, "lumo migrate auth0") || !strings.Contains(r.WaysForward[1].Text, "imports an Auth0 export only") {
		t.Errorf("there is no Clerk importer, and the report must say so: %+v", r.WaysForward[1])
	}
}

func TestMigrateAssessClerkCLIExport(t *testing.T) {
	r := assessJSON(t, "clerk", "clerk-cli-export.json")
	if !strings.Contains(r.Format, "clerk migrate export clerk") {
		t.Errorf("format: %s", r.Format)
	}
	if u := r.Users; u.Total != 3 || u.EmailVerified != 2 || u.EmailNotVerified != 1 || u.Blocked != 1 {
		t.Errorf("users: %+v", u)
	}
	if r.SignIn.Stated || r.SignIn.NotStated != 3 || r.SecondFactor.Stated || r.Roles.Stated || r.Organizations.Stated {
		t.Errorf("this file says nothing about sign-in, roles or organizations: %+v", r)
	}
	if countOf(r.MetadataKeys, "public_metadata.plan") != 1 || countOf(r.MetadataKeys, "private_metadata.crm_id") != 1 {
		t.Errorf("metadata keys: %+v", r.MetadataKeys)
	}
}

func TestMigrateAssessClerkBackendAPI(t *testing.T) {
	r := assessJSON(t, "clerk", "clerk-api-users.json")
	if !strings.Contains(r.Format, "GET /v1/users") {
		t.Errorf("format: %s", r.Format)
	}
	if u := r.Users; u.Total != 4 || u.EmailVerified != 3 || u.EmailNotVerified != 1 || u.Blocked != 1 {
		t.Errorf("users: %+v", u)
	}
	s := r.SignIn
	if !s.Stated || s.Password != 1 || s.SocialUsers != 1 || s.EnterpriseUsers != 1 || s.Passkey != 1 || s.SeveralWays != 1 || s.NotStated != 1 {
		t.Errorf("sign-in: %+v", s)
	}
	if countOf(s.Social, "oauth_google") != 1 || countOf(s.Social, "oauth_github") != 1 {
		t.Errorf("social: %+v", s.Social)
	}
	// The same account is listed as a SAML account and as an enterprise
	// account: it counts once.
	if len(s.Enterprise) != 1 || countOf(s.Enterprise, "saml_okta (saml)") != 1 {
		t.Errorf("enterprise: %+v", s.Enterprise)
	}
	if r.SecondFactor.Users != 1 || countOf(r.SecondFactor.Methods, "totp") != 1 || countOf(r.SecondFactor.Methods, "backup codes") != 1 {
		t.Errorf("second factor: %+v", r.SecondFactor)
	}
	if !r.Roles.Stated || r.Roles.Users != 3 || countOf(r.Roles.Items, "org:member") != 2 || countOf(r.Roles.Items, "org:admin") != 1 {
		t.Errorf("roles: %+v", r.Roles)
	}
	if !r.Organizations.Stated || r.Organizations.Users != 3 || countOf(r.Organizations.Items, "northwind-labs") != 2 || countOf(r.Organizations.Items, "contoso") != 1 {
		t.Errorf("organizations: %+v", r.Organizations)
	}
}

// The text form holds the same facts, names the feature and both ways, and
// prints nobody.
func TestMigrateAssessTextForm(t *testing.T) {
	for from, fixtures := range map[string][]string{
		"auth0": {"auth0-users.ndjson", "auth0-users-no-identities.json"},
		"clerk": {"clerk-dashboard.csv", "clerk-cli-export.json", "clerk-api-users.json"},
	} {
		for _, fixture := range fixtures {
			for _, format := range []string{"table", "json", "yaml"} {
				res := runWithoutAccount(t, "migrate", "assess", "--from", from, "--file", assessFixture(fixture), "--output", format)
				if res.err != nil {
					t.Fatalf("%s %s: %v", fixture, format, res.err)
				}
				for _, person := range inventedPeople {
					if strings.Contains(res.stdout+res.stderr, person) {
						t.Errorf("%s as %s prints %q: the report must hold counts only", fixture, format, person)
					}
				}
				if strings.Contains(strings.ToLower(res.stdout), "tenant") {
					t.Errorf("%s: the report says \"tenant\"", fixture)
				}
				if format != "table" {
					continue
				}
				for _, want := range []string{
					"Assessment of " + fixture, "The command sent no request and wrote no file.",
					"Users in the file", "How they sign in", "Roles and organizations",
					"What can be moved to LumoAuth", "What cannot be moved", "Password hashes",
					"Two ways forward", `"Users from your identity provider"`, "2. Move the users to LumoAuth",
				} {
					if !strings.Contains(res.stdout, want) {
						t.Errorf("%s: the text lacks %q:\n%s", fixture, want, res.stdout)
					}
				}
				for _, line := range strings.Split(res.stdout, "\n") {
					if strings.Contains(line, "—") {
						t.Errorf("%s: em dash in %q", fixture, line)
					}
				}
			}
		}
	}
}

func TestMigrateAssessReadsAuth0GzipAndArrays(t *testing.T) {
	raw, err := os.ReadFile(assessFixture("auth0-users.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	gz := filepath.Join(dir, "users.json.gz")
	if err := os.WriteFile(gz, zipped.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := assessExport("auth0", gz)
	if err != nil || report.Users.Total != 8 || report.SignIn.Password != 3 {
		t.Fatalf("gzip: %v %+v", err, report)
	}

	array := filepath.Join(dir, "array.json")
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if err := os.WriteFile(array, []byte("\xef\xbb\xbf["+strings.Join(lines, ",")+"]"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err = assessExport("auth0", array)
	if err != nil || report.Users.Total != 8 {
		t.Fatalf("array with a byte order mark: %v %+v", err, report)
	}
}

func TestMigrateAssessClerkPagedAnswerAndJSONCells(t *testing.T) {
	dir := t.TempDir()
	paged := filepath.Join(dir, "paged.json")
	if err := os.WriteFile(paged, []byte(`{"data": [{"id": "user_x1", "object": "user", "password_enabled": true, "email_addresses": [{"id": "e1", "email_address": "uma.example@example.com", "verification": {"status": "verified"}}], "primary_email_address_id": "e1"}], "total_count": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := assessExport("clerk", paged)
	if err != nil || report.Users.Total != 1 || report.SignIn.Password != 1 || report.Users.EmailVerified != 1 {
		t.Fatalf("paged answer: %v %+v", err, report)
	}

	// The Dashboard writes several values as a JSON array in one cell, and
	// puts a TAB before a value that a spreadsheet could run as a formula.
	cells := filepath.Join(dir, "cells.csv")
	content := "id,primary_email_address,verified_email_addresses,password_digest,password_hasher\n" +
		"user_x2,\t=vic.example@example.com,\"[\"\"=vic.example@example.com\"\",\"\"vic.two@example.org\"\"]\",,\n"
	if err := os.WriteFile(cells, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err = assessExport("clerk", cells)
	if err != nil || report.Users.Total != 1 || report.Users.EmailVerified != 1 || report.SignIn.Password != 0 {
		t.Fatalf("cells: %v %+v", err, report)
	}
}

func TestMigrateAssessRefusals(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name, from, file, want string
	}{
		{"unknown provider", "okta", assessFixture("auth0-users.ndjson"), "--from must be auth0 or clerk"},
		{"missing file", "auth0", filepath.Join(dir, "nothing.json"), "no such file"},
		{"empty file", "auth0", write("empty.json", " \n"), "the file is empty"},
		{"auth0 CSV", "auth0", write("users.csv", "user_id,email\nauth0|x,wes.example@example.com\n"), `Run the export again in JSON format`},
		{"clerk file as auth0", "auth0", assessFixture("clerk-api-users.json"), "Pass --from clerk"},
		{"auth0 file as clerk", "clerk", assessFixture("auth0-users.ndjson"), "Pass --from auth0"},
		{"other CSV", "clerk", write("other.csv", "name,city\nXan,Nowhere\n"), "columns of a Clerk Dashboard export"},
		{"other JSON", "auth0", write("other.json", `[{"name": "Xan"}]`), "no row holds a field of an Auth0 user"},
		{"broken JSON", "auth0", write("broken.json", "{\"user_id\": \"auth0|x\"}\n{oops\n"), "line 2 is not a JSON object"},
		{"other source in the Clerk CLI file", "clerk", write("firebase.json", `{"clerkMigrate": 1, "source": "firebase", "users": [{"id": "u1"}]}`), `from "firebase"`},
	}
	for _, c := range cases {
		res := runWithoutAccount(t, "migrate", "assess", "--from", c.from, "--file", c.file)
		if res.err == nil || !strings.Contains(res.err.Error(), c.want) {
			t.Errorf("%s: expected an error with %q, got %v", c.name, c.want, res.err)
		}
		if res.stdout != "" {
			t.Errorf("%s: a refusal prints no report: %s", c.name, res.stdout)
		}
	}
	for _, args := range [][]string{{"migrate", "assess", "--from", "auth0"}, {"migrate", "assess", "--file", "x.json"}} {
		if res := runWithoutAccount(t, args...); res.err == nil || !strings.Contains(res.err.Error(), "required flag") {
			t.Errorf("%v: expected a required-flag error, got %v", args, res.err)
		}
	}
}

// The command reads one file. It opens no connection, and it leaves the
// file and its folder as they were.
func TestMigrateAssessSendsNothingAndWritesNothing(t *testing.T) {
	dir := t.TempDir()
	raw, err := os.ReadFile(assessFixture("clerk-api-users.json"))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "users.json")
	if err := os.WriteFile(file, raw, 0o400); err != nil {
		t.Fatal(err)
	}
	// With credentials and a server that records every request.
	res := fakeRun{}.run(t, "migrate", "assess", "--from", "clerk", "--file", file)
	res.ok(t)
	if len(res.reqs) != 0 {
		t.Errorf("assess must send no request, sent %+v", res.reqs)
	}
	entries, _ := os.ReadDir(dir)
	after, _ := os.ReadFile(file)
	if len(entries) != 1 || !bytes.Equal(raw, after) {
		t.Errorf("assess changed the folder of the file: %v", entries)
	}

	// The source of the command uses no HTTP client and creates no file.
	src, err := os.ReadFile("migrate_assess.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"net/http", "getClient(", "client.", "os.Create", "os.WriteFile", "os.OpenFile", "os.Mkdir", "os.Remove", "os.Rename", "exec."} {
		if strings.Contains(string(src), banned) {
			t.Errorf("migrate_assess.go uses %q: the command must only read the file", banned)
		}
	}
}

// A name from the file cannot repaint the terminal.
func TestMigrateAssessStripsControlCharacters(t *testing.T) {
	file := filepath.Join(t.TempDir(), "users.json")
	if err := os.WriteFile(file, []byte(`[{"user_id": "auth0|x", "email": "yu.example@example.com", "app_metadata": {"roles": ["adm\u001b[31min\u0007"]}}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := assessExport("auth0", file)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	printAssessment(io.Writer(&out), report)
	if strings.ContainsAny(out.String(), "\x1b\x07") || !strings.Contains(out.String(), "adm[31min") {
		t.Errorf("control characters reached the text:\n%q", out.String())
	}
}

func TestMigrateHelpNamesTheExports(t *testing.T) {
	help := migrateAssessCmd.Long
	for _, want := range []string{
		"sends no request and writes no file", "needs no LumoAuth account", "POST /api/v2/jobs/users-exports", `"format": "json"`,
		"Settings, User exports, Export", "clerk migrate export clerk", "GET /v1/users", `"Users from your identity provider"`,
	} {
		if !strings.Contains(help, want) {
			t.Errorf("the help lacks %q", want)
		}
	}
	found := false
	for _, c := range migrateCmd.Commands() {
		found = found || c.Name() == "assess"
	}
	if !found {
		t.Error("migrate has no assess command")
	}
}
