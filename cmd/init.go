package cmd

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/lumoauth/cli/internal/client"
	"github.com/lumoauth/cli/internal/config"
	"github.com/spf13/cobra"
)

// `all:` prefix is required for Go's embed to include dotfiles like .env —
// without it, .env.local and .env would silently be omitted from the binary.
//
//go:embed all:templates/init
var initTemplates embed.FS

var (
	initFramework string
	initDir       string
	initOrgID     string
	initClientID  string
	initSDKPath   string
)

func init() {
	rootCmd.AddCommand(initCmd)
	initCmd.Flags().StringVar(&initFramework, "framework", "", "Starter to create: "+strings.Join(starterOrder, " | "))
	initCmd.Flags().StringVar(&initDir, "dir", ".", "Target directory (created if missing)")
	initCmd.Flags().StringVar(&initOrgID, "org", "", "Organization slug to pre-fill in .env (defaults to LUMOAUTH_ORG_ID, then the active profile)")
	initCmd.Flags().StringVar(&initClientID, "client-id", "", "OAuth client ID to pre-fill in .env (e.g. the Starter App's, from the dashboard Quickstart page)")
	initCmd.Flags().StringVar(&initSDKPath, "sdk-path", "", "Install the LumoAuth SDK from a local source checkout (the directory containing sdk-js, sdk-python and sdk-go) instead of the package registry. Defaults to $LUMOAUTH_SDK_PATH")
}

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Create a starter project: an agent, an MCP server or an app with sign-in",
	Long: `Creates a small project that works with LumoAuth. Choose a starter with
--framework, or run the command in a terminal and pick one from the list.

Agents and MCP servers:
  next-agent   Next.js agent in TypeScript: people sign in, and the agent
               asks LumoAuth before it acts and asks a person for a risky
               action
  mcp-ts       MCP server in TypeScript (Express and the MCP TypeScript
               SDK) that checks each token and each tool call with LumoAuth
  mcp-python   MCP server in Python (FastMCP) that checks each token and
               each tool call with LumoAuth
  agent        A Python agent with an identity and no stored secret: it signs
               in with the key of 'lumo agents enroll', asks LumoAuth about
               two actions, and ends at the one that LumoAuth refuses

Sign-in for an application:
  next         Next.js 16 (App Router) + @lumoauth/nextjs
  express      Express.js + @lumoauth/express middleware
  fastapi      FastAPI + lumoauth Python SDK
  go           Go (chi router) + lumo-auth-go middleware

The environment file is filled with the organization and the address of
LumoAuth from your current credentials (run 'lumo login' first), or pass
--org. For the sign-in starters, --client-id fills in the OAuth client ID
as well. The README.md of each project names the steps that remain.

The starters next-agent, mcp-ts and mcp-python are copies of the folders
nextjs-agent, typescript-mcp-server and fastmcp-server at
https://examples.lumoauth.dev/starters/. They install their packages from
the registry.

The SDK of the other starters installs from its public registry (npm /
PyPI / the Go proxy). When you work on the SDK itself, pass --sdk-path (or
set LUMOAUTH_SDK_PATH) with a LumoAuth source checkout, and the starter
installs from those local sources.

Files that exist in the target directory are kept unless you pass --force.`,
	Example: `  lumo init --framework next-agent --dir my-agent
  lumo init --framework mcp-ts --dir invoices-mcp --org acme-corp
  lumo init --framework mcp-python --dir invoices-mcp`,
	RunE: runInit,
}

var initForce bool

func init() { initCmd.Flags().BoolVar(&initForce, "force", false, "Overwrite existing files") }

var supportedFrameworks = map[string]string{
	"next-agent": "Next.js agent in TypeScript that asks LumoAuth before it acts",
	"mcp-ts":     "MCP server in TypeScript (Express + MCP TypeScript SDK) behind LumoAuth",
	"mcp-python": "MCP server in Python (FastMCP) behind LumoAuth",
	"agent":      "Python agent with a LumoAuth identity and no stored secret",
	"next":       "Next.js 16 (App Router) + @lumoauth/nextjs",
	"express":    "Express.js + @lumoauth/express middleware",
	"fastapi":    "FastAPI + lumoauth Python SDK",
	"go":         "Go (chi router) + lumo-auth-go middleware",
}

// starterOrder is the order of the list and of the help: the starters for
// agents and MCP servers first. The first one is the default at the prompt.
var starterOrder = []string{"next-agent", "mcp-ts", "mcp-python", "agent", "next", "express", "fastapi", "go"}

// syncedStarters are copied from the examples repository (internal/starters).
// Their README names every step, they take no OAuth client ID from the
// Starter App, and they install their packages from the registry.
var syncedStarters = map[string]bool{"next-agent": true, "mcp-ts": true, "mcp-python": true}

// needsNoClientID tells whether `lumo init` leaves the OAuth client alone
// for a starter.
func needsNoClientID(framework string) bool {
	return framework == "agent" || syncedStarters[framework]
}

func runInit(cmd *cobra.Command, args []string) error {
	if initFramework == "" && isInteractive() {
		initFramework = askFramework()
	}
	if initFramework == "" {
		fmt.Fprintln(os.Stderr, "Pick a starter with --framework. Available:")
		for _, name := range starterOrder {
			fmt.Fprintf(os.Stderr, "  %-10s  %s\n", name, supportedFrameworks[name])
		}
		return fmt.Errorf("--framework is required")
	}
	desc, ok := supportedFrameworks[initFramework]
	if !ok {
		return fmt.Errorf("unknown framework %q. Available: %s", initFramework, strings.Join(starterOrder, ", "))
	}

	target, err := filepath.Abs(initDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(target, 0o755); err != nil {
		return err
	}

	// Pre-fill values for the .env with the precedence of every other command:
	// flags, environment, config file, then the active profile. So the starter
	// talks to the region and organization that the CLI itself uses.
	cfg, err := config.Load("", initOrgID, flagBaseURL, "", false)
	if err != nil {
		return err
	}
	creds, _ := config.LoadCredentials()
	cfg.InheritFromProfile(creds)
	orgID, baseURL := cfg.OrgID, cfg.BaseURL
	if orgID == "" {
		orgID = "your-organization-slug"
	}
	clientID := initClientID
	if clientID == "" && !needsNoClientID(initFramework) && cfg.OrgID != "" {
		if clientID = starterClientID(cfg); clientID != "" {
			fmt.Fprintf(os.Stderr, "Using the application 'Starter App' of %s (%s).\n", orgID, clientID)
		}
	}
	clientIDFound := clientID != ""
	if !clientIDFound {
		clientID = "replace-with-your-oauth-client-id"
	}
	sessionSecret, err := randomHex(32)
	if err != nil {
		return err
	}

	// Resolve the local SDK checkout up front so a bad path fails before
	// anything is written.
	sdkPath := initSDKPath
	if sdkPath == "" {
		sdkPath = config.Env(config.EnvSDKPath)
	}
	var sdk *localSDK
	if sdkPath != "" && syncedStarters[initFramework] {
		fmt.Fprintf(os.Stderr, "--sdk-path does not apply to the starter %s: it installs its packages from the registry.\n", initFramework)
		sdkPath = ""
	}
	if sdkPath != "" {
		if sdk, err = prepareLocalSDK(initFramework, sdkPath, target); err != nil {
			return err
		}
	}

	tmplRoot := "templates/init/" + initFramework
	written := 0
	skipped := 0

	err = fs.WalkDir(initTemplates, tmplRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(tmplRoot, path)
		if err != nil {
			return err
		}
		// `go.mod.tmpl` exists in the source tree because Go's `embed`
		// rejects subdirs that contain a `go.mod` (it would treat them as a
		// separate module). Strip `.tmpl` when materialising.
		rel = strings.TrimSuffix(rel, ".tmpl")
		// Likewise a real `.gitignore` in the template tree would apply to
		// this repository and hide the starters' own `.env` files.
		if rel == "gitignore" {
			rel = ".gitignore"
		}
		dest := filepath.Join(target, rel)

		if _, err := os.Stat(dest); err == nil && !initForce {
			fmt.Fprintf(os.Stderr, "skip   %s (exists; pass --force to overwrite)\n", rel)
			skipped++
			return nil
		}

		data, err := initTemplates.ReadFile(path)
		if err != nil {
			return err
		}
		// Substitute placeholders.
		out := string(data)
		out = strings.ReplaceAll(out, "__LUMO_ORG_ID__", orgID)
		out = strings.ReplaceAll(out, "__LUMO_BASE_URL__", baseURL)
		out = strings.ReplaceAll(out, "__LUMO_CLIENT_ID__", clientID)
		out = strings.ReplaceAll(out, "__LUMO_SESSION_SECRET__", sessionSecret)
		if sdk != nil {
			if out, err = sdk.rewrite(rel, out); err != nil {
				return err
			}
		}

		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dest, []byte(out), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "ok     %s\n", rel)
		written++
		return nil
	})
	if err != nil {
		return err
	}

	fmt.Fprintln(os.Stderr)
	fmt.Fprintf(os.Stderr, "✓ Scaffolded %s\n", desc)
	fmt.Fprintf(os.Stderr, "  Wrote %d file(s), skipped %d in %s\n", written, skipped, target)
	fmt.Fprintln(os.Stderr)
	if sdk != nil {
		fmt.Fprintf(os.Stderr, "  LumoAuth SDK: local sources from %s\n", sdk.root)
	} else if syncedStarters[initFramework] {
		fmt.Fprintln(os.Stderr, "  LumoAuth packages: from the package registry.")
	} else {
		fmt.Fprintln(os.Stderr, "  LumoAuth SDK: package registry. If the install step cannot find the")
		fmt.Fprintln(os.Stderr, "  LumoAuth packages, re-run with --sdk-path <lumoauth checkout> --force.")
	}
	if !clientIDFound && !needsNoClientID(initFramework) {
		fmt.Fprintln(os.Stderr, "  Set the OAuth client ID in the .env file before signing in (or re-run with --client-id).")
	}
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "Next steps:")
	switch initFramework {
	case "next-agent":
		fmt.Fprintln(os.Stderr, "  1. cd "+initDir+" && npm install")
		fmt.Fprintf(os.Stderr, "  2. npx lumoauth init\n     It registers the agent in %s and adds the other settings to %s. You approve the agent in the browser.\n", orgID, starterEnvFile(initFramework))
		fmt.Fprintln(os.Stderr, "  3. npm run dev, then open http://localhost:3000")
		fmt.Fprintln(os.Stderr, "  README.md explains each step.")
	case "mcp-ts":
		fmt.Fprintln(os.Stderr, "  1. Register the server and create its key (README.md, \"Register the server\"), or:")
		fmt.Fprintf(os.Stderr, "     lumo mcp servers create --org %s --name Invoices --resource-uri http://localhost:3000/mcp --scopes invoices:read --basic-scopes invoices:read --tool-preset read_everyone --issue-server-key\n", orgID)
		fmt.Fprintln(os.Stderr, "  2. Set LUMOAUTH_MCP_SERVER_ID and LUMOAUTH_MCP_SERVER_KEY in .env. The organization and the address of LumoAuth are set.")
		fmt.Fprintln(os.Stderr, "  3. cd "+initDir+" && npm install && npm run dev")
		fmt.Fprintln(os.Stderr, "  4. Check it from the outside: lumo mcp doctor http://localhost:3000/mcp")
	case "mcp-python":
		fmt.Fprintln(os.Stderr, "  1. Register the server and create its key (README.md, \"Register the server\"), or:")
		fmt.Fprintf(os.Stderr, "     lumo mcp servers create --org %s --name Invoices --resource-uri http://localhost:8000/mcp --scopes mcp:read,invoices:refund --basic-scopes mcp:read --tool-preset read_everyone --issue-server-key\n", orgID)
		fmt.Fprintln(os.Stderr, "  2. Set LUMOAUTH_MCP_SERVER_ID and LUMOAUTH_MCP_SERVER_KEY in .env. The organization and the address of LumoAuth are set.")
		fmt.Fprintln(os.Stderr, "  3. cd "+initDir+" && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt")
		fmt.Fprintln(os.Stderr, "     set -a && source .env && set +a && .venv/bin/python invoices_server.py")
		fmt.Fprintln(os.Stderr, "  4. Check it from the outside: lumo mcp doctor http://localhost:8000/mcp")
	case "agent":
		fmt.Fprintf(os.Stderr, "  lumo agents enroll --org %s --name \"my-first-agent\" --capabilities documents:read\n", orgID)
		fmt.Fprintln(os.Stderr, "  cd "+initDir+" && python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt && python agent.py")
		fmt.Fprintln(os.Stderr, "  The agent ends at an action that LumoAuth refuses (README.md).")
	case "next":
		fmt.Fprintln(os.Stderr, "  With an OAuth client of your own, register http://localhost:3000/ as a post-logout redirect URI, so that sign-out returns to the app (README.md).")
		fmt.Fprintln(os.Stderr, "  cd "+initDir+" && npm install && npm run dev")
	case "express":
		fmt.Fprintln(os.Stderr, "  With an OAuth client of your own, register http://localhost:3000/ as a post-logout redirect URI, so that sign-out returns to the app (README.md).")
		fmt.Fprintln(os.Stderr, "  cd "+initDir+" && npm install && npm start")
	case "fastapi":
		fmt.Fprintln(os.Stderr, "  With an OAuth client of your own, register http://localhost:3000/ as a post-logout redirect URI, so that sign-out returns to the app (README.md).")
		fmt.Fprintln(os.Stderr, "  cd "+initDir+" && python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt && uvicorn main:app --reload --port 3000")
	case "go":
		fmt.Fprintln(os.Stderr, "  With an OAuth client of your own, register http://localhost:3000/ as a post-logout redirect URI, so that sign-out returns to the app (README.md).")
		fmt.Fprintln(os.Stderr, "  cd "+initDir+" && go mod tidy && go run .")
	}
	return nil
}

// askFramework lets a person at a terminal pick a starter by number or name.
// An empty answer is the first one: the Next.js agent.
func askFramework() string {
	fmt.Fprintln(os.Stderr, "What are you building?")
	for i, name := range starterOrder {
		if name == "next" {
			fmt.Fprintln(os.Stderr, "  Sign-in for an application:")
		}
		fmt.Fprintf(os.Stderr, "  %d  %-10s %s\n", i+1, name, supportedFrameworks[name])
	}
	return pickStarter(promptString("Number or name [1]: "))
}

// starterEnvFile names the environment file that a starter reads.
func starterEnvFile(framework string) string {
	for _, name := range []string{".env.local", ".env"} {
		if _, err := fs.Stat(initTemplates, "templates/init/"+framework+"/"+name); err == nil {
			return name
		}
	}
	return ".env.example"
}

// pickStarter turns the answer at the prompt into the name of a starter.
func pickStarter(answer string) string {
	answer = strings.TrimSpace(answer)
	if answer == "" {
		return starterOrder[0]
	}
	if n, err := strconv.Atoi(answer); err == nil && n >= 1 && n <= len(starterOrder) {
		return starterOrder[n-1]
	}
	return answer
}

// starterClientID finds the application 'Starter App', which every new
// organization has and whose redirect URIs fit the starters. It returns ""
// when nobody is signed in, the login may not read applications, or the
// application is gone: the person then sets the ID by hand, as before.
func starterClientID(cfg *config.Config) string {
	c := client.New(cfg)
	if c.AuthMethod() == client.AuthNone {
		return ""
	}
	resp, err := c.Get("/clients", url.Values{"search": {"Starter App"}, "limit": {"25"}})
	if err != nil {
		return ""
	}
	var result struct {
		Data []struct {
			ClientID string `json:"clientId"`
			Name     string `json:"name"`
			IsPublic bool   `json:"isPublic"`
			Active   bool   `json:"isActive"`
		} `json:"data"`
	}
	if json.Unmarshal(resp, &result) != nil {
		return ""
	}
	for _, app := range result.Data {
		if app.Name == "Starter App" && app.IsPublic && app.Active {
			return app.ClientID
		}
	}
	return ""
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// localSDK wires a starter to SDK sources in a local LumoAuth checkout, for
// use before the packages are published to npm / PyPI / the Go proxy.
type localSDK struct {
	framework string
	root      string
	// npmDeps maps package name → `file:` spec of a tarball vendored into
	// the starter (next, express).
	npmDeps [][2]string
}

// jsSDKPackages lists, per starter, the @lumoauth package it depends on
// followed by that package's own @lumoauth dependency chain. The whole chain
// is vendored because none of it can resolve from the registry.
var jsSDKPackages = map[string][]string{
	"next":    {"nextjs", "react", "client", "shared"},
	"express": {"express", "backend", "shared"},
}

func prepareLocalSDK(framework, sdkPath, target string) (*localSDK, error) {
	root, err := filepath.Abs(sdkPath)
	if err != nil {
		return nil, err
	}
	sdk := &localSDK{framework: framework, root: root}

	sub := map[string]string{"next": "sdk-js", "express": "sdk-js", "fastapi": "sdk-python", "agent": "sdk-python", "go": "sdk-go"}[framework]
	if _, err := os.Stat(filepath.Join(root, sub)); err != nil {
		return nil, fmt.Errorf("--sdk-path %s: no %s directory found — point it at the root of a LumoAuth source checkout", root, sub)
	}

	pkgs, ok := jsSDKPackages[framework]
	if !ok {
		return sdk, nil
	}

	// The JS packages ship only dist/, so build the workspace once if needed,
	// then pack real tarballs into the starter. A plain directory install
	// would symlink into sdk-js and resolve a second copy of React from there.
	jsRoot := filepath.Join(root, "sdk-js")
	if _, err := exec.LookPath("npm"); err != nil {
		return nil, fmt.Errorf("--sdk-path needs npm on PATH to build and pack the SDK: %w", err)
	}
	built := true
	for _, p := range pkgs {
		if _, err := os.Stat(filepath.Join(jsRoot, "packages", p, "dist")); err != nil {
			built = false
		}
	}
	if !built {
		fmt.Fprintf(os.Stderr, "Building the SDK in %s (first run only)...\n", jsRoot)
		for _, args := range [][]string{{"install"}, {"run", "build"}} {
			if err := runQuiet(jsRoot, "npm", args...); err != nil {
				return nil, err
			}
		}
	}

	vendor := filepath.Join(target, "vendor")
	if err := os.MkdirAll(vendor, 0o755); err != nil {
		return nil, err
	}
	packArgs := []string{"pack", "--pack-destination", vendor}
	for _, p := range pkgs {
		raw, err := os.ReadFile(filepath.Join(jsRoot, "packages", p, "package.json"))
		if err != nil {
			return nil, err
		}
		var meta struct{ Name, Version string }
		if err := json.Unmarshal(raw, &meta); err != nil {
			return nil, fmt.Errorf("%s/package.json: %w", p, err)
		}
		// npm pack names the tarball <scope>-<name>-<version>.tgz.
		tarball := strings.ReplaceAll(strings.TrimPrefix(meta.Name, "@"), "/", "-") + "-" + meta.Version + ".tgz"
		sdk.npmDeps = append(sdk.npmDeps, [2]string{meta.Name, "file:./vendor/" + tarball})
		packArgs = append(packArgs, "-w", meta.Name)
	}
	if err := runQuiet(jsRoot, "npm", packArgs...); err != nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "ok     vendor/ (%d SDK tarballs)\n", len(pkgs))
	return sdk, nil
}

// rewrite points the starter's dependency manifest at the local SDK.
func (s *localSDK) rewrite(rel, content string) (string, error) {
	switch {
	case rel == "package.json" && len(s.npmDeps) > 0:
		// Replace the single registry dependency (any caret version) with
		// the vendored chain.
		depLine := regexp.MustCompile(`    "` + regexp.QuoteMeta(s.npmDeps[0][0]) + `": "\^[0-9][^"]*"`)
		registryDep := depLine.FindString(content)
		if registryDep == "" {
			return "", fmt.Errorf("package.json template has no %s dependency to rewrite", s.npmDeps[0][0])
		}
		lines := make([]string, 0, len(s.npmDeps))
		for _, d := range s.npmDeps {
			lines = append(lines, fmt.Sprintf("    %q: %q", d[0], d[1]))
		}
		return strings.Replace(content, registryDep, strings.Join(lines, ",\n"), 1), nil
	case rel == "requirements.txt" && s.framework == "fastapi":
		registryDep := regexp.MustCompile(`lumoauth\[fastapi\]>=[0-9][^\s]*`).FindString(content)
		if registryDep == "" {
			return "", fmt.Errorf("requirements.txt template has no lumoauth[fastapi]>= line to rewrite")
		}
		local := "lumoauth[fastapi] @ file://" + filepath.ToSlash(filepath.Join(s.root, "sdk-python"))
		return strings.Replace(content, registryDep, local, 1), nil
	case rel == "requirements.txt" && s.framework == "agent":
		registryDep := regexp.MustCompile(`lumoauth\[dpop\]>=[0-9][^\s]*`).FindString(content)
		if registryDep == "" {
			return "", fmt.Errorf("requirements.txt template has no lumoauth[dpop]>= line to rewrite")
		}
		local := "lumoauth[dpop] @ file://" + filepath.ToSlash(filepath.Join(s.root, "sdk-python"))
		return strings.Replace(content, registryDep, local, 1), nil
	case rel == "go.mod" && s.framework == "go":
		return content + "\nreplace github.com/lumoauth/lumo-auth-go/v3 => " + filepath.ToSlash(filepath.Join(s.root, "sdk-go")) + "\n", nil
	}
	return content, nil
}

// runQuiet runs a command and only surfaces its output when it fails.
func runQuiet(dir, name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Dir = dir
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s (in %s) failed: %w\n%s", name, strings.Join(args, " "), dir, err, out)
	}
	return nil
}
