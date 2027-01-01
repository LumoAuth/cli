<div align="center">

<a href="https://lumoauth.dev">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://docs.lumoauth.dev/img/lumoauth-logo-horizontal-reversed.svg">
    <img src="https://docs.lumoauth.dev/img/lumoauth-logo-horizontal.svg" alt="LumoAuth" height="36">
  </picture>
</a>

# LumoAuth CLI

**Control what your agents may do, and run your LumoAuth organization, from the terminal with `lumo`.**<br>
AI agents, MCP servers, approvals, limits and records, then users, roles, OAuth apps, webhooks, audit logs and MFA policy. JSON output for scripts and coding agents.

[![Release](https://img.shields.io/github/v/release/LumoAuth/cli?label=release&color=111)](https://github.com/LumoAuth/cli/releases/latest)
[![Go](https://img.shields.io/github/go-mod/go-version/LumoAuth/cli?color=111)](go.mod)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%C2%B7%20Linux%20%C2%B7%20Windows-111)](#install)
[![License: MIT](https://img.shields.io/badge/license-MIT-111)](LICENSE)

[Quick start](#quick-start) · [What you can do](#what-you-can-do) · [Install](#install) · [Sign in](#sign-in) · [Commands](#commands) · [Coding agents](#use-lumo-from-a-coding-agent) · [Docs](https://docs.lumoauth.dev/cli)

</div>

---

## Quick start

**1. Install `lumo`:**

```bash
brew install lumoauth/tap/lumo
```

On Windows, or on a computer without Homebrew, see [Install](#install).

**2. Sign in** to your organization:

```bash
lumo login --org acme-corp
```

Choose your region, United States or European Union. Then approve the sign-in in the browser window that opens.

**3. Check the setup:**

```console
$ lumo doctor
✓ profile       default (~/.lumoauth/credentials.yaml)
✓ organization  acme-corp
✓ server        https://app.lumoauth.dev
✓ credential    jane@acme.com, login token, expires 2026-11-10T23:12:09Z
✓ scopes        openid profile email admin:users:read admin:clients:read admin:agents:read admin:analytics:read
✓ discovery     issuer https://app.lumoauth.dev/orgs/acme-corp
✓ admin api     GET /admin/users succeeded

lumo 1.1.0
```

**4. Run a command:**

```bash
lumo users list
```

In a new organization, `lumo login` gives you read access to users, applications, agents and MCP servers. Commands that change something answer `403` until a full administrator [allows the CLI the scope `admin`](#sign-in-with-your-browser). You do this once for the organization.

No organization yet? [Sign up at app.lumoauth.dev](https://app.lumoauth.dev/register). The slug that you choose there is the one that `lumo login --org` takes.

In CI and scripts, use an [API key](#use-an-api-key-in-ci-and-scripts) instead of the browser:

```bash
LUMOAUTH_API_KEY=lmk_… LUMOAUTH_ORG_ID=acme-corp lumo users list -o json
```

## What you can do

Every command has the form `lumo <resource> <verb>`. Some common tasks:

| To | Run |
|---|---|
| Start a Next.js agent that asks LumoAuth before it acts | `lumo init --framework next-agent` |
| Start an MCP server behind LumoAuth, in TypeScript or Python | `lumo init --framework mcp-ts` or `lumo init --framework mcp-python` |
| Give an AI agent an identity without a stored secret | `lumo agents enroll --name "Support bot" --capabilities tickets:read` |
| Check the authorization of any MCP server from the outside, without an account | `lumo mcp doctor https://mcp.example.com/mcp` |
| Call an MCP server with an agent's token | `lumo mcp test <server-id> <agent-id>` |
| Review the tools of an MCP server that wait for approval | `lumo mcp tools approve <server-id>` |
| Let each agent make at most 10 refunds per hour | `lumo limits set --action payments:refund --max-count 10 --window hour` |
| Check a signed export of action records on your own computer | `lumo records verify action-records.json` |
| Prove that the kill switch stops an agent | `lumo agents kill-switch test` |
| See your next step, and why LumoAuth refused a request | `lumo next` |
| See the security findings that need your attention | `lumo attention` |
| See what a user export of Auth0 or Clerk holds, without an account | `lumo migrate assess --from auth0 --file users.json` |
| Find a user | `lumo users list --search jane` |
| Let a user who lost their phone sign in and enroll a new factor | `lumo users tap jane@acme.com --reason "Lost phone; verified by video call"` |
| Require MFA, with 14 days for people to enroll | `lumo mfa policy set --requirement required --grace-days 14` |
| See how many people use each MFA factor | `lumo mfa coverage` |
| Send live webhook events to your laptop | `lumo tunnel --to http://localhost:3000/webhooks` |
| Send a failed webhook delivery again | `lumo webhooks deliveries replay <webhook-id> <delivery-id>` |
| Start a sandbox organization for a pull request | `lumo sandbox start --name pr-1234 --ttl-hours 24` |
| Start a Next.js app that signs in with your organization | `lumo init --framework next` |
| Check an Auth0 export before you import it | `lumo migrate auth0 --file users.json --dry-run` |
| Export the October audit log as CSV | `lumo logs export --export-format csv --from 2026-10-01 --to 2026-10-31` |
| Find the failed sign-ins of a person | `lumo logs list --event-type login.failed --target <user-id>` |
| Call an Admin API endpoint that has no command | `lumo api GET /users --query search=jane` |

> [!TIP]
> Do you use a coding agent? Install the [`lumoauth-cli`](https://github.com/lumoauth/agent-skills/tree/main/skills/lumoauth-cli) skill with `npx skills add lumoauth/agent-skills --skill lumoauth-cli`. It teaches Claude Code, Cursor, Codex and other agents every `lumo` command, the JSON output and the exit codes.

### Two commands that need no account

Two commands work before you sign up. They need no `lumo login`, no API key and no organization.

- **`lumo mcp doctor <url>`** checks the authorization of an MCP server from the outside, as a client meets it. The server can be of any vendor. See [`mcp`](#mcp--mcp-servers).
- **`lumo migrate assess --from auth0|clerk --file <export>`** reads a user export of your identity provider and reports what it holds. It sends no request and writes no file. See [`migrate`](#migrate--assess-an-export-or-import-users).

## How `lumo` works with you

- **It checks the setup before you start.** `lumo doctor` tests the profile, the organization, the server, the credential and its scopes, and one real Admin API call. It prints the fix for each check that fails and exits with status 1, so you can run it in CI.
- **It keeps sessions short and narrow.** `lumo login` saves the session in a file that only you can read. Access tokens last one hour, and `lumo` refreshes them for you. Pass `--scope` to sign in with fewer permissions.
- **It asks before it removes access.** Commands that remove a factor or unlink an identity ask for confirmation in a terminal. Scripts must pass `--yes`.
- **Each error includes the fix.** An error comes with a hint, such as the exact `lumo login --scope …` command for a `403`. Each kind of error has its own [exit code](#use-lumo-from-a-coding-agent).
- **Its output fits scripts.** When the output goes to a pipe or a file, `lumo` prints JSON instead of a table.
- **Nothing is out of reach.** `lumo api` calls any Admin API endpoint, including endpoints that have no command yet.

## Install

| To | Run |
|---|---|
| Install on macOS or Linux with Homebrew | `brew install lumoauth/tap/lumo` |
| Install on Windows with Scoop | `scoop bucket add lumoauth https://github.com/lumoauth/scoop-bucket`, then `scoop install lumo` |
| Install on Windows with winget | `winget install --id LumoAuth.lumo` |
| Install on Linux, macOS or WSL without a package manager | `curl -fsSL https://raw.githubusercontent.com/LumoAuth/cli/main/install.sh \| sh` |
| Build with Go on any platform | `go install github.com/lumoauth/cli@latest` |
| Upgrade an installed `lumo` | `lumo upgrade` |

Each channel installs the same statically linked binary. Release archives exist for macOS (Apple silicon, Intel), Linux (x86_64, arm64, i386) and Windows (x86_64, i386). For Windows on Arm, use `go install`.

### Homebrew (macOS / Linux)

```bash
brew install lumoauth/tap/lumo
```

The tap is [`LumoAuth/homebrew-tap`](https://github.com/LumoAuth/homebrew-tap), and `lumo` is a cask. On macOS the cask removes the Gatekeeper quarantine attribute, so the unsigned binary runs without a warning. Homebrew also installs the shell completions for bash, zsh and fish. To upgrade, run `brew upgrade lumoauth/tap/lumo` or `lumo upgrade`.

### Scoop (Windows)

```powershell
scoop bucket add lumoauth https://github.com/lumoauth/scoop-bucket
scoop install lumo
```

The bucket is [`LumoAuth/scoop-bucket`](https://github.com/LumoAuth/scoop-bucket). To upgrade, run `scoop update lumo` or `lumo upgrade`.

### winget (Windows)

```powershell
winget install --id LumoAuth.lumo
```

Each release goes to [`microsoft/winget-pkgs`](https://github.com/microsoft/winget-pkgs/pulls?q=LumoAuth.lumo) as a pull request. You can install the release after Microsoft merges that pull request, usually within a few days. Until then, use Scoop or the direct download. To upgrade, run `winget upgrade --id LumoAuth.lumo` or `lumo upgrade`.

### Install script (Linux / macOS / WSL)

```bash
curl -fsSL https://raw.githubusercontent.com/LumoAuth/cli/main/install.sh | sh
```

The script needs no `sudo`. It does these steps:

1. finds your operating system and architecture
2. downloads the latest release
3. compares its SHA-256 with the release's `checksums.txt`, and stops on a mismatch
4. installs `lumo` in `~/.local/bin`
5. adds that folder to `PATH` for bash, zsh, fish or sh, if it is missing

Restart your shell, then run `lumo --version`. `LUMO_SKIP_CHECKSUM=1` turns off the checksum test. Do not use it.

macOS quarantines a binary that you install this way, because the binary is not notarized. Remove the attribute once, or use Homebrew:

```bash
xattr -d com.apple.quarantine ~/.local/bin/lumo
```

<details>
<summary><b>Direct download</b>: get an archive from the releases page and verify it yourself</summary>

<a name="direct-download"></a>

<br>

Each release on the [releases page](https://github.com/LumoAuth/cli/releases/latest) has one archive per platform and a `checksums.txt` file. The archive names have the form `lumo_<OS>_<Arch>`:

- `OS` is `Darwin`, `Linux` or `Windows`
- `Arch` is `x86_64`, `arm64` or `i386`
- Windows archives are `.zip` files, and the others are `.tar.gz` files

```bash
# Example: Linux x86_64
VERSION=$(curl -fsSL https://api.github.com/repos/LumoAuth/cli/releases/latest | grep tag_name | cut -d '"' -f4)
curl -fsSLO "https://github.com/LumoAuth/cli/releases/download/${VERSION}/lumo_Linux_x86_64.tar.gz"
curl -fsSLO "https://github.com/LumoAuth/cli/releases/download/${VERSION}/checksums.txt"
sha256sum --check --ignore-missing checksums.txt      # shasum -a 256 on macOS
tar -xzf lumo_Linux_x86_64.tar.gz lumo
install -m 0755 lumo ~/.local/bin/lumo
```

```powershell
# Example: Windows x86_64
Invoke-WebRequest https://github.com/LumoAuth/cli/releases/latest/download/lumo_Windows_x86_64.zip -OutFile lumo.zip
Expand-Archive lumo.zip -DestinationPath "$env:LOCALAPPDATA\Programs\lumo"
# then add that folder to your PATH
```

`lumo upgrade` also works for a binary that you placed by hand. It downloads and verifies the next release in the same way.

</details>

<details>
<summary><b><code>go install</code></b>: build from the module on any platform that Go supports</summary>

<a name="go-install"></a>

<br>

You need Go 1.22 or later. Go builds `lumo` for your platform, including platforms without a release archive, such as Windows on Arm.

```bash
go install github.com/lumoauth/cli@latest          # release 1.2.0: Go refuses later tags until the module path has their major version
go install github.com/lumoauth/cli@v1.1.0          # a specific version
```

The module root is the main package, so the binary in `$(go env GOPATH)/bin` is named `cli`. Rename it:

```bash
mv "$(go env GOPATH)/bin/cli" "$(go env GOPATH)/bin/lumo"
```

`lumo --version` prints `dev` for a `go install` build. Only the release pipeline adds the version, the commit and the date.

</details>

<details>
<summary><b>Build from source</b></summary>

<a name="build-from-source"></a>

<br>

```bash
git clone https://github.com/LumoAuth/cli.git && cd cli
go build -o lumo .

# Optional: install into $GOPATH/bin
go install .
```

</details>

### Shell completions

Homebrew installs the completions for you. For the other channels, generate them with `lumo`:

```bash
lumo completion bash | sudo tee /etc/bash_completion.d/lumo > /dev/null   # bash
lumo completion zsh > "${fpath[1]}/_lumo"                                 # zsh
lumo completion fish > ~/.config/fish/completions/lumo.fish               # fish
lumo completion powershell | Out-String | Invoke-Expression               # PowerShell
```

`lumo completion --help` has the full steps for each shell.

### Upgrading

```bash
lumo upgrade            # find the install channel and upgrade in place
lumo upgrade --check    # only report whether a newer version exists
lumo upgrade --exec     # upgrade without a confirmation prompt
```

`lumo upgrade` finds out how you installed `lumo` and upgrades through the same channel:

- **Homebrew, Scoop or winget:** `lumo` runs the package manager, so the package manager's records stay correct.
- **Install script or a binary that you placed by hand:** `lumo` downloads the release archive for your system, verifies it against `checksums.txt` and replaces the binary in one step.

On Windows, a running `lumo.exe` sometimes cannot be replaced. Then `lumo` saves the new version as `lumo.exe.new` and prints the steps to finish the upgrade.

## Sign in

`lumo` accepts two kinds of credentials. Both work with every command.

### Sign in with your browser

Use this method on your own computer.

```bash
lumo login --org acme-corp
```

What happens:

1. `lumo` asks for your region: United States (`app.lumoauth.dev`) or European Union (`eu.app.lumoauth.dev`). Pass `--base-url` or set `LUMOAUTH_URL` to skip this question.
2. `lumo` starts the OAuth device flow with `POST /orgs/{org}/api/v1/oauth/device_authorization`. It uses the first-party client `lumoauth-cli` and asks for the scopes `openid profile email admin`. When your organization does not allow `admin` for the CLI yet, `lumo` signs you in with the read scopes `admin:users:read`, `admin:clients:read`, `admin:agents:read` and `admin:analytics:read`, and prints how to allow `admin`.
3. `lumo` prints a user code and opens the verification page in your browser.
4. You approve the sign-in in the portal.
5. `lumo` saves the tokens and the granted scopes in `~/.lumoauth/credentials.yaml`, with file mode 0600.

Later commands use the saved token. An access token lasts one hour. `lumo` gets a new one with the 30-day refresh token before it expires, and once more when the server returns `401`.

```bash
lumo whoami    # profile, organization, credential, scopes and expiry (-o json for scripts)
lumo doctor    # checks the credential against the server
lumo logout    # removes the tokens of the active profile
```

**Scopes.** Every resource command needs the `admin` scope or a resource scope such as `admin:users:read`. The Admin API accepts a login token only when the token has one of these scopes *and* the signed-in user has the permission that the endpoint asks for (for example `users.view` for `lumo users list`). For a session with fewer permissions, ask for resource scopes:

```bash
lumo login --org acme-corp --scope openid,admin:users:read,admin:audit:read
```

A command that needs another scope fails with `403`. The error names the missing scope and the `lumo login --scope …` command that adds it.

On your first sign-in to an organization, LumoAuth creates a public OAuth client named `lumoauth-cli:<slug>`. The client allows the device code and refresh token grants. A new client allows `openid`, `profile`, `email`, the read scopes `admin:users:read`, `admin:clients:read`, `admin:agents:read` and `admin:analytics:read`, and a few resource scopes of earlier CLI versions. The last read scope is the one that `lumo next` and `lumo attention` need. It does not allow `admin`: a full administrator (a user with both `settings.manage` and `users.delete`) adds `admin`, or only the `admin:<resource>:<read|write>` scopes that the team needs. In the portal, open **Applications**, **Provided by LumoAuth**, **LumoAuth CLI (first-party)**, **Configuration**, **Allowed scopes**. The device flow already binds the approval to the user code, so the client does not use PKCE.

Until `admin` is allowed, `lumo login` signs you in with the read scopes and says what is missing. The commands that change something then answer `403`.

A client that LumoAuth created before a read scope existed gets that scope at your next `lumo login`, once. LumoAuth does not do this for a client whose list of scopes an administrator shortened, and it never adds a scope again that an administrator removed. `lumo login` then signs you in with the read scopes that the client still allows, or with `openid`, `profile` and `email` only, and the commands that need a missing scope answer `403`. Allow the scope and run `lumo login` again, or run `lumo logout` and use an [API key](#use-an-api-key-in-ci-and-scripts). `lumo` never leaves out a scope that you name with `--scope`: a scope that the client does not allow then fails with `invalid_scope` and a hint.

### Use an API key in CI and scripts

```bash
export LUMOAUTH_API_KEY=lmk_your_key_here
export LUMOAUTH_ORG_ID=acme-corp
lumo users list -o json
```

Create API keys in the portal at `https://app.lumoauth.dev/orgs/acme-corp/portal/settings/api-keys`. LumoAuth checks the scopes of a key for each resource:

- A key with `admin:users:read` can list users and do nothing else.
- A `:read` scope never allows a write.
- The key stops working when its creator is deactivated or loses `settings.manage`.

Create one key for each job. Give it only the [scopes](#api-scopes) that the job's commands need.

### Named profiles (multi-org)

With profiles, you can work in several organizations or regions without signing in again. Examples are two customer organizations, or one organization in the US and one in the EU.

```bash
lumo login --profile acme --org acme-corp        # first organization
lumo login --profile clientb --org clientb-corp  # second organization

lumo profile list                 # all profiles (* marks the active one)
lumo profile use acme             # change the active profile
lumo users list --profile clientb # run one command with another profile
LUMOAUTH_PROFILE=clientb lumo users list   # choose the profile with an environment variable (CI, direnv)

lumo profile show [name]          # show a profile (tokens masked)
lumo profile create staging --org acme-staging      # profile without tokens, for an API key
lumo profile delete clientb       # remove a profile and its tokens
```

Each profile keeps its own `org_id`, `base_url` and login tokens in `~/.lumoauth/credentials.yaml`. The `--profile` flag comes first, then `LUMOAUTH_PROFILE`, then `current_profile` in the credentials file. The `--org` flag still overrides the organization of the profile for one command.

`lumo` moves an older single-profile credentials file to the new format on first use. Your old credentials become the `default` profile, and `lumo` keeps the original file as `~/.lumoauth/credentials.yaml.bak`.

`lumo logout` signs out of the active profile only. Other profiles stay signed in.

### Configuration precedence

`lumo` takes the organization and the base URL from the first place that sets them:

| Priority | Source | Example |
|----------|--------|---------|
| 1 (highest) | Flags | `--org acme-corp --base-url https://eu.app.lumoauth.dev` |
| 2 | Environment variables | `LUMOAUTH_ORG_ID`, `LUMOAUTH_URL`, `LUMOAUTH_API_KEY` |
| 3 | Config file | `~/.lumoauth/config.yaml` |
| 4 (fallback) | Active profile | `~/.lumoauth/credentials.yaml` (from `lumo login`) |

The output format comes from `-o`, then `LUMOAUTH_OUTPUT_FORMAT`, then `format` in the config file. See [Output formats](#output-formats).

`lumo` chooses the **credential** separately:

1. the login token of the active profile, when that profile is for the organization that the command uses
2. otherwise, the API key
3. otherwise, the command stops with exit code 2 and a hint

So `lumo` never sends a login token to another organization by mistake. `lumo whoami` shows which credential the next command uses.

### Config file format

```yaml
# ~/.lumoauth/config.yaml: settings that you edit (no secrets)
org_id: acme-corp
base_url: https://app.lumoauth.dev   # or https://eu.app.lumoauth.dev
format: table                        # table, json or yaml
insecure: false
```

```yaml
# ~/.lumoauth/credentials.yaml: written by lumo login, logout and profile (mode 0600)
version: 2
current_profile: acme
profiles:
  acme:
    base_url: https://app.lumoauth.dev
    org_id: acme-corp
    access_token: eyJhbGciOi...
    refresh_token: ...
    expires_at: 2026-05-08T17:00:00Z
    token_type: Bearer
    scopes: [openid, profile, email, admin]
  clientb:
    base_url: https://eu.app.lumoauth.dev
    org_id: clientb-corp
    access_token: ...
```

Change the settings with these commands:

```bash
lumo config init          # answer questions to create the file
lumo config show          # print the current configuration
lumo config set org_id acme-corp
```

## Commands

Every command has the form `lumo <resource> <verb>`. For the full list, run `lumo --help` or `lumo <resource> --help`. `lumo --help` lists the commands in four groups, and the table below uses the same groups. The sections after it are ordered by task.

[Session and setup](#session-and-setup) · [Developer loop](#developer-loop) · [Organization](#organization) · [People and access](#people-and-access) · [Apps and agents](#apps-and-agents) · [Events](#events) · [Migration](#migration) · [Raw API access](#raw-api-access)

| Group in `lumo --help` | Commands |
|---|---|
| Agents and tools | [`agents`](#agents--ai-agents) · [`mcp`](#mcp--mcp-servers) · `approvals` · `limits` · `records` · `jit` · `tether` · [`next`](#next--your-next-step) · [`attention`](#attention--security-findings) · [`init`](#init--create-a-starter-project) |
| People and applications | [`users`](#users) · [`groups`](#groups) · [`roles`](#roles) · [`permissions`](#permissions) · [`identities`](#federated-identities-saml--openid-connect--ldap) · [`apps`](#apps--oauth-applications) · [`sessions` / `tokens`](#sessions--tokens) · [`mfa`](#mfa--mfa-policy-and-coverage) · [`social`](#social--social-login-providers) |
| Organization | [`org`](#org--organization-profile-and-settings) · [`settings`](#settings) · [`logs`](#logs--audit-logs) · [`webhooks`](#webhooks) · [`tunnel`](#tunnel--forward-webhooks-to-localhost) · [`sandbox`](#sandbox--sandbox-organizations) · [`migrate`](#migrate--assess-an-export-or-import-users) · [`api`](#api) |
| This tool | [`login`](#login--logout--whoami) · `logout` · `whoami` · [`doctor`](#doctor) · [`profile`](#profile--named-credential-profiles) · [`config`](#config-file-format) · [`upgrade`](#upgrade) · [`completion`](#shell-completions) |

### Global flags

```
--api-key string    Organization API key lmk_… (overrides LUMOAUTH_API_KEY)
--org string        Organization slug (overrides LUMOAUTH_ORG_ID and the active profile; --org-id still accepted)
--base-url string   Base URL (overrides LUMOAUTH_URL)
--profile string    Named credentials profile (overrides LUMOAUTH_PROFILE and current_profile)
-o, --output string Output format: table, json, yaml (default: table in a terminal, json when piped)
--insecure          Skip TLS verification (local dev only)
-q, --quiet         Suppress non-essential output
-v, --verbose       Enable verbose output
```

### Session and setup

Sign in, check the setup, switch between organizations and keep `lumo` up to date.

#### `login` / `logout` / `whoami`

```bash
lumo login [--org acme-corp] [--base-url https://eu.app.lumoauth.dev] [--scope openid,admin:users:read] [--profile name] [--no-browser] [--insecure]
lumo logout
lumo whoami [-o json]
```

- `--scope` asks for fewer scopes. The default is `openid,profile,email,admin`.
- `--no-browser` prints the verification URL and does not open a browser. Use it on a remote or headless machine.
- `--profile` signs in to a named profile, and creates the profile if it is new.
- `logout` signs out of the active profile only.
- `whoami` shows the credential that the next command sends and, for a login token, its scopes.

#### `doctor`

```bash
lumo doctor            # ✓ or ✗ for each check, with the fix for each failure
lumo doctor -o json    # {"ok": bool, "checks": [...]}, exit code 1 when a check fails
```

`lumo doctor` checks the active profile, the organization, the server (with OIDC discovery), the credential and its scopes, and one real Admin API call. Run it after `lumo login`, after you create an API key, and in CI before the real work.

When LumoAuth refused a request of your organization, or when a part of the setup stopped working, `doctor` adds the line `next step` with the cause and the fix. The line is a warning and does not change the exit code. `doctor` adds no line when the credential lacks the scope `admin:analytics:read`.

#### `next` — Your next step

```bash
lumo next              # the next step that the home page of the portal shows you
lumo next --json       # the answer of the API, the same as -o json
```

`lumo next` prints your next step and up to two other things that are worth a look. When LumoAuth refused a sign-in, a token request or a connection, the step explains it: the cause, the fix, what the request sent next to what is registered, and the page of the portal where you change it.

- A fact that is marked `(from the request)` came with the refused request. Compare it with the registered value before you copy it into a setting.
- With an API key you see the steps of the account that created the key. A step that you hid in the portal is still listed for a key.
- The command changes nothing. It needs the scope `admin:analytics:read` and one permission to look at something in the portal. A new sign-in with `lumo login` carries this scope, or `admin`, which includes it. A sign-in with read scopes from before `admin:analytics:read` existed lacks it: run `lumo login` again.
- `lumo mcp test` prints the same explanation in two lines when its request is refused and the step is about that MCP server or that agent.

#### `profile` — Named credential profiles

```bash
lumo profile list                # all profiles; * marks the active one
lumo profile use <name>          # set the active profile
lumo profile show [name]         # profile details (tokens masked)
lumo profile create <name> [--org slug] [--base-url url] [--use]
lumo profile delete <name> [-f]
```

For the full workflow, see [Named profiles](#named-profiles-multi-org).

#### `upgrade`

```bash
lumo upgrade [--check] [--exec]
```

`lumo upgrade` uses the channel that installed `lumo`. See [Upgrading](#upgrading).

### Developer loop

Try a change in a sandbox organization, receive webhooks on your laptop and start a new app.

#### `sandbox` — Sandbox organizations

```bash
lumo sandbox start [--name pr-1234] [--ttl-hours 24]
lumo sandbox list
lumo sandbox stop sandbox-pr-1234-7a3b21
```

A sandbox is a separate organization with its own slug. Use it for branch previews, pull request environments or experiments. Each sandbox has a time to live: 24 hours by default, 7 days (168 hours) at most. For a longer `--ttl-hours`, `lumo sandbox start` says that the sandbox ends after 168 hours. A daily cleanup job deletes each sandbox after its time to live ends.

`lumo sandbox start` prints the slug of the sandbox. A new sandbox holds an administrator role, a signing key, a Starter App client and one API key that can administer it. It holds no user who can sign in, and your own login or API key does not reach into it. `lumo sandbox start` saves the sandbox's API key as a profile that is named after the sandbox, so every command works when you pass `--org <sandbox-slug>` (for example `lumo --org <sandbox-slug> users create --email dev@example.com`). With `-o json` the command prints the server's answer, which contains the key once in `data.api_key`. To delete a sandbox early, run `lumo sandbox stop`, which also removes the saved key. Only its owner, the user who created it, can delete it.

A sandbox uses the plan of the organization that created it and cannot create sandboxes itself.

To start sandboxes, your organization needs the **Developer sandboxes** add-on ($199/month, Business plan only, up to 10 live sandboxes for each owner). Without the add-on, `sandbox start` fails with `403 feature_not_in_plan`, and `lumo` prints the billing page where an administrator can add it. `sandbox list` and `sandbox stop` work without the add-on, so you can always delete existing sandboxes.

The command was named `lumo dev`. The old name still works with the same sub-commands and flags. It prints one line on standard error that names the new command, and `lumo --help` does not list it:

```console
$ lumo dev list
Note: 'lumo dev list' is now 'lumo sandbox list'. The old name still works.
No active sandboxes.
```

`npx lumoauth dev` is another tool: it protects an MCP server on your own computer and needs no sandbox.

#### `tunnel` — Forward webhooks to localhost

```bash
lumo tunnel --to http://localhost:3000/webhooks
lumo tunnel --to http://localhost:8000/hooks --filter user.created --filter user.deleted
```

`lumo tunnel` works like `stripe listen --forward-to`:

1. `lumo` asks the server to register a temporary `tunnel://<session>` webhook for all events (`*`).
2. `lumo` opens an SSE stream of the deliveries for that webhook.
3. `lumo` sends each event as a POST to the `--to` URL: the same request as a real delivery, with the `{event, timestamp, tenant, data}` envelope as the body (byte for byte) and the `X-LumoAuth-Event`, `X-LumoAuth-Delivery`, `X-LumoAuth-Timestamp` and `X-LumoAuth-Signature` headers. The signature is made with the tunnel's own signing secret, which `lumo tunnel` prints once when it opens (`Signing secret: …`). Give that secret to your handler, and it verifies tunnel events as it verifies real ones. Each tunnel has a new secret, and the timestamp is the server's signing time.

   An event that the server stored without its request (a LumoAuth server that does not sign tunnel events yet) goes out unsigned, with the event's data only as the body, and `lumo` marks it `unsigned` in its output.
4. When you press Ctrl+C, `lumo` stops at once and the server deletes the tunnel webhook.

The stream has no time limit of its own. The server ends each stream after 10 minutes and sends a heartbeat about every 15 seconds while no event arrives. `lumo` connects again when the server ends the stream, or when the stream stays silent for 45 seconds.

#### `init` — Create a starter project

```bash
lumo init                                  # on a terminal: choose from a list, Enter takes next-agent
lumo init --framework next-agent [--dir ./my-agent] [--org acme-corp]
lumo init --framework mcp-ts
lumo init --framework mcp-python
lumo init --framework agent
lumo init --framework next [--dir ./my-app] [--org acme-corp] [--client-id lumo_...] [--sdk-path ~/src/lumoauth]
lumo init --framework express
lumo init --framework fastapi
lumo init --framework go
```

`lumo init` creates a small project that already works with your organization. Its environment file has the organization slug and the base URL that the other commands use (see [Configuration precedence](#configuration-precedence)). With `--client-id`, a sign-in starter also has the OAuth client ID.

The list and the help show the starters for agents and MCP servers first. Without `--framework`, `lumo init` asks on a terminal, and Enter takes `next-agent`.

| Framework | What you get |
|---|---|
| `next-agent` | A Next.js agent in TypeScript. A person signs in, and the agent asks LumoAuth before each action. LumoAuth answers allowed, blocked, or ask a person |
| `mcp-ts` | An MCP server in TypeScript (Express and the MCP TypeScript SDK) with two tools, protected by `@lumoauth/mcp` |
| `mcp-python` | An MCP server in Python (FastMCP) with four tools, protected by `lumoauth-fastmcp` |
| `agent` | A Python agent with no stored secret. It signs in with the key of `lumo agents enroll`, asks LumoAuth about two actions, and ends at the one that LumoAuth refuses |
| `next` | Next.js 16 (App Router) and `@lumoauth/nextjs`, with `<SignIn />` and `<UserButton />` in place |
| `express` | Express and the `@lumoauth/express` middleware, with a session cookie and a `requireAuth` example |
| `fastapi` | FastAPI and the `lumoauth.fastapi` router, with a `get_current_user` dependency |
| `go` | Go (chi) and the `lumo-auth-go` middleware (`github.com/lumoauth/lumo-auth-go/v3`), with an encrypted session cookie and a `RequireAuth` example |

`next-agent`, `mcp-ts` and `mcp-python` are copies of the starters at [examples.lumoauth.dev/starters](https://examples.lumoauth.dev/starters/). `lumo init` writes the organization and the address of LumoAuth into `.env.example` and into the file that the project reads: `.env`, or `.env.local` for `next-agent`. These three starters need no OAuth client ID from `lumo init`. The README of each project names what it needs from the portal.

For `next-agent`, the next step is `npx lumoauth init` in the folder of the project. It reads the organization from `.env.local`, registers the agent, and adds the other entries.

```console
$ lumo init --framework mcp-ts --dir invoices --org acme-corp
ok     .env
ok     .env.example
ok     README.md
ok     .gitignore
ok     package.json
ok     src/server.ts
ok     tsconfig.json

✓ Scaffolded MCP server in TypeScript (Express + MCP TypeScript SDK) behind LumoAuth
  Wrote 7 file(s), skipped 0 in /home/jane/src/invoices

  LumoAuth packages: from the package registry.

Next steps:
  1. Register the server and create its key (README.md, "Register the server"), or:
     lumo mcp servers create --org acme-corp --name Invoices --resource-uri http://localhost:3000/mcp --scopes invoices:read --basic-scopes invoices:read --tool-preset read_everyone --issue-server-key
  2. Set LUMOAUTH_MCP_SERVER_ID and LUMOAUTH_MCP_SERVER_KEY in .env. The organization and the address of LumoAuth are set.
  3. cd invoices && npm install && npm run dev
  4. Check it from the outside: lumo mcp doctor http://localhost:3000/mcp
```

The other starters install the SDK from its public registry: npm, PyPI or the Go proxy. To work on the SDK itself, pass `--sdk-path` or set `LUMOAUTH_SDK_PATH`. Point it at a LumoAuth source checkout, the folder that holds `sdk-js`, `sdk-python` and `sdk-go`. The project then installs the SDK from those local sources. The three starters from the examples always install the published packages.

`lumo init` does not change existing files unless you pass `--force`.

The Starter App of your organization already allows the addresses of the sign-in starters (`next`, `express`, `fastapi`, `go`): the redirect URI `http://localhost:3000/auth/callback`, and the post-logout redirect URI `http://localhost:3000/`, so that **Sign out** comes back to the app. Register both on an OAuth client of your own. The README of each starter shows where.

Another site cannot sign a person out of the Express, FastAPI and Go starters: a link there leads to a page that asks first, and a form there gets `403`.

Settings for production, in `.env`:

- `APP_URL` is the public address of the app. The session cookie is limited to HTTPS unless the address is `http://localhost`.
- `TRUST_PROXY` (Express) names the proxy that ends HTTPS in front of the app: its address, or the number of proxies. With FastAPI, pass `--forwarded-allow-ips` to Uvicorn.
- `SIGNOUT_ALLOWED_ORIGINS` (Go) lists other trusted origins whose pages may POST a sign-out. It is empty by default.

### Organization

The organization profile, its settings, the MFA policy, the security findings and social login.

#### `attention` — Security findings

```bash
lumo attention [--status open|expected|resolved] [--severity critical|high|medium|low] [--limit 25] [--page 1]
lumo attention show <finding-id>
lumo attention summary
```

`lumo attention` lists the findings of "Needs attention" in the portal: changes that widened access, and settings that are weaker than they should be. The most severe finding comes first.

- You see a finding when you hold the permission for the thing that it is about. When the organization has other administrators, a change that you made yourself is shown to them.
- `show` prints the facts of one finding and what you can do about it. For a remedy that the Admin API can do, it prints the `lumo api` call. For a remedy that only the portal offers, it prints the page.
- `summary` prints the security score, what would raise it and the number of open findings by severity. The score needs the permission `settings.view`.
- Every command takes `--json`. You answer a finding (expected, or handled) in the portal.

#### `org` — Organization profile and settings

```bash
lumo org get
lumo org update --name "ACME Corporation"
lumo org update --set timezone=Europe/Berlin --set allow_root_admin_login=false
lumo org update --set security.dpop_require_nonce=true
```

You can change only the documented settings keys that are not security-sensitive. For any other key, `lumo` lists the rejected keys and saves nothing. Dotted keys nest, and keys with object values merge one key at a time.

#### Settings

```bash
lumo settings get general
lumo settings get auth
lumo settings get branding
lumo settings get all

lumo settings update org --set name="Acme Corp"
lumo settings update auth --set session_timeout=86400 --set password_min_length=12
lumo settings update branding --set primary_color="#5865F2" --set logo_url="https://example.com/logo.png"
lumo settings update scim --data '{"allow_user_deletion": false}'
```

The areas are `general`, `authentication` (`auth`), `security`, `email`, `branding`, `scim` and `organization` (`org`). You can repeat `--set key=value`, and dotted keys nest. The MFA requirement and factors are no longer `auth` settings. Use `lumo mfa policy set`.

#### `mfa` — MFA policy and coverage

```bash
lumo mfa policy get
lumo mfa policy set --requirement required --grace-days 14
lumo mfa policy set --allowed-factors passkey,push,totp --min-tier-login 4 --min-tier-step-up 3
lumo mfa policy set --trusted-device-days 30 --required-factors 1 \
  --email-otp-counts=false --passwordless-passkey --block-voip
lumo mfa policy set --data '{"sms_country_denylist":["XX"]}'   # fields without a flag
lumo mfa coverage                # enrolled %, by factor type and tier, grace-period counts
lumo mfa coverage -o json
```

- `--requirement` is `off`, `optional`, `required` or `risk_based`.
- `--allowed-factors` takes `passkey,push,totp,sms_otp,email_otp`.
- `policy set` sends only the flags that you pass, as a partial update.
- Tiers go from 1 (strongest, passkey) to 4 (basic, SMS or email).

#### `social` — Social login providers

```bash
lumo social list
lumo social get <id>
lumo social create --provider google --client-id <id> --client-secret <secret> [--name "Google"] [--scopes openid,profile,email] [--enable]
lumo social delete <id> [--yes]
```

`social create` adds the provider in the disabled state. Pass `--enable` to show it on the sign-in page at once. Without `--name`, the display name is the provider type with a capital letter, such as `Google`. Without `--scopes`, LumoAuth asks the provider for `openid`, `profile` and `email`.

### People and access

Users, their sign-in factors and external identities, and the roles, groups and permissions that control access.

#### Users

```bash
lumo users list [--search "john"] [--role admin] [--blocked] [--page 1] [--limit 25]
lumo users get <user-id-or-email>
lumo users create --email user@example.com [--name "John Doe"] [--password pw] [--roles admin,editor]
lumo users update <id> [--name "New Name"] [--email new@email.com] [--mfa-challenge <id>]
lumo users delete <id> [--yes]
lumo users block <id>
lumo users unblock <id>
lumo users set-password <id> --password "newpassword" [--mfa-challenge <id>]

lumo users authenticators list <user-id-or-email>          # ID, type, name, state, tier, default, last used, status
lumo users authenticators remove <user-id> <authenticator-id> [--yes]   # for example totp:12, a lost phone
lumo users tap <user-id-or-email> --reason "Lost phone; verified by video call" [--ttl 60] [--multi-use] [--mfa-challenge <id>]

lumo users roles get <user-id>
lumo users roles set <user-id> --roles admin,editor
lumo users groups get <user-id>
lumo users groups set <user-id> --groups team-a,team-b
```

Administrators cannot turn MFA off for a user. `lumo users mfa-reset` is deprecated and fails without a call to the server.

For a user who is locked out, issue a **temporary access code** with `lumo users tap`:

- The code replaces the second factor once. With `--multi-use`, it works until it expires.
- With the code, the user can only sign in and enroll a new factor.
- `lumo` prints the code exactly once.
- The reason is required. LumoAuth writes it to the audit log and shows it to the user.

When you use a `lumo login` session, the server also asks for a new MFA check of your own. Pass the ID of an approved `step_up` challenge with `--mfa-challenge`. API keys do not need it.

The same holds for `lumo users set-password` and for `lumo users update --email`. A new email address is a new way to sign in to the account. The other fields of `lumo users update` do not need the challenge. `lumo users update` does not set a password.

`lumo users authenticators remove` revokes one factor. In a terminal it asks for confirmation; scripts must pass `--yes`. If MFA is required, the user enrolls again at the next sign-in.

#### Federated identities (SAML / OpenID Connect / LDAP)

```bash
lumo users identities list <user-id-or-email>                     # SAML IdP + NameID, OpenID Connect connection + subject, LDAP directory + DN, social links
lumo users identities link <user> --saml-idp <idp-id> --name-id <nameid> [--mfa-challenge <id>]
lumo users identities link <user> --oidc-idp <connection-id> --subject <subject> [--mfa-challenge <id>]
lumo users identities link <user> --ldap-config <id> [--dn "uid=jane,ou=people,dc=acme,dc=com"] [--ldap-only] [--mfa-challenge <id>]
lumo users identities unlink <user> --type saml|oidc|ldap|social [--yes] [--mfa-challenge <id>]

lumo identities legacy-saml [--idp <idp-id>]                      # users with a legacy bare-NameID SAML link
lumo identities legacy-saml --idp <idp-id> --relink --dry-run     # preview
lumo identities legacy-saml --idp <idp-id> --relink [--user <id> ...] --yes
```

A link sets which external identity signs in as the user. So when you link or unlink an identity, LumoAuth signs the user out everywhere, sends them an email and writes an audit event (`identity.link.created`, `identity.link.removed` or `identity.link.bulk_relinked`). You cannot change the links of an account that has permissions that you do not have.

- `--subject` is the value of the OpenID Connect connection's user identifier claim for the user. A person signs in through an enterprise OpenID Connect connection only after this link exists.
- Without `--dn`, the server looks up the directory entry by the user's email, then by the username.
- `--ldap-only` also turns off the local password.
- A `409` (`identity_conflict`) means that another user already has that identity, or that the user has a link to another federated source. Unlink that source first.
- With a `lumo login` session, pass an approved `step_up` challenge with `--mfa-challenge`. API keys do not need it.

Some SAML links are older than the binding to one IdP. While the organization has more than one SAML IdP, LumoAuth refuses these users at SAML sign-in. `lumo identities legacy-saml` lists these users, each with the IdP whose allowed email domains match them. `--relink` binds them to that IdP: all the users that the domains match, or only the users that you name with `--user`.

#### Roles

```bash
lumo roles list
lumo roles get <id-or-slug>
lumo roles create --name "Editor" [--slug editor] [--description "..."] [--permissions doc.edit,doc.view]   # without --slug the slug comes from the name
lumo roles update <id> [--name "New Name"] [--permissions p1,p2]
lumo roles delete <id> [--yes]
```

`--permissions` replaces all the permissions of the role. LumoAuth keeps each permission of the role that you cannot grant yourself. A slug that does not exist, or a permission that the role does not hold yet and that you cannot grant, refuses the whole change: nothing is changed, and `lumo` prints the reason. On `roles create`, the same refusal means that no role is created.

#### Groups

```bash
lumo groups list [--search "engineering"]
lumo groups get <id-or-slug>
lumo groups create --name "Engineering" [--description "..."]
lumo groups update <id> [--name "New Name"]
lumo groups delete <id> [--yes]

lumo groups members list <group-id>
lumo groups members add <group-id> --users user1,user2
lumo groups members remove <group-id> --users user1,user2

lumo groups roles get <group-id-or-slug>                                   # alias: list
lumo groups roles set <group-id-or-slug> --roles invoice-approver,report-viewer   # replaces the group's roles
lumo groups roles add <group-id-or-slug> <role-id-or-slug>
lumo groups roles remove <group-id-or-slug> <role-id-or-slug>
```

Every member of a group holds the group's roles. You can give a group only a role whose permissions you may grant; otherwise the server answers `403` and changes nothing. `roles set` keeps the roles that you could not grant on the group.

#### Permissions

```bash
lumo permissions list
lumo permissions get <id-or-slug>
lumo permissions create --slug "document.edit" [--name "Edit Documents"]
lumo permissions update <id> [--name "New Name"]
lumo permissions delete <id> [--yes]
```

### Apps and agents

OAuth applications, AI agents, MCP servers, and the sessions and tokens that they hold.

#### `apps` — OAuth applications

```bash
lumo apps list [--search "my-app"]
lumo apps get <client-id>
lumo apps create --name "My App" [--type web|spa|native|m2m] [--redirect-uris http://localhost:3000/callback]
lumo apps update <id> [--name "Updated App"]
lumo apps delete <id> [--yes]
lumo apps rotate-secret <id>
```

`--type` decides the kind of client. `web` (the default) is a confidential client with a client secret. `spa` and `native` are public clients: they have no secret and sign in with PKCE. `m2m` is a confidential client with the client credentials grant. `apps create` prints the client secret once, also in a table, so store it at once.

#### `agents` — AI agents

```bash
lumo agents list [--search "assistant"]
lumo agents get <agent-id>
lumo agents enroll --name "My Agent" --capabilities documents:read       # an identity on this machine, no stored secret
lumo agents enrollments                                                  # the agents that are enrolled on this machine
lumo agents enrollments delete <agent-id> [--yes]
lumo agents create --name "My Agent" [--capabilities documents:read]     # without --type: the same as enroll
lumo agents create --name "Release bot" --type workload --workload-provider github \
  --workload-identity "github:$GITHUB_REPOSITORY:$GITHUB_REF"            # CI: workload identity, nothing stored
lumo agents create --name "My Agent" --type api_key [--key-expires-in-days 90]
lumo agents budget show|set|clear <agent-id>                             # limits on calls, tokens and cost
lumo agents update <id> [--name "Updated Agent"] [--key-expires-in-days 90]
lumo agents delete <id> [--yes]
lumo agents stops list [--agent <agent-id>]                              # the stops of agents, newest first
lumo agents stops show <stop-id>                                         # the containment report of one stop
lumo agents stops rules show                                             # the automatic stop rules
lumo agents stops rules set <rule> [--threshold 15] [--response alert|suspend] [--enabled=false]
lumo agents kill-switch test [--last]                                    # prove the stop on a test agent
lumo agents suspend <id>      # status suspended (the API's POST /agents/{id}/disable)
lumo agents deactivate <id>   # status inactive (POST /agents/{id}/deactivate)
lumo agents enable <id>       # back to active (alias: activate)
lumo agents rotate-credentials <id> [--key-expires-in-days 90 | --key-expires-at 2027-03-31 | --key-never-expires]
lumo agents token <id> [--ttl 3600] [--scopes a,b] [--resource https://mcp.example.com/mcp]   # get a bearer token for a test
lumo agents identity-providers list|show|add|update|remove               # users from your identity provider, see below
```

`agents enroll` gives an agent an identity without an API key or a client secret. The machine creates a key pair. The command prints a link, a code and the fingerprint of the key. A person who is signed in to the organization opens the link, compares the fingerprint and approves. The private key stays in a file under `~/.lumoauth/agents/` that only your account can read, and `lumo` never prints it. The tokens of an enrolled agent are bound to a key (DPoP).

`agents create` without `--type` does the same. In a script, where nobody can approve a code, it stops and prints the command for workload identity. A stored secret is created only when you name it: `--type api_key` or `--type client_secret`. The other identity types are `workload`, `aauth`, `private_key_jwt` and `custom`.

`agents stops show` prints what a stop ended, where it holds, and until when a token of the agent can still be accepted. It exits with status 1 when LumoAuth admitted a request of the agent after the stop. `agents kill-switch test` runs the stop on a test agent that LumoAuth creates and deletes, and it exits with status 1 when a step fails.

`suspend` and `deactivate` both switch the agent off at once and revoke every live credential, token and grant of it. They record a different status: `suspend` sets `suspended` (stop an agent now, for example during an incident), `deactivate` sets `inactive` (take an agent out of use, as the dormancy rule does). `enable` brings either back. `lumo agents disable` is deprecated: it deactivates (status `inactive`), while the API's `/disable` route suspends.

Set the lifetime of the agent's API key with one of three flags:

- `--key-expires-in-days`: 1 to 3650 days; 180 is the recommended value
- `--key-expires-at`: a date, which lasts to the end of that day in UTC, or an RFC 3339 time
- `--key-never-expires`

The effect of the flag depends on the command:

- On `create --type api_key`, it sets the lifetime of the new agent's key. Without a flag, the key expires after 180 days.
- On `update`, it changes the lifetime of the current key.
- On `rotate-credentials`, it sets the lifetime of the new key. Without a flag, the new key keeps the current expiry date. If that date is in the past, the new key gets 180 days.

#### `agents identity-providers` — users from your identity provider

Your users keep signing in with the identity provider that you already have, for example Clerk, Auth0 or Supabase. A registration tells LumoAuth to accept a token of that provider as proof of the user that an agent acts for. The agent exchanges the token at the token endpoint of your organization (OAuth token exchange, RFC 8693). It gets a LumoAuth access token that names the user as `sub` and the agent as `act`. No user is moved and no password changes. The feature is called **Users from your identity provider**, and the guide is at [docs.lumoauth.dev/agents/users-from-your-identity-provider](https://docs.lumoauth.dev/agents/users-from-your-identity-provider).

```bash
lumo agents identity-providers list
lumo agents identity-providers show <id>
lumo agents identity-providers add --preset clerk|auth0|supabase|firebase|cognito|entra|okta|custom --issuer <iss> \
  --audience <aud> --scope <scope> [--agent <agent-id>] [--name "Acme sign-in"] \
  [--jwks-uri <url> | --jwks-file <file> | --keys-from-metadata] \
  [--authorized-party <azp>] [--required-claim <claim>=<value>] \
  [--max-token-age 600] [--token-lifetime 900] [--max-users 1000] [--display-claim email] [--disabled]
lumo agents identity-providers update <id> [--add-agent <agent-id>] [--remove-agent <agent-id>] [--no-agents] \
  [--enable | --disable] [--clear-authorized-parties] [--clear-required-claims]   # and every flag of add but --preset and --disabled
lumo agents identity-providers remove <id> [--yes]
```

The group also answers to `lumo agents idp`. A registration has an id, which is the number in the first column of `list`.

```console
$ lumo agents identity-providers add --preset clerk --issuer https://clerk.acme.com \
    --audience https://api.acme.com --agent agt_c8ed16883d441af8 --scope tickets:read
✓ Identity provider 10 registered: Clerk
  Issuer:       https://clerk.acme.com
  Keys:         https://clerk.acme.com/.well-known/jwks.json
  Audiences:    https://api.acme.com
  Agents:       agt_c8ed16883d441af8
  Scopes:       tickets:read
About Clerk tokens:
  - Register the Frontend API URL of your Clerk instance as the issuer. Copy the "iss" value of one of your session tokens.
  - A default Clerk session token has no "aud" claim. Create a JWT template in Clerk that sets "aud", and send a token made from that template.
  - Clerk session tokens live for 60 seconds. Exchange the token at once.

$ lumo agents identity-providers list
ID  NAME   ISSUER                  KEYS      AGENTS  USERS  ENABLED
──  ─────  ──────────────────────  ────────  ──────  ─────  ───────
10  Clerk  https://clerk.acme.com  jwks uri  1       0      yes
```

What `add` needs:

- **`--issuer`** is the `iss` value of your tokens, character for character. A slash at the end counts.
- **The keys** that sign the tokens. A preset fills the JWKS address from the issuer, so most registrations need no key flag. `firebase` and `custom` have no such address: give `--jwks-uri`, `--jwks-file` (a file with a JWKS of public keys, `-` for standard input) or `--keys-from-metadata` (LumoAuth reads the address from the OpenID Connect metadata of the issuer). A key flag always comes before the address of the preset.
- **`--audience`**, at least one. LumoAuth refuses a token without `aud`, and it compares the whole string. Repeat the flag for a second audience.
- **`--agent`**: the agents that may exchange a token of this provider. Each agent also needs **Act on behalf of users** switched on. Without `--agent` the registration is stored and no agent can use it yet.
- **`--scope`**, at least one: the most that an agent gets for such a user. The agent's own capabilities still limit each token. A wildcard is not accepted.

A preset also prints what to know about the tokens of that provider, for example that a default Clerk session token has no `aud` claim. `lumo agents identity-providers add --help` lists each preset with the form of its issuer.

`update` changes only the parts that you name. A list flag replaces the whole list, so `--audience` with one value leaves one audience. `--add-agent` and `--remove-agent` change one agent and keep the others. A change of the keys, the audiences, the authorized parties, the required claims or the scopes ends the tokens that agents hold for the users of the provider, and so does `--disable`. Taking an agent off the list ends the tokens that this agent holds for them. The command prints how many tokens it ended.

`remove` ends the tokens that agents hold for the users of the provider. The accounts that LumoAuth created for those users stay in the users list, and a later registration of the same issuer starts with new accounts. To stop the exchange and keep the registration, use `update <id> --disable`. On a terminal `remove` shows the registration and asks first. In a script it needs `--yes`.

> [!IMPORTANT]
> `add`, `update` and `remove` need an organization [API key](#use-an-api-key-in-ci-and-scripts) with the scope `admin:external-users:write`. For a signed-in person the server asks for a sign-in in the last 10 minutes, and a `lumo login` token does not state when the person signed in. The server answers such a token with `401 insufficient_user_authentication`. A stored sign-in comes before an API key, so run `lumo logout` first. `list` and `show` work with an API key and with a `lumo login` token that has the scope `admin:external-users:read`.

The plan of the organization sets how many identity providers it can have registered at one time. At the limit, `add` and `update --enable` change nothing and say the number:

```text
Error: The plan of this organization includes 1 registered identity provider, and 1 is registered. Nothing was registered.
Hint:  Remove a registration that you no longer use with 'lumo agents identity-providers remove', or see what each plan includes at https://app.lumoauth.dev/orgs/acme/portal/billing
```

When the server refuses a value, the command names the flag to correct:

```text
Error: The agent "Invoice Reconciliation Agent" may not act on behalf of users. Switch that on for the agent first. (HTTP 400 invalid_request)
  Next: correct --agent and run the command again. Nothing was registered.
```

#### `mcp` — MCP servers

```bash
lumo mcp servers                       # list registered MCP servers (transport, scopes, basic scopes); also: mcp servers list
lumo mcp servers get <server-id>
lumo mcp servers create --name "Invoices" --resource-uri https://invoices.example.com/mcp \
  [--endpoint-url <url>] [--scopes invoices:read,invoices:refund] [--basic-scopes invoices:read] \
  [--token-lifetime 600] [--require-dpop] [--require-pkce=false] [--require-resource-param=false] \
  [--transport http_streamable|http_sse|stdio] [--auth-mode oauth|none] \
  [--per-tool-grants=false] [--tool-preset read_everyone|writes_ask|block_destructive|block_admin] [--tool-pinning enforce|record|develop] \
  [--issue-server-key] [--allowed-client <client-id>]
lumo mcp servers update <server-id> [--require-dpop] [--allowed-client <client-id>] [--status active|inactive]   # only the flags that you pass change
lumo mcp servers delete <server-id> [--yes]
lumo mcp servers key create <server-id>                 # prints the server key once, as export LUMOAUTH_MCP_SERVER_KEY=…
lumo mcp servers key delete <server-id> [--yes]
lumo mcp tools list <server-id> [--state waiting] [--definitions]   # the tools that the server reported
lumo mcp tools approve <server-id> [--tool <name>=<hash>] [--reviewed <file>] [--all --waiting-version <hash>]
lumo mcp tools kind <server-id> <tool> --kind read|write|execute|external|destructive|admin|default
lumo mcp grants preset list|apply|remove <server-id> [<preset>...]  # rules for kinds of tools
lumo mcp doctor <resource-url> [--agent <agent-id>] [--interactive] [--check-expiry] [--json]   # check the authorization from the outside
lumo mcp grants list|set|remove <server-id> [<agent-id>]   # the tools that an agent may call; 'grants users' for a person
lumo mcp discovery <server-id>         # print the server's protected resource metadata
lumo mcp test <server-id> <agent-id> [--protocol-version auto|2026-07-28|2025-11-25|2025-06-18|2025-03-26]   # get an agent token for the server and call it
lumo mcp check-tool <server-id> <tool> --subject agent:<agent-id> [--no-count]   # asks with LUMOAUTH_MCP_SERVER_KEY
```

`mcp test` gets a token with the server's Resource URI as its audience. Then it sends one stateless MCP 2026-07-28 request, `tools/list` by default. The request has the `MCP-Protocol-Version` and `Mcp-Method` headers, and the protocol version in `_meta`.

A server that does not speak 2026-07-28 refuses that request. A server on `@modelcontextprotocol/sdk` 1.x, for example, answers `400 Unsupported protocol version` and lists the versions that it speaks. `mcp test` then takes the newest of those versions that `lumo` speaks too (2025-11-25, 2025-06-18 or 2025-03-26), runs the `initialize` handshake, uses the version that the server answers, and sends the request in the session that the server opened. Pass `--protocol-version <version>` to use one version only.

`mcp test` requests the token as the agent. For an agent that was enrolled on this machine it signs the request with the stored key, creates a DPoP key, and sends a proof with the token request and with every MCP request. For an agent with a client secret in `LUMOAUTH_AGENT_CLIENT_SECRET` it does the same. Otherwise the Admin API creates the token. When the server or the agent requires DPoP, the CLI creates a key in memory, asks for a token that is bound to it, and sends a proof of that key with every MCP request. The key exists only for the command and is never stored. `mcp doctor --agent` gets its token in the same way.

`mcp doctor --interactive` signs you in through the browser. Without `--client-id` it uses the client that your LumoAuth organization publishes for the CLI (`lumoauth_cli_client_id` in the metadata of the authorization server, a Client ID Metadata Document with loopback redirect addresses). It uses that client only when its address belongs to the authorization server itself.

`mcp doctor` checks an MCP server as a client meets it. It needs no LumoAuth account and no `lumo login`, and the server can be of any vendor, with any authorization server. It checks the `401` and its `WWW-Authenticate` header, the protected resource metadata, the authorization server, client registration, DPoP, the token, and the calls that the server must refuse. It names the first step that fails with the fix. It exits with status 1 when a check fails, and `--json` prints the same result.

Without a token source, the doctor runs every check that needs no credential. That includes three calls that the server must refuse: a random token, a token without a signature and a token that a foreign key signed. The checks that need a real token are reported as skipped. `--interactive` gets one through the browser, at the authorization server of the MCP server. `--agent` gets one for a server behind LumoAuth.

```console
$ lumo mcp doctor http://localhost:8787/mcp
MCP server http://localhost:8787/mcp

Address
  ✓ The server answers at this address
      HTTP 200 to a request without a token.

Without a token
  ✗ A call without a token is refused
      The server answered tools/list without any token. Anybody who can reach the address can call it.
      → Check the token before the request reaches a tool. The LumoAuth packages do it for every request: lumoauth-fastmcp (LumoAuthProvider) in Python, @lumoauth/mcp (auth.protect()) in TypeScript, or 'npx lumoauth secure' in front of a server whose code stays as it is.

1 passed, 1 failed, 0 warnings, 0 skipped

First problem (security): A call without a token is refused
  The server answered tools/list without any token. Anybody who can reach the address can call it.
  Fix: Check the token before the request reaches a tool. The LumoAuth packages do it for every request: lumoauth-fastmcp (LumoAuthProvider) in Python, @lumoauth/mcp (auth.protect()) in TypeScript, or 'npx lumoauth secure' in front of a server whose code stays as it is.
  See: MCP authorization; RFC 6750 §3
```

`npx lumoauth check <url>` of the npm package [`lumoauth`](https://www.npmjs.com/package/lumoauth) runs the same checks without a token, for a person who has Node.js and not this CLI. The report ends with the clients (Claude Code, Claude.ai connectors, ChatGPT connectors, Cursor, VS Code with Copilot, Windsurf, Codex) and whether the settings of the server fit each one. Every statement about a client names a test or the documentation of the client. The data is in `cmd/mcp_clients.json`.

Per-tool grants, tool approvals and the stop of an agent are applied by the MCP server, which asks LumoAuth with its server key. `mcp servers key create` (or `--issue-server-key` on `create`) prints the key once, as the line `export LUMOAUTH_MCP_SERVER_KEY=…` on standard output. LumoAuth does not show the key again, and the CLI stores it in none of its files. `mcp servers get` and `mcp doctor` print **Not enforced yet** while the server has no key or never asked LumoAuth with it.

`mcp tools approve` approves only what was reviewed. On a terminal it prints every waiting definition and asks, and it shows a character that a person does not see as `[U+XXXX]`. In a script you name the reviewed hashes with `--tool`, a saved list with `--reviewed`, or `--all` with `--waiting-version`. When the server reported another definition in the meantime, nothing is approved.

`mcp tools list` shows two things for each tool: what a call of the tool meets now (`effect`) and the rule of the tool's kind (`rule_effect`). A call meets `withheld` while tool pinning withholds a tool without an approved definition, and `not_grantable` when the name of the tool can never be granted (a name of more than 80 bytes, or with `/`, `:`, `#`, `*` or a control character). Such a tool is never approved: rename it in the MCP server. While per-tool grants are off, the list says that the rules are not applied yet. A tool has one of six kinds (`read`, `write`, `execute`, `external`, `destructive`, `admin`), and `execute`, `external` and `admin` use the rule for `write` until they have a rule of their own. The presets are `read_everyone`, `writes_ask`, `block_destructive` and `block_admin`.

`mcp check-tool` asks the question that an MCP server asks before it runs a tool. It asks as the server: it signs a short assertion with the server key in `LUMOAUTH_MCP_SERVER_KEY`, and the key itself is never sent. For a tool whose rule is "ask", only an approval token in the header `X-LumoAuth-Jit-Token` of the call counts as an approval. When a limit rule covers the tool, the question counts as one call of the agent; `--no-count` asks without counting. A server that asks with its own OAuth client passes `--client-id`, with the secret in `LUMOAUTH_MCP_CLIENT_SECRET`. The command exits with status 0 when LumoAuth allows the call, and with 1 when LumoAuth denies it.

A command that deletes something or lowers a protection asks first on a terminal and needs `--yes` in a script. This holds for every `delete` command of the CLI, for `lumo api DELETE <path>`, for `mcp servers key delete`, and for the changes of `mcp servers update`, `mcp tools kind`, `mcp grants preset` and `agents stops rules set` that let more through.

#### `approvals` — Requests that wait for a person

```bash
lumo approvals list
lumo approvals show <request-id>
lumo approvals approve <request-id> [--ttl 900] [--notes "Checked with the ticket owner"] [--agent-message "Approved for one run"]
lumo approvals deny <request-id> [--reason "Outside the change window"]
lumo jit task evaluate <task-id>       # run the access evaluation of a task now
```

A review is the decision of a person. These commands need a sign-in with the scope `jit:approve` (`lumo login --scope openid,profile,email,jit:approve`), and an API key is not accepted. The owner of an agent cannot approve the requests of that agent.

`approvals list` shows every waiting request of the agents that you may see, with the column **You can decide**: `yes`, or `no` with the reason (`can_decide`, `reason` and `reason_description` in JSON). `approve` and `deny` read the request first and send nothing when LumoAuth says that it would refuse your decision. LumoAuth checks again when a decision arrives. For a request that no longer waits, the commands say whether it was approved, denied, used or revoked, or whether it expired.

#### `limits` — Limits on agent actions

```bash
lumo limits list [--agent <agent-id>]
lumo limits show <limit-id>
lumo limits set --action payments:refund --max-count 10 --window hour                    # at most 10 refunds per hour per agent
lumo limits set --action payments:refund --max-amount 500.00 --currency USD --window day
lumo limits set --mcp-server <server-id> [--tool <tool>] --max-count 30 --window hour    # tool calls on an MCP server
lumo limits set <limit-id> [--max-count 5] [--on-exceed deny|review] [--disable] [--yes]  # change the named fields
lumo limits remove <limit-id> [--yes]
```

A limit rule says how often an agent may do an action in one window, how much the amounts may add up to, or both. `limits set` with a limit id prints the old and the new value of each changed field. A change that lets agents do more (a higher or removed ceiling, a shorter window, a rule that is switched off, `review` in place of `deny`) is marked `WEAKER`, asks first on a terminal and needs `--yes` in a script.

#### `records` — Signed action records

```bash
lumo records list [--agent <agent-id>] [--event ask] [--result denied] [--task <task-id>] [--trace <trace-id>] [--grant-id approval:57] [--limit 50]
lumo records show <record-id>
lumo records export --task <task-id> --file action-records.json    # or --trace <trace-id>
lumo records verify action-records.json [--keys action-record-keys.json] [--json]
```

`records list --grant-id` gives every record of one approval or of one just-in-time request: the request, the answer of the person, each use that the agent redeemed (`grant.redeem`) and the reported tool calls. The record of a request keeps the result `pending`; the list shows the answer that was recorded later after an arrow (`pending -> approved`), and JSON has it as `outcome`.

`records verify` checks an export on your own computer and needs no sign-in. It checks the signature of the manifest and of every record, that each record names the record before it, and that the file holds exactly the signed set. It never uses the keys inside the file: it reads the published keys of your organization, or the JWK Set file of `--keys`, and then it uses no network. It exits with status 1 on any problem and names the first record that fails.

#### `tether` — Lumo Tether

```bash
lumo tether mode                                 # record or enforce, with the reason
lumo tether devices list [--status pending] [--search <text>]
lumo tether devices show|approve|revoke <device-id>
lumo tether devices inventory <device-id> [--changes]   # the files that steer the coding agents on a computer
lumo tether rules show
lumo tether rules set --file rules.json          # replaces the whole rule set; '-' reads standard input
lumo tether enrollment-tokens list
lumo tether enrollment-tokens create --name "Engineering laptops" [--expires-in-days 14] [--max-uses 50]
lumo tether enrollment-tokens revoke <token-id>
lumo tether settings show
lumo tether sessions list [--person <email>] [--computer <device-id>] [--repo <name>] [--tool <tool>] [--from <date>] [--to <date>]
lumo tether events list [--session <session-id>] [--outcome blocked|would_block|would_ask|asked]
```

Lumo Tether records on every plan. `tether mode` says whether the rules of your organization block (`enforce`) or only record (`record`), and what would change the mode. A rule has the effect `allow`, `deny` or `ask`. The value of a new enrollment token is shown once. `tether rules set` checks the file before it sends anything, and the output of `tether rules show -o json` goes back in unchanged.

#### Sessions & tokens

```bash
lumo sessions list [--user <user-id>]
lumo sessions revoke <session-id>
lumo sessions revoke-all --user <user-id>

lumo tokens list [--user <user-id>] [--client <client-id>]   # opaque access tokens only
lumo tokens revoke <token-id>
```

`tokens list` shows only opaque access tokens, the access tokens that LumoAuth stores. JWT access tokens and refresh tokens never appear, also while they are valid, so an application whose access token format is JWT shows no tokens.

### Events

Webhooks for other systems and the audit log of everything that happens in the organization.

#### Webhooks

```bash
lumo webhooks list
lumo webhooks get <id>
lumo webhooks create --url https://example.com/hook --events user.created,user.login
lumo webhooks update <id> [--url "..." --rotate-secret] [--events e1,e2]
lumo webhooks delete <id> [--yes]
lumo webhooks test <id>                # send one webhook.test event now; exit code 1 when the receiver does not answer 2xx

lumo webhooks deliveries list <webhook-id> [--status pending|success|failed|dead_lettered] [--limit 50]
lumo webhooks deliveries get <webhook-id> <delivery-id>
lumo webhooks deliveries replay <webhook-id> <delivery-id>
```

LumoAuth generates the signing secret of a new webhook. `webhooks create` prints it once, so store it at once to verify signatures.

`deliveries list` shows each delivery with its status, the number of attempts and the time of the last attempt. `deliveries replay` sends a failed or dead-lettered delivery again.

#### `logs` — Audit logs

```bash
lumo logs list [--event-type login.failed] [--action login] [--user <actor-id>] [--target <target-id>] [--target-type user] \
  [--search <text>] [--severity warning] [--status failure] [--ip 203.0.113.7] [--trace-id <trace-id>] [--from 2025-01-01] [--to 2025-12-31]
lumo logs get <log-id>
lumo logs stats [--from 2025-01-01] [--to 2025-12-31]
lumo logs export [--export-format csv|json] [the same filters as logs list]
```

`--event-type` takes an event type such as `user.created` or `agent.tool_call.reported`. `--action` takes the entry's action, a short verb that LumoAuth derives from the event type (`login`, `create`, `update`, `delete`, `grant`, `revoke`, …). Many event types have no action, so filter them with `--event-type`; `lumo` refuses an event type given to `--action`. `--status` is the result of the event: `success`, `failure`, `pending` or `partial`. `--user` takes the ID of the actor: the user, agent or API key that did it. `--target` takes the ID of the user or resource that the event is about. A failed sign-in has no actor, and the person is its target, so find a person's failed sign-ins with `lumo logs list --event-type login.failed --target <user-id>`. `--search` finds text in the event type, message, error message, actor, target name, client id or trace ID, and letter case does not matter. `--trace-id` finds the entries that the requests of one W3C trace wrote: pass the 32 hex characters of the trace ID or a whole `traceparent` value. The table shows the target too.

`logs export` prints the file to standard output. Redirect it to save it: `lumo logs export --export-format csv > audit.csv`. One export holds at most 10,000 entries, the newest first. When more match, `lumo` says so on standard error: export shorter periods with `--from` and `--to`.

### Migration

See what a user export of another identity provider holds, and move its users if you want to.

#### `migrate` — Assess an export, or import users

```bash
lumo migrate assess --from auth0 --file users.json              # report only: no account, no request, no file
lumo migrate assess --from clerk --file users.csv --output json
lumo migrate auth0 --file users.json --dry-run     # read and validate only
lumo migrate auth0 --file users.json [--concurrent 4] [--limit 100]
lumo migrate auth0 --file users.json --send-reset  # also send each new user a password-reset email
```

`lumo migrate auth0` reads an Auth0 bulk user export and creates each user through the Admin API. It skips users whose email already exists, so you can run it again safely. `--concurrent` sets the number of parallel requests (1 to 16). `--limit` stops after that many users, for a migration in stages. `--send-reset` requests a password-reset email for each user that the run creates (one more request per user; the link in the email is short-lived). When the API answers `429`, the importer waits for the time in `Retry-After` and sends the request again, so a large import runs at the rate that the API allows.

`lumo` never copies Auth0 password hashes. Migrated users have no password, and they set one with your organization's first sign-in flow, such as a magic link or a password reset.

`lumo migrate assess` reads a user export of Auth0 or Clerk and reports what it holds. It needs no LumoAuth account and no `lumo login`. It sends no request and writes no file, and the report holds counts only: no name, no email address and no identifier of a person. The report says:

- how many users the file holds, and how many have a verified email address;
- how they sign in, as far as the file says: with a password, a social provider, an enterprise connection, or without a password;
- which roles and organizations the file holds;
- what can be moved to LumoAuth and what cannot. Existing password hashes cannot be imported;
- the two ways forward. You can keep your identity provider and let LumoAuth control what agents may do for those users: the feature **Users from your identity provider**, which you set up with [`lumo agents identity-providers add`](#agents-identity-providers--users-from-your-identity-provider). Or you can move the users with `lumo migrate`.

Which file to pass:

| `--from` | File |
|---|---|
| `auth0` | The JSON file of a bulk user export: the Management API job `POST /api/v2/jobs/users-exports` with `"format": "json"`. The file holds one user per line. A JSON array and the `.gz` file are read too. Export the field `identities` to see how users sign in. The CSV format is not read, because its column titles are chosen in the export. |
| `clerk` | One of three files, which the command tells apart. The CSV of the Dashboard (**Settings**, **User exports**, **Export users**) says who has a password. `export.json` of `clerk migrate export clerk` holds no sign-in method. The answer of the Backend API's `GET /v1/users`, saved as a JSON array, says how users sign in and holds their organizations and roles. |

```console
$ lumo migrate assess --from clerk --file clerk-users.json
Assessment of clerk-users.json
  Read as: Clerk Backend API users (GET /v1/users), JSON
  The command sent no request and wrote no file.

Users
  Users in the file                          4
  With a verified email address              3
  With an email address that is not verified 1
  Without an email address                   0
  Blocked                                    1

How they sign in
  Read from the fields password_enabled, external_accounts, enterprise_accounts, saml_accounts, passkeys and web3_wallets. A user with two methods counts in both lines.
  Password                                   1
  Social provider                            1
    oauth_github                             1
    oauth_google                             1
  Enterprise connection                      1
    saml_okta (saml)                         1
  Passwordless (code or link)                0
  Passkey                                    1
  More than one method                       1
  Not stated                                 1
  Note: The file does not say how a user without a password, a linked provider, a passkey or a wallet signs in. Such users count as "not stated".
  With a second factor                       1
    backup codes                             1
    totp                                     1

Roles and organizations
  2 roles in organization_memberships[].role, held by 3 users:
    org:member                               2
    org:admin                                1
  2 organizations in organization_memberships, held by 3 users:
    northwind-labs                           2
    contoso                                  1
  Metadata keys (users that have the key):
    public_metadata.plan                     2
    public_metadata.beta                     1

What can be moved to LumoAuth
  ✓ Email address, and whether it is verified.
  ✓ Name, username and the blocked state.
  ✓ The Clerk user id and the metadata, when you send them as traits of the user.

What cannot be moved
  ✗ Password hashes. LumoAuth has no import for an existing hash, so no password is moved. A moved user sets a new password with "Forgot password?", or signs in without a password (magic link, social login, single sign-on, passkey).
  ✗ Second factors: authenticator apps, passkeys and recovery codes. Each person enrolls again in LumoAuth.
  ✗ The link between a user and a social or enterprise provider. Set up the same providers in LumoAuth before these users sign in.
  ✗ Sessions and refresh tokens. Each person signs in again.
  ✗ Roles and organizations. 'lumo migrate' creates users only. Create the roles with 'lumo roles create' and assign them with 'lumo users roles'.

Two ways forward

  1. Keep Clerk, and let LumoAuth control what agents may do for these users
     No user is moved and no password changes. People keep signing in with Clerk. LumoAuth accepts a token of Clerk as proof of the user that an agent acts for. The feature is called "Users from your identity provider", and it is part of every plan.
       - Register Clerk under "Users from your identity provider": the issuer, its keys, at least one audience, the agents that may use it and the scopes that such a user may carry at most. In the portal, the page has the same name in the menu. With the CLI and an organization API key: lumo agents identity-providers add --preset clerk (see 'lumo agents identity-providers add --help').
       - Switch on "Act on behalf of users" for each agent of the registration.
       - Your agent authenticates as itself and exchanges the user's Clerk token at the token endpoint of your organization (OAuth token exchange, RFC 8693). The LumoAuth token that it gets names the user as "sub" and the agent as "act".
       - The rules, the approvals and the records of LumoAuth then apply to what the agent does for that user. LumoAuth keeps an account for the user that cannot sign in.
       - The guide: https://docs.lumoauth.dev/agents/users-from-your-identity-provider

  2. Move the users to LumoAuth
     LumoAuth becomes the place where people sign in. Everything under "What cannot be moved" applies. 'lumo migrate' imports an Auth0 export only. For Clerk users, create each user with the CLI or the Admin API.
       - lumo login
       - Create each user with 'lumo users create', or with POST /admin/users from a script.
```

`--output json` prints the same facts as one JSON object: `users`, `sign_in`, `second_factor`, `roles`, `organizations`, `metadata_keys`, `password_hashes`, `can_move`, `cannot_move` and `ways_forward`.

### Raw API access

#### `api`

Use `lumo api` for endpoints that have no command, or from an AI agent. Paths are relative to the Admin API of the current organization. Absolute API paths and URLs also work:

```bash
lumo api GET /users --query search=jane --query limit=5     # → /orgs/<org>/api/v1/admin/users?search=jane&limit=5
lumo api POST /roles --data '{"name": "Editor"}'
lumo api PATCH /organization --data '{"settings":{"allow_root_admin_login":false}}'
lumo api GET /orgs/<org>/api/v1/.well-known/openid-configuration   # absolute API path
lumo api GET /api/v1/authz/check                                   # global API
lumo api --raw GET /healthz                                        # relative to the base URL
lumo api GET /audit-logs/export -Q format=csv > audit.csv          # a body that is not JSON is printed unchanged
lumo api DELETE /roles/editor --yes                                # a DELETE asks first on a terminal; a script passes --yes
```

`lumo api` prints a JSON body in the output format that you chose. A body that is not JSON, such as a CSV export, is printed unchanged in every format.

For every route, see the [API reference](https://docs.lumoauth.dev/api-reference).

## Output formats

```bash
lumo users list                # a table in a terminal
lumo users list -o json        # JSON
lumo users list -o yaml        # YAML
lumo users list | jq '.data[].email'    # JSON, because the output goes to a pipe
lumo users list -o table | less        # -o table keeps the table in a pipe
```

Without `-o`, `lumo` prints a table in a terminal and JSON when the output goes to a pipe or a file. `LUMOAUTH_OUTPUT_FORMAT` and `format` in the config file set another default. A default of `table` still gives JSON in a pipe; only `-o table` forces a table there.

## Use lumo from a coding agent

`lumo` works well for AI coding agents such as Claude Code, Cursor, Codex and GitHub Copilot.

> [!TIP]
> Install the [`lumoauth-cli`](https://github.com/lumoauth/agent-skills/tree/main/skills/lumoauth-cli) skill so that your agent knows every command:
>
> ```bash
> npx skills add lumoauth/agent-skills --skill lumoauth-cli
> ```
>
> The [LumoAuth agent skills](https://github.com/lumoauth/agent-skills) also cover sign-in for apps, access control, agent identity and MCP servers.

| Feature | Details |
|---------|---------|
| Automatic JSON | Output is JSON when it goes to a pipe or a file. Pass `-o json` to be explicit. |
| Structured errors | In JSON mode, an error prints `{"error": true, "message", "hint", "status", "code", "details"}` on standard output. The `hint` gives the fix, such as the exact `lumo login --scope …` command. In every mode the `Error:` line and the hint also go to standard error, so a script that captures standard output (`X=$(lumo … -o json)`) still shows why the command failed. |
| Exit codes | `0` success · `1` error · `2` sign-in or permission · `3` not found · `4` invalid input · `5` rate limited |
| Quiet mode | `-q` leaves out decorative output |
| Raw API | `lumo api` reaches any endpoint that has no command |
| No questions | In a script, commands that ask for confirmation in a terminal stop with an error unless you pass `--yes`. `lumo login` asks for the region and the organization only when you leave out `--base-url` and `--org`. |

### Example agent prompt

```
You have access to the LumoAuth CLI (`lumo`). Use it to manage users, roles,
and permissions for the organization. Authenticate ONE of these ways:

  - LUMOAUTH_API_KEY + LUMOAUTH_ORG_ID env vars (CI / scripted), OR
  - `lumo login --org <slug>` once at the start (interactive).

Run `lumo doctor -o json` first; if "ok" is false, fix the failing check's hint.

To list users:     lumo users list -o json
To create a role:  lumo roles create --name "Editor" --permissions doc.edit,doc.view -o json
To check settings: lumo settings get authentication -o json
To check MFA:      lumo mfa policy get -o json   (and: lumo mfa coverage -o json)
To make raw calls: lumo api GET /users -o json      (paths are relative to the Admin API)

Always use -o json for parseable output. On a 403, read "hint" in the error JSON:
it names the missing scope and how to get it.
```

### Example script

```bash
#!/bin/bash
# Start a sandbox organization for a pull request and add test data
SLUG=$(lumo sandbox start --name pr-1234 -o json | jq -r '.data.slug')
lumo --org "$SLUG" users create --email demo@example.com --name "Demo"
lumo --org "$SLUG" agents create --name "PR Bot" --type api_key --key-expires-in-days 1
echo "Sandbox $SLUG ready"
```

## Environment variables

| Variable | Description | Default |
|----------|-------------|---------|
| `LUMOAUTH_API_KEY` | Organization API key (`lmk_...`) | — |
| `LUMOAUTH_ORG_ID` | Organization slug | organization of the active profile |
| `LUMOAUTH_URL` | LumoAuth server URL | `https://app.lumoauth.dev` (US) |
| `LUMOAUTH_PROFILE` | Named credentials profile | `current_profile` from credentials.yaml |
| `LUMOAUTH_OUTPUT_FORMAT` | Default output format (`table`, `json` or `yaml`) | table in a terminal, JSON in a pipe |
| `LUMOAUTH_INSECURE` | Skip TLS verification (`true`/`1`) | `false` |
| `LUMOAUTH_HOME` | Folder of LumoAuth's files on the machine: the credentials of `lumo` and the enrollments of agents | `~/.lumoauth` |
| `LUMOAUTH_AGENT_PROFILE` | Name under which `lumo agents enroll` stores an enrollment | `default` |
| `LUMOAUTH_AGENT_CLIENT_SECRET` | Client secret of an agent, for `lumo mcp test` and `lumo mcp doctor --agent` | — |
| `LUMOAUTH_MCP_SERVER_KEY` | Server key of the MCP server (`lmsk_…`), with which `lumo mcp check-tool` asks as the server. The CLI only reads it and never stores it | — |
| `LUMOAUTH_MCP_CLIENT_SECRET` | Client secret of the MCP server's own OAuth client, for `lumo mcp check-tool --client-id` | — |
| `LUMOAUTH_SDK_PATH` | Local SDK sources for `lumo init` | — |

These are the names that the LumoAuth SDKs read. The names of earlier releases are still read when the standard name is not set: `LUMO_API_KEY`, `LUMO_ORG`, `LUMO_ORG_ID`, `LUMO_BASE_URL`, `LUMO_PROFILE`, `LUMO_OUTPUT_FORMAT`, `LUMO_INSECURE`, `LUMO_CONFIG_DIR`, `LUMO_MCP_CLIENT_SECRET` and `LUMO_SDK_PATH`.

## API scopes

LumoAuth checks scopes for each resource and refuses a call when a scope is missing:

- An API key has the scopes that you chose when you created it.
- A login token has the scopes that `lumo login --scope` asked for. The default is the `admin` scope, which covers every row below, within the permissions of the user.
- A read scope never allows a write, and a scope for one resource never allows another resource.

`lumo settings get` needs `admin:settings:read` for every area, and `lumo org update` needs `admin:settings:write`.

| Command | Required scope |
|---------|---------------|
| `users list/get` | `admin:users:read` |
| `users create/update/delete` | `admin:users:write` |
| `users authenticators list`, `mfa coverage` | `admin:users:read` |
| `users authenticators remove`, `users tap` | `admin:users:write` |
| `users identities list`, `identities legacy-saml` (list) | `admin:users:read` |
| `users identities link/unlink`, `identities legacy-saml --relink` | `admin:users:write` |
| `mfa policy get` / `mfa policy set` | `admin:settings:read` / `admin:settings:write` |
| `roles list/get` | `admin:roles:read` |
| `roles create/update/delete` | `admin:roles:write` |
| `groups list/get`, `groups members list`, `groups roles get` | `admin:groups:read` |
| `groups create/update/delete`, `groups members add/remove`, `groups roles set/add/remove` | `admin:groups:write`. A role that holds your organization's own permissions also needs `admin:roles:write` or `admin:permissions:write`. `roles add/remove` with a role slug also read the role (`admin:roles:read`) |
| `apps list/get` | `admin:clients:read` |
| `apps create/update/delete` | `admin:clients:write` |
| `agents list/get` | `admin:agents:read` |
| `agents create/update/delete/suspend/deactivate/enable` | `admin:agents:write` |
| `webhooks list/get`, `webhooks deliveries list/get` | `admin:webhooks:read` |
| `webhooks create/update/delete/test`, `webhooks deliveries replay` | `admin:webhooks:write` |
| `tunnel` | `admin:webhooks:write` |
| `logs list/get/stats/export` | `admin:audit:read` |
| `permissions list/get` | `admin:permissions:read` |
| `permissions create/update/delete` | `admin:permissions:write` |
| `settings get`, `org get` | `admin:settings:read` |
| `settings update`, `org update` | `admin:settings:write` |
| `sessions/tokens` | `admin:sessions:read`, `admin:sessions:write` |
| `social list/get` | `admin:social:read` |
| `social create/delete` | `admin:social:write` |
| `dev start/list/stop` | `admin:settings:read` (list), `admin:settings:write` (start/stop) |
| `migrate auth0` | `admin:users:write` |
| `mcp servers [list]/get`, `mcp discovery` | `admin:agents:read` |
| `mcp servers create/update/delete`, `mcp servers key create/delete` | `admin:agents:write` |
| `mcp tools list`, `mcp grants list`, `mcp grants preset list` | `admin:agents:read` |
| `mcp tools approve/kind`, `mcp grants set/remove`, `mcp grants preset apply/remove` | `admin:agents:read`, `admin:agents:write` |
| `limits list/show`, `agents budget show`, `agents stops list/show`, `agents stops rules show` | `admin:agents:read` |
| `limits set/remove`, `agents budget set/clear`, `agents stops rules set`, `agents kill-switch test` | `admin:agents:read`, `admin:agents:write` |
| `agents identity-providers list/show` | `admin:external-users:read` |
| `agents identity-providers add/update/remove` | `admin:external-users:write` in an API key (with `admin:external-users:read` for `--add-agent` and `--remove-agent`). A `lumo login` token is not accepted |
| `records list/show/export` | `admin:audit:read` (`records verify` needs no sign-in) |
| `tether` (read) / `tether` (change) | `admin:tether:read` / `admin:tether:read`, `admin:tether:write` |
| `approvals`, `jit task evaluate` | `jit:approve`, in a sign-in with `lumo login`. An API key is not accepted |
| `mcp test` | `admin:agents:read`, `admin:agents:write` (`test` gets a token) |
| `mcp check-tool` | None: it uses the server key in `LUMOAUTH_MCP_SERVER_KEY`, or the MCP server's own client credentials (`mcp:authorize`) |
| `doctor` | any scope that can read the organization (`admin`, `admin:settings:read`) |
| `next`, `attention [list]/show/summary` | `admin:analytics:read` |

## Troubleshooting

**`lumo --version` works, but `lumo login` says "command not found".** Restart your shell, so that `~/.local/bin` is on your `PATH`.

**The browser does not open during `lumo login`.** Pass `--no-browser` and copy the verification URL by hand. The sign-in still works.

**A script gets a table instead of JSON.** Look for `-o table` in the command. Only that flag keeps a table in a pipe.

**`tls: failed to verify certificate` with a local development server.** Run `lumo login --insecure` once. `lumo` saves this choice in the profile, for that profile's server only. Later commands need no flag, and production URLs keep full TLS verification. When you enter a custom server URL at the region question, `lumo` turns off TLS verification by itself for localhost, `.local`, `http://` and private network addresses (`10.x`, `172.16–31.x`, `192.168.x`).

**`stored credentials have expired`.** `lumo` refreshes the access token with the saved refresh token. You see this error when the refresh token expired or was revoked. Run `lumo login` again. Add `--profile <name>` if the credentials belong to a profile other than the active one.

**`403 forbidden` right after `lumo login`.** The token has no admin scope. Either you asked for fewer scopes with `--scope`, or an administrator removed scopes from the `lumoauth-cli:<slug>` client. The hint in the error names the missing scope. Run `lumo login` again with that scope, or use an API key. `lumo doctor` shows the scopes that you have.

**`invalid_scope` on `lumo login`.** The CLI client of the organization does not allow a scope that you asked for. Ask for fewer scopes with `--scope`, or ask an administrator to allow the scope under **Applications → LumoAuth CLI**.

**`404` from `lumo api`.** Paths are relative to `/orgs/<org>/api/v1/admin`, unless they start with `/orgs`, `/api` or `/.well-known`. For any other path relative to the base URL, pass `--raw`.

**Webhooks do not show up in `lumo tunnel`.** Make sure that you repeat the action that sends the event. Also run `lumo webhooks list` to find *other* webhooks for the same events. LumoAuth delivers each event to every webhook that subscribes to it, so the tunnel and the other webhooks all get it.

**`lumo sandbox stop` says "does not own this sandbox".** Only the user who created a sandbox can delete it. Ask that teammate to delete it, or wait for the cleanup job to remove it after its time to live.

## Contributing

You need Go 1.22 or later. Run the checks before you open a pull request:

```bash
go build -o lumo .
go test ./...
gofmt -l .           # prints nothing when the formatting is correct
```

The starters `next-agent`, `mcp-ts` and `mcp-python` of `lumo init` have one source: the folders `starters/nextjs-agent`, `starters/typescript-mcp-server` and `starters/fastmcp-server` of the examples repository, the source of [examples.lumoauth.dev](https://examples.lumoauth.dev). Never edit their copies under `cmd/templates/init/`. Change the starter in the examples repository, then copy it:

```bash
go run ./scripts/sync-starters            # copy all three from ../examples (or from LUMO_EXAMPLES_PATH)
go run ./scripts/sync-starters --check    # exit 1 and name the files when a copy differs
```

The script leaves out `starter.json`, lock files and your own `.env` files. It puts placeholders for the organization and the address of LumoAuth into the environment file, and it rewrites the README lines that speak about the examples repository. The test `TestSyncedStartersMatchTheExamplesRepository` fails when a copy and its source differ. It skips when the examples repository is not next to `cli/`. The examples repository is outside this module, so `go test` can answer from its cache after a change there. `--check` and `go test -count=1` always read the files.

A starter whose README names `npx lumoauth init` gets an environment file with the organization and the address only. That command adds the other entries, and it never changes an entry that the file holds.

The tests include a route check: each Admin API path in `cmd/` must exist in the LumoAuth OpenAPI spec. The test reads the spec from `LUMO_OPENAPI_PATH`, or from a checkout of [`LumoAuth/api-clients`](https://github.com/LumoAuth/api-clients) next to `cli/`. Without a spec, the test skips.

<details>
<summary><b>Releasing</b></summary>

<a name="releasing"></a>

<br>

[GoReleaser](https://goreleaser.com) builds each release from `.goreleaser.yaml` (schema v2). When you push a `vX.Y.Z` tag, it builds the archives for each platform, publishes the GitHub release with `checksums.txt` and pushes the package manager manifests:

| Channel | Destination |
|---|---|
| Homebrew | cask `Casks/lumo.rb` in [`LumoAuth/homebrew-tap`](https://github.com/LumoAuth/homebrew-tap), with completions generated from the binary |
| Scoop | `lumo.json` in [`LumoAuth/scoop-bucket`](https://github.com/LumoAuth/scoop-bucket) |
| winget | manifests on a `lumo-<version>` branch of the [`LumoAuth/winget-pkgs`](https://github.com/LumoAuth/winget-pkgs) fork, with an automatic pull request to `microsoft/winget-pkgs` |

Pre-release tags (`-rc.*`, `-beta.*`) create the GitHub release but skip all three package managers (`skip_upload: auto`).

```bash
go test ./... && gofmt -l . && goreleaser check    # pre-flight (GoReleaser ≥ 2.20: winget ManifestVersion 1.28.0)
goreleaser release --snapshot --clean              # rehearsal: builds everything into dist/, publishes nothing
git tag -a v1.2.0 -m v1.2.0 && git push origin v1.2.0
GITHUB_TOKEN=<cross-repo PAT> goreleaser release --clean
```

The token must be able to write to this repository, the tap, the bucket and the winget fork, and to open pull requests on `microsoft/winget-pkgs`. A classic PAT with the `repo` scope can do all of this. The release pipeline takes the version from the tag (through ldflags), so there is nothing to change in the source.

</details>

<details>
<summary><b>Project structure</b></summary>

<a name="project-structure"></a>

<br>

```
cli/
├── main.go                            # Entry point
├── go.mod
├── .goreleaser.yaml                   # Build matrix, ldflags, brew/scoop/winget publishing
├── install.sh                         # One-line install script
├── cmd/
│   ├── root.go                        # Root command, global flags, exit codes
│   ├── version.go                     # `lumo version` / `--version`
│   ├── login.go                       # `lumo login/logout/whoami`
│   ├── doctor.go                      # `lumo doctor`
│   ├── next.go                        # `lumo next`, `lumo attention`, the tip of a refused request
│   ├── profile.go                     # `lumo profile list/use/create/delete/show`
│   ├── upgrade.go                     # `lumo upgrade` (channel-aware self-update)
│   ├── sandbox.go                     # `lumo sandbox start/stop/list` (`lumo dev` is the hidden old name)
│   ├── tunnel.go                      # `lumo tunnel`
│   ├── init.go                        # `lumo init --framework ...`
│   ├── templates/init/                # Embedded starter project templates
│   │   ├── next-agent/, mcp-ts/, mcp-python/   # copies of the examples repository: never edit them here
│   │   ├── next/
│   │   ├── express/
│   │   ├── fastapi/
│   │   ├── go/
│   │   └── agent/
│   ├── config.go                      # `lumo config init/show/set`
│   ├── users.go, roles.go, groups.go, apps.go, agents.go, mcp.go, …
│   ├── agents_enroll.go               # `lumo agents enroll`, `lumo agents enrollments`
│   ├── mcp_doctor.go, mcp_doctor_run.go   # `lumo mcp doctor`
│   ├── mcp_clients.json               # Facts about MCP clients, each with its source and date
│   ├── approvals.go, mcp_grants.go, agents_budget.go, tether.go
│   ├── migrate.go                     # `lumo migrate auth0`
│   ├── migrate_assess.go              # `lumo migrate assess` (reads a file; no request, no write)
│   ├── route_drift_test.go            # Admin API paths vs the OpenAPI spec
│   └── api.go                         # Raw API passthrough
├── scripts/sync-starters/             # Copies the three starters of the examples repository into templates/init
└── internal/
    ├── starters/starters.go           # How a starter of the examples becomes a template of `lumo init`
    ├── auth/device_flow.go            # RFC 8628 device flow client
    ├── config/config.go               # Settings (config.yaml)
    ├── config/credentials.go          # Multi-profile tokens (credentials.yaml)
    ├── client/client.go               # HTTP client w/ Bearer + ApiKey fallback
    ├── upgrade/upgrade.go             # Install-channel detection, checksum verify, self-replace
    └── output/output.go               # Table/JSON/YAML output
```

</details>

## Resources

- [`lumo` documentation](https://docs.lumoauth.dev/cli)
- [LumoAuth documentation](https://docs.lumoauth.dev)
- [API reference](https://docs.lumoauth.dev/api-reference)
- [SDKs and libraries](https://docs.lumoauth.dev/developer/sdks)
- [LumoAuth agent skills](https://github.com/lumoauth/agent-skills)

## License

[MIT](LICENSE) © 2026 LumoAuth LLC
