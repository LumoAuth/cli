# FastMCP server

A FastMCP server protected by LumoAuth with scope checks, a user-only tool and grants for each tool.

## What you get

- An "Invoices" server on FastMCP with `auth=LumoAuthProvider()`, protected resource metadata and local token checks.
- A `401` challenge for a request without a valid token, and a check of `mcp:read` for every tool through `AuthMiddleware(auth=require_scopes("mcp:read"))`.
- Four tools: `list_invoices`, `whoami` with `current_caller()`, `refund` with `require_scopes("invoices:refund")` and `change_bank_details` with `require_user()`.
- Per-tool grants, tool pinning and stop checks, which the provider adds by itself when `LUMOAUTH_MCP_SERVER_KEY` is set.
- An HTTP server on `127.0.0.1` that reads `PORT` and defaults to `8000` for `http://localhost:8000/mcp`.

## Create it

### Register the server

1. In the portal, open **AI Agents**, **MCP servers** and click **Register MCP server**. Enter a name, and `http://localhost:8000/mcp` as the **Resource URI**. Keep the other settings, and finish with **Register MCP server**.
2. On the page of the server, click **Edit**, then **Next: Who may connect and how**. Change nothing on the first step.
3. Turn off **Require DPoP sender-constrained tokens**, because most MCP clients send no proofs yet.
4. Under **Scopes**, add `mcp:read` and `invoices:refund`. Enter `mcp:read` under **Basic scopes**.
5. Click **Next: Review & connect**, then **Save changes**. Copy the server id (`mcp_...`) from the page of the server.
6. On the page of the server, open **Server key** and click **Create server key**. LumoAuth shows the key once. Copy the value that starts with `lmsk_`.
7. Under **Per-tool grants**, set the rule for `read` to **Everyone who can sign in**, and save. Set the rule for `write` to **Asks a person** if you want to approve each refund of an agent. Each other tool needs a grant before anyone can call it.

### Start the server

Install the packages in a virtual environment with Python 3.10 or later:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env
```

Set `LUMOAUTH_ORG_ID`, `LUMOAUTH_MCP_SERVER_ID` and `LUMOAUTH_MCP_SERVER_KEY` in `.env`, then start the server:

```bash
set -a && source .env && set +a
.venv/bin/python invoices_server.py
```

### Connect a client

Claude Code needs an application for its sign-in. Create one under **Applications**, **New application**, with the type **Single-page or mobile app** and the redirect URI `http://localhost:8765/callback`. In its tab **Configuration**, add `offline_access mcp:read invoices:refund` to the **Allowed scopes**, and save. Then connect with its client ID:

```bash
claude mcp add --transport http --client-id "client_..." --callback-port 8765 invoices http://localhost:8000/mcp
claude mcp login invoices
claude mcp list
```

The login opens the browser. Sign in and approve. The list then shows `invoices` as connected.

## Settings

| Variable | Value |
|---|---|
| `LUMOAUTH_URL` | The address of LumoAuth: `https://app.lumoauth.dev`, or `https://eu.app.lumoauth.dev` for the EU region. |
| `LUMOAUTH_ORG_ID` | Your organization, for example `acme-corp`. |
| `LUMOAUTH_MCP_SERVER_ID` | The ID of the registered MCP server (`mcp_...`). Register `http://localhost:8000/mcp` as its Resource URI. |
| `LUMOAUTH_MCP_SERVER_KEY` | The server key (`lmsk_...`) from the page **Server key** of the MCP server. It is a secret. Without it the server rejects tool calls while **Per-tool grants** is on. |
| `PORT` | Optional. The local port for the HTTP transport. Defaults to `8000`. |

## Files

| File | What it does |
|---|---|
| `invoices_server.py` | Runs the Invoices server on FastMCP with `LumoAuthProvider`, scope checks and a user-only tool. |
| `requirements.txt` | Lists the published Python packages for `lumoauth-fastmcp` and FastMCP. |
| `.env.example` | Template of the environment variables for your organization, registered server ID and server key. |

## Limits

- A caller without `mcp:read` connects, sees no tools, and gets "Insufficient scope" for a call. `refund` is hidden from a caller without `invoices:refund`.
- `change_bank_details` is hidden from an agent. It is open to each person who can sign in.
- With **Per-tool grants** on, a tool that no rule and no grant allows is refused: see [Decide for each tool](https://examples.lumoauth.dev/recipes/mcp-servers/per-tool-authorization/). A tool that you add or change later waits for approval in the portal.
- The server accepts connections from this computer only. It follows a change of the registration within about a minute. A new server key needs a restart.

## Next steps

- [Register an MCP server](https://examples.lumoauth.dev/recipes/mcp-servers/register/) to configure the Resource URI, scopes and DPoP settings.
- [Decide for each tool](https://examples.lumoauth.dev/recipes/mcp-servers/per-tool-authorization/) to grant single tools to agents and people.
- [Ask for more scope when a tool needs it](https://examples.lumoauth.dev/recipes/mcp-servers/scope-step-up/) to request an extra scope when a caller runs a tool.
- [Connect Claude Code, Cursor or VS Code](https://examples.lumoauth.dev/recipes/mcp-clients/connect-a-coding-agent/) to sign in and call these tools from a coding agent.
