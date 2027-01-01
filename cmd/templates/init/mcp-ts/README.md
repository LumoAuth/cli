# TypeScript MCP server starter

An Express server on the MCP TypeScript SDK with two tools, protected by LumoAuth.

## What you get

- An Express server in TypeScript that calls `auth.ready()` at start-up to load its registration.
- `auth.router()` at the root to serve protected resource metadata (RFC 9728).
- `POST /mcp` behind `auth.protect()`, which verifies access tokens from LumoAuth, checks the scope `invoices:read` and sets `req.auth`.
- A `StreamableHTTPServerTransport` connected to an `McpServer` with `whoami` and `list_invoices` tools that read `extra.authInfo`.
- `auth.secureTools(server)`, which adds per-tool grants and tool pinning when `LUMOAUTH_MCP_SERVER_KEY` is set.
- A `.env.example` template for your organization, the ID of your registered MCP server and its server key.

## Create it

### Register the server

1. In the portal, open **AI Agents**, **MCP servers** and click **Register MCP server**. Enter a name, and `http://localhost:3000/mcp` as the **Resource URI**. Keep the other settings, and finish with **Register MCP server**.
2. On the page of the server, click **Edit**, then **Next: Who may connect and how**. Change nothing on the first step.
3. Turn off **Require DPoP sender-constrained tokens**, because most MCP clients send no proofs yet.
4. Under **Scopes**, add `invoices:read`. Enter `invoices:read` under **Basic scopes**.
5. Click **Next: Review & connect**, then **Save changes**. Copy the server id (`mcp_...`) from the page of the server.
6. On the page of the server, open **Server key** and click **Create server key**. LumoAuth shows the key once. Copy the value that starts with `lmsk_`.
7. Under **Per-tool grants**, set the rule for `read` to **Everyone who can sign in**, and save. Both tools of this starter only read. A tool of another kind needs a grant before anyone can call it.

### Start the server

The project needs Node.js 20 or later.

```bash
cp .env.example .env
npm install
```

Set `LUMOAUTH_ORG_ID`, `LUMOAUTH_MCP_SERVER_ID` and `LUMOAUTH_MCP_SERVER_KEY` in `.env`, then start the server:

```bash
npm run dev
```

A request without a token gets `401` with a `WWW-Authenticate` challenge:

```bash
curl -i -X POST http://localhost:3000/mcp
```

### Connect a client

Claude Code needs an application for its sign-in. Create one under **Applications**, **New application**, with the type **Single-page or mobile app** and the redirect URI `http://localhost:8765/callback`. In its tab **Configuration**, add `offline_access invoices:read` to the **Allowed scopes**, and save. Then connect with its client ID:

```bash
claude mcp add --transport http --client-id "client_..." --callback-port 8765 invoices http://localhost:3000/mcp
claude mcp login invoices
claude mcp list
```

The login opens the browser. Sign in and approve. The list then shows `invoices` as connected.

## Settings

`lumoAuth()` reads your organization, the ID of your registered server and its key from the environment. The server verifies tokens locally, and it signs its questions to LumoAuth with the key.

| Variable | Value |
|---|---|
| `LUMOAUTH_URL` | The address of LumoAuth: `https://app.lumoauth.dev`, or `https://eu.app.lumoauth.dev` for the EU region. |
| `LUMOAUTH_ORG_ID` | Your organization, for example `acme-corp`. |
| `LUMOAUTH_MCP_SERVER_ID` | The ID of the MCP server that you registered in LumoAuth (`mcp_...`). |
| `LUMOAUTH_MCP_SERVER_KEY` | The server key (`lmsk_...`) from the page **Server key** of the MCP server. It is a secret. Without it the server rejects tool calls while **Per-tool grants** is on. |
| `PORT` | Optional port for the Express server. Defaults to `3000`, which matches `http://localhost:3000/mcp`. |

## Files

| File | What it does |
|---|---|
| `src/server.ts` | Starts Express with `auth.router()`, protects `POST /mcp` with `auth.protect()`, and registers the `whoami` and `list_invoices` tools. |
| `package.json` | Lists the published npm dependencies and the scripts for running and type-checking the server. |
| `tsconfig.json` | Configures strict TypeScript settings and ESM output for Node.js. |
| `.env.example` | Environment template with placeholder values for LumoAuth. |

## Scripts

- `npm run dev` starts the server with `tsx watch` and loads `.env`.
- `npm start` starts the server once with `tsx` and loads `.env`.
- `npm run typecheck` runs `tsc --noEmit`.
- `npm run build` compiles TypeScript output to `dist/`.

## Limits

- Every tool needs the scope `invoices:read`. A valid token without it gets `403` with the name of the scope. For a rule for each tool, see [Decide for each tool](https://examples.lumoauth.dev/recipes/mcp-servers/per-tool-authorization/).
- The server accepts connections from this computer only. Change the host in `src/server.ts` when you deploy it behind HTTPS.
- The server follows a change of the registration within about a minute. A new server key needs a restart.
