# Next.js agent

A Next.js application with a chat and an agent that has three tools. LumoAuth decides about each tool call before the tool runs: one call is allowed, one is blocked, and one asks a person.

## What you get

- A chat route at `/api/chat`, built with the Vercel AI SDK. The model chooses the tool calls.
- Three tools behind LumoAuth Guard, through its AI SDK adapter (`@lumoauth/agent/guard/ai-sdk`).
- A page that shows each decision as it happens: the tool, the answer, the reason, and the capability that the call needs.
- Sign-in for the person, with the Starter App of your organization. The tokens of the person stay in an encrypted, httpOnly cookie.
- An agent with an identity of its own. Its private key is in `.lumoauth/`, and no token or secret of the agent is in an environment file.
- A scripted model, so the application runs without a model key.

## Run it

You need Node.js 22 or newer and a LumoAuth organization. The Developer plan is enough.

```bash
npm install
npx lumoauth init
npm run dev
```

Run the commands in the folder of the project.

`npx lumoauth init` is the only setup step. It registers the agent and writes the settings:

1. It shows what it will do and asks before it writes. `--yes` skips the question.
2. It opens your browser. You choose the organization, and LumoAuth shows the approval page of the agent.
3. The terminal prints a code and a key fingerprint. Approve only when the page shows the same two values.
4. The approval page lists the capability that the agent asks for: `invoices:read`. Approve the agent. You are now its owner.
5. The command stores the agent's private key in `.lumoauth/`, readable by you only, and adds the LumoAuth entries to `.env.local`.

The command is safe to run again. It keeps the stored agent, every value that is set, and every file that exists.

Then open `http://localhost:3000`, sign in, and click **Run the three tool calls**.

| Tool | Answer | Why |
|---|---|---|
| `list_invoices` | Allowed | The agent holds `invoices:read`. |
| `delete_customer_records` | Blocked | The agent does not hold `customers:delete`, and the Guard blocks a deleting call that is not granted. |
| `refund_invoice` | Asks a person | The agent does not hold `refunds:create`, so the Guard asks the owner of the agent. |

For `refund_invoice` the page shows the link **Answer in LumoAuth**. The owner of the agent opens it, signs in to LumoAuth, and approves or denies the request. The call waits for the answer. After an approval the tool runs, and the agent continues. After a denial, or without an answer in time, the tool does not run.

This check is made by the agent's own code through LumoAuth Guard: the tool calls do not pass through LumoAuth.

## Change what the agent may do

Open the page of the agent in the portal. `npx lumoauth init` prints its address, and the page of this application links to it.

- Add `refunds:create` to the capabilities. `refund_invoice` is then allowed, and no person is asked.
- Add `customers:delete`. `delete_customer_records` is then allowed.
- Remove `invoices:read`. `list_invoices` then asks the owner.

You change no code for this. The Guard reads the capabilities of the agent from LumoAuth again after 60 seconds at most.

The three tools work on sample data in `lib/tools/data.ts`. Replace it with your own system.

## Use a real model

Without a model key, a scripted model calls the three tools in the same order for every message. To use a real model, add a key of the Vercel AI Gateway to `.env.local`:

```bash
AI_GATEWAY_API_KEY=your_key
# Optional. This is the default:
AGENT_MODEL=anthropic/claude-sonnet-5.5
```

Restart the application. The model then chooses the tool calls from your message, and each call takes the same path through the Guard. To use the package of one model provider, install it and return its model in `lib/model.ts`.

## Keep your own sign-in

This section needs the feature **Users from your identity provider**. An administrator of your organization registers your identity provider on that page of the portal first, and allows this agent to use it. The agent must also be allowed to act on behalf of users.

An application that signs people in with its own identity provider keeps that sign-in. The agent then acts for the user who is signed in there. `agentTokenForUser()` takes a function that returns the user's JWT from your sign-in library, and returns the agent's token for that user:

```ts
import { agentTokenForUser } from '@lumoauth/nextjs/server';

const token = await agentTokenForUser(() => userJwtOfYourSignInLibrary(), { scope: 'invoices:read' });
if (!token) return new Response('Sign in first', { status: 401 });
// The agent calls your API or your MCP server with this token.
```

`userJwtOfYourSignInLibrary` stands for the call of your own library that returns the session token of the user as a JWT, or `null` when nobody is signed in. In the token, `sub` is LumoAuth's ID of the user, `act` is the agent, and `subject_origin` names the user at your identity provider.

`npx lumoauth init` reads the sign-in library from `package.json`. When it finds Clerk, Auth.js, Auth0, Supabase or Firebase, it writes no sign-in entries of LumoAuth, and it asks that the agent may act on behalf of users. In this starter you then replace `requirePerson()` in `lib/session.ts` with the session check of your library. You also remove `lib/auth.ts`, `proxy.ts`, `app/api/auth` and `app/auth`.

The starter [`nextjs-agent-your-sign-in`](https://examples.lumoauth.dev/starters/nextjs-agent-your-sign-in) is this project with that change made. It runs with a local stand-in for your identity provider, and its README has the lines for Clerk, Auth0 and Supabase.

## Who may call the chat route

`/api/chat` first calls `requirePerson()` from `lib/session.ts`. Keep that line in every route that you add.

| Request | Answer |
|---|---|
| Not from a page of this application (the `Origin` header is not the origin of `NEXT_PUBLIC_LUMOAUTH_REDIRECT_URI`) | `403 forbidden_origin` |
| Nobody is signed in, or LumoAuth no longer accepts the session | `401 sign_in_required` |
| The project has no stored agent | `503 agent_not_registered` |
| The messages do not have the form of the AI SDK | `400 invalid_request` |

## Settings

`npx lumoauth init` writes these entries to `.env.local`. `.env.example` lists them for a deployment.

| Variable | Value |
|---|---|
| `LUMOAUTH_URL` | The root address of LumoAuth, such as `https://app.lumoauth.dev`, without `/orgs/...`. |
| `LUMOAUTH_ORG_ID` | Your organization ID, for example `acme-corp`. |
| `LUMOAUTH_HOME` | The folder of the agent's private key: `.lumoauth`. |
| `NEXT_PUBLIC_LUMOAUTH_URL`, `NEXT_PUBLIC_LUMOAUTH_ORG_ID` | The same two values, for the sign-in of the person. |
| `NEXT_PUBLIC_LUMOAUTH_CLIENT_ID` | The client ID of the Starter App of your organization. |
| `NEXT_PUBLIC_LUMOAUTH_REDIRECT_URI` | `http://localhost:3000/auth/callback`. The Starter App allows exactly this address, so the application runs on port 3000. |
| `LUMOAUTH_SECRET` | Server only. It encrypts the session cookie. |
| `AI_GATEWAY_API_KEY`, `AGENT_MODEL` | Optional. A real model in place of the scripted one. |

## Files

| File | What it does |
|---|---|
| `lib/lumoauth.ts` | Creates the agent from the stored key, and the Guard with its three answers. |
| `lib/tools/index.ts` | Names the three tools and puts each behind the Guard. |
| `lib/tools/list-invoices.ts`, `lib/tools/delete-customer-records.ts`, `lib/tools/refund-invoice.ts` | One tool each, with the capability that it needs and its risk. |
| `lib/tools/data.ts` | Sample invoices and customers in the memory of the server. |
| `app/api/chat/route.ts` | Runs the conversation and sends each decision of the Guard to the page. |
| `lib/decisions.ts` | The form of a decision, for the route and the page. |
| `lib/model.ts`, `lib/scripted-model.ts` | Choose the model: a real one with a key, else the scripted one. |
| `app/page.tsx`, `app/chat.tsx`, `app/globals.css` | The page: sign-in, the chat, and one card for each tool call. |
| `lib/auth.ts`, `app/api/auth/[...lumoauth]/route.ts`, `app/auth/callback/route.ts` | Sign-in and sign-out of the person, run by the server. |
| `lib/session.ts` | `requirePerson()`: the signed-in person, or the refusal. |
| `proxy.ts` | Replaces an access token of the person that is about to expire. |
| `next.config.js` | Security headers. No other site may show the application in a frame. |

## In production

- Register an application of your own in the portal, with the address of your deployment as redirect URI. The Starter App allows `localhost` addresses only. Set `NEXT_PUBLIC_LUMOAUTH_CLIENT_ID` and `NEXT_PUBLIC_LUMOAUTH_REDIRECT_URI` to its values, and build again.
- Set `LUMOAUTH_SECRET` to a new random value of at least 32 characters. Use the same value on every instance.
- Run `npx lumoauth init` once on the server, or in a setup step with a person present. Each machine has its own key. Keep `.lumoauth/` out of the container image and out of version control.
