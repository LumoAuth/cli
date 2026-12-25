# Agent starter

A small Python agent with a LumoAuth identity. It holds no API key and no
client secret: the agent signs in with a key pair that was created on this
machine, and its tokens are bound to a key (DPoP), so a token that leaks does
not work elsewhere.

## Run it

1. Enroll this machine. The command shows a link and a code. Open the link
   while you are signed in to your organization, compare the key fingerprint,
   and approve.

   ```bash
   lumo agents enroll --name "my-first-agent" --capabilities documents:read
   ```

2. Install and run.

   ```bash
   python3 -m venv .venv && . .venv/bin/activate
   pip install -r requirements.txt
   python agent.py
   ```

The agent asks LumoAuth about two actions. `documents:read` is allowed,
because you granted it in step 1. `payments:refund` is refused, because
nobody granted it:

```
Signed in as agt_… with a DPoP token. No secret was read.
Allowed: documents:read. Agent has authorized capability for 'documents:read'.
Refused: payments:refund. Agent lacks required capability for 'payments:refund'.
```

Both decisions are in the audit log of the organization, under the agent.

## Where to go from here

- Put your tool calls behind `agent.ask(...)`: call the tool only when the
  answer is allowed.
- Check your MCP server from the outside: `lumo mcp doctor <its address> --agent <agent id>`.
- For a job in CI, use workload identity in place of an enrollment:
  `lumo agents create --help` shows the command.

## Files

- `agent.py`: the agent.
- `.env`: the address of LumoAuth and the organization. No secret.
- The key is not in this folder. `lumo agents enrollments` shows where it is.
