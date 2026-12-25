"""A small agent with a LumoAuth identity and no stored secret.

Enroll this machine once:

    lumo agents enroll --name "my-first-agent" --capabilities documents:read

Then run the agent:

    python agent.py

The agent signs in with the key that the enrollment stored on this machine,
asks LumoAuth about one action that you granted and about one that nobody
granted, and stops at the refusal.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv
from lumoauth import LumoAuthAgent

load_dotenv()

BASE_URL = os.environ["LUMOAUTH_URL"].rstrip("/")
ORG_ID = os.environ["LUMOAUTH_ORG_ID"]
PROFILE = os.environ.get("LUMOAUTH_AGENT_PROFILE", "default")

# What the agent wants to do. The first action is in the enrollment command
# above. The second one is in no grant, so LumoAuth refuses it.
GRANTED_ACTION = "documents:read"
OTHER_ACTION = "payments:refund"


def stored_enrollment() -> tuple[dict, str]:
    """Read the enrollment that 'lumo agents enroll' stored on this machine."""
    home = Path(os.environ.get("LUMOAUTH_HOME") or Path.home() / ".lumoauth")
    url = urlparse(BASE_URL)
    deployment = (url.hostname or "").lower() + (f"_{url.port}" if url.port else "")
    directory = home / "agents" / deployment / ORG_ID
    document = directory / f"{PROFILE}.json"
    if not document.exists():
        sys.exit(
            "No agent is enrolled on this machine for this organization.\n"
            f'Run: lumo agents enroll --org {ORG_ID} --name "my-first-agent" --capabilities {GRANTED_ACTION}'
        )
    stored = json.loads(document.read_text())
    # The private key stays in its file. It is passed to the SDK in memory
    # and is never printed.
    return stored, (directory / stored["key_file"]).read_text()


def main() -> None:
    stored, private_key = stored_enrollment()
    agent = LumoAuthAgent(
        base_url=BASE_URL,
        org_id=ORG_ID,
        client_id=stored["agent_id"],
        private_key=private_key,
        key_id=stored["key_id"],
        dpop=True,  # every token is bound to a key of this process
    )
    agent.authenticate()
    print(f"Signed in as {stored['agent_id']} with a {agent.token_type} token. No secret was read.")

    for action in (GRANTED_ACTION, OTHER_ACTION):
        decision = agent.ask(action)
        if decision.get("allowed"):
            print(f"Allowed: {action}. {decision.get('reason', '')}")
            # The real work of the agent goes here.
        else:
            print(f"Refused: {action}. {decision.get('reason', '')}")
            print(f"LumoAuth recorded the refusal. To grant the action, edit the agent: {stored.get('agent_url', '')}")


if __name__ == "__main__":
    main()
