r"""An invoices MCP server protected by LumoAuth.

Run it with your organization and registered server ID in the environment
(register http://localhost:8000/mcp as the Resource URI for local development):

    LUMOAUTH_ORG_ID=acme-corp LUMOAUTH_MCP_SERVER_ID=mcp_... LUMOAUTH_MCP_SERVER_KEY=lmsk_... \
        python invoices_server.py

With the server key, the provider also applies LumoAuth's per-tool grants, tool
pinning and stop checks. Set PORT to listen on a different port (default 8000).
"""

from __future__ import annotations

import os

from fastmcp import FastMCP
from fastmcp.server.middleware import AuthMiddleware

from lumoauth_fastmcp import LumoAuthProvider, current_caller, require_scopes, require_user

auth = LumoAuthProvider()

mcp = FastMCP("Invoices", auth=auth, middleware=[AuthMiddleware(auth=require_scopes("mcp:read"))])

INVOICES = {
    "inv_1": {"id": "inv_1", "customer": "Northwind Labs", "amount": 1200, "status": "open"},
    "inv_2": {"id": "inv_2", "customer": "Contoso", "amount": 300, "status": "paid"},
}


# A tool counts as read-only in LumoAuth only when its definition says so.
@mcp.tool(annotations={"readOnlyHint": True})
def list_invoices() -> list[dict]:
    """List open and paid invoices."""
    return list(INVOICES.values())


@mcp.tool(annotations={"readOnlyHint": True})
def whoami() -> dict:
    """Show who LumoAuth says is calling."""
    caller = current_caller()
    if caller is None:
        return {"transport": "stdio"}
    return {
        "subject": caller.sub,
        "agent": caller.agent_id,
        "acting_for": caller.sub if caller.is_delegated else None,
        "actor": caller.actor,
        "scopes": list(caller.scopes),
    }


@mcp.tool(auth=require_scopes("invoices:refund"))
def refund(invoice_id: str) -> str:
    """Refund an invoice. Needs the invoices:refund scope."""
    invoice = INVOICES.get(invoice_id)
    if invoice is None:
        raise ValueError(f"Unknown invoice: {invoice_id}")
    invoice["status"] = "refunded"
    return f"Refunded {invoice['amount']} to {invoice['customer']}"


@mcp.tool(auth=require_user())
def change_bank_details(iban: str) -> str:
    """Change the payout account. Only a person may do this, never an agent."""
    return f"Payout account changed to {iban[:4]}…"


if __name__ == "__main__":
    mcp.run(transport="http", host="127.0.0.1", port=int(os.environ.get("PORT", "8000")))
