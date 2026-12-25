"""LumoAuth + FastAPI starter.

Run:  uvicorn main:app --reload --port 3000
Visit http://localhost:3000 — you'll be redirected to LumoAuth to sign in.
"""
import os
from html import escape
from urllib.parse import urlsplit

from dotenv import load_dotenv
from fastapi import FastAPI, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

from lumoauth.fastapi import lumo_auth_router, get_current_user, require_auth, User

load_dotenv()

app = FastAPI()

# The app's own address, as the browser sees it.
APP_URL = (os.environ.get("APP_URL") or "http://localhost:3000").rstrip("/")
_app = urlsplit(APP_URL)
_local_http = _app.scheme == "http" and _app.hostname in ("localhost", "127.0.0.1", "::1")

# The session is a cookie that is signed, not encrypted. The browser sends it
# over HTTPS only, except when APP_URL is http://localhost.
app.add_middleware(
    SessionMiddleware,
    secret_key=os.environ["SESSION_SECRET"],
    https_only=not _local_http,
)

# Mounts /auth/login, /auth/callback, /auth/logout under the prefix.
app.include_router(
    lumo_auth_router(
        base_url=os.environ["LUMOAUTH_URL"],
        organization=os.environ["LUMOAUTH_ORG_ID"],
        client_id=os.environ["LUMOAUTH_CLIENT_ID"],
        # Leave LUMOAUTH_CLIENT_SECRET empty for a public (PKCE-only) client such
        # as the Starter App.
        client_secret=os.environ.get("LUMOAUTH_CLIENT_SECRET") or None,
        callback_path="/auth/callback",
        # Register this address as a post-logout redirect URI on the client.
        post_logout_redirect=f"{APP_URL}/",
    ),
    prefix="/auth",
)

# A second line of defence behind escape(): the browser runs no script, style
# or frame on these pages. Allow here what your own pages need.
PAGE_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
}


@app.get("/", response_class=HTMLResponse)
def root(request: Request, user: User | None = Depends(get_current_user)):
    if user is None:
        return RedirectResponse("/auth/login")
    # Text that comes from a person or a token is not safe in HTML: an email
    # address can contain < and >. Escape each value that you put into a page.
    name = escape(user.email or user.sub)
    return HTMLResponse(
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>LumoAuth FastAPI starter</title></head>\n'
        f'<body><h1>Hi {name}</h1><a href="/auth/logout">Sign out</a></body></html>\n',
        headers=PAGE_HEADERS,
    )


# Protected route: require_auth() responds 401 when there is no session.
@app.get("/api/me")
def me(user: User = Depends(require_auth())):
    return user.model_dump()
