"""LumoAuth + FastAPI starter.

Run:  uvicorn main:app --reload --port 3000
Visit http://localhost:3000 — you'll be redirected to LumoAuth to sign in.
"""
import os
from urllib.parse import urlencode

from dotenv import load_dotenv
from fastapi import FastAPI, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

from lumoauth.fastapi import lumo_auth_router, get_current_user, require_auth, User

load_dotenv()

app = FastAPI()

# The session lives in a cookie that is signed, not encrypted: serve the app
# over HTTPS in production and set https_only=True.
app.add_middleware(SessionMiddleware, secret_key=os.environ["SESSION_SECRET"])

# The app's own address. /signout comes back to APP_URL + "/".
APP_URL = (os.environ.get("APP_URL") or "http://localhost:3000").rstrip("/")

# Mounts /auth/login, /auth/callback, /auth/logout under the prefix.
app.include_router(
    lumo_auth_router(
        base_url=os.environ["LUMO_BASE_URL"],
        organization=os.environ["LUMO_ORG_ID"],
        client_id=os.environ["LUMO_CLIENT_ID"],
        # Leave LUMO_CLIENT_SECRET empty for a public (PKCE-only) client such
        # as the Starter App.
        client_secret=os.environ.get("LUMO_CLIENT_SECRET") or None,
        callback_path="/auth/callback",
    ),
    prefix="/auth",
)


@app.get("/", response_class=HTMLResponse)
def root(request: Request, user: User | None = Depends(get_current_user)):
    if user is None:
        return RedirectResponse("/auth/login")
    return f"<h1>Hi {user.email}</h1><a href='/signout'>Sign out</a>"


# Protected route: require_auth() responds 401 when there is no session.
@app.get("/api/me")
def me(user: User = Depends(require_auth())):
    return user.model_dump()


# /auth/logout of lumoauth 1.7.0 ends only this app's session: the person
# stays signed in at LumoAuth. /signout also ends the LumoAuth session through
# its end-session endpoint, which then redirects to APP_URL + "/" (register
# that address as a post-logout redirect URI on the client).
@app.get("/signout")
def sign_out(request: Request):
    # The router keeps its data under the session key "__lumoauth".
    tokens = (request.session.pop("__lumoauth", None) or {}).get("tokens") or {}
    if not tokens.get("id_token"):
        return RedirectResponse("/", status_code=302)
    query = urlencode({
        "id_token_hint": tokens["id_token"],
        "post_logout_redirect_uri": APP_URL + "/",
    })
    logout_url = (
        os.environ["LUMO_BASE_URL"].rstrip("/")
        + f"/orgs/{os.environ['LUMO_ORG_ID']}/api/v1/oauth/logout?{query}"
    )
    return RedirectResponse(logout_url, status_code=302)
