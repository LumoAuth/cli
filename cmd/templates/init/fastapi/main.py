"""LumoAuth + FastAPI starter.

Run:  uvicorn main:app --reload --port 3000
Visit http://localhost:3000 — you'll be redirected to LumoAuth to sign in.
"""
import os
from urllib.parse import urlencode, urlsplit

from dotenv import load_dotenv
from fastapi import FastAPI, Depends, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from starlette.middleware.sessions import SessionMiddleware

from lumoauth.fastapi import lumo_auth_router, get_current_user, require_auth, User

load_dotenv()

app = FastAPI()

# The session lives in a cookie that is signed, not encrypted: serve the app
# over HTTPS in production and set https_only=True.
app.add_middleware(SessionMiddleware, secret_key=os.environ["SESSION_SECRET"])

# The app's own address. /signout comes back to APP_URL + "/".
APP_URL = (os.environ.get("APP_URL") or "http://localhost:3000").rstrip("/")

# Keeps other sites from signing the person out (logout CSRF), for /signout
# (this app) and /auth/logout (the router):
# - GET signs out at once only when the browser says that the request is not
#   cross-site (Sec-Fetch-Site same-origin, or none for a typed address or a
#   bookmark). Otherwise it answers a confirmation page with a button that
#   POSTs to the same route, and changes nothing.
# - POST signs out only when it comes from this app: Origin is the app's own
#   origin (or one of SIGNOUT_ALLOWED_ORIGINS), or, without Origin (or with
#   Origin "null", which a page with Referrer-Policy: no-referrer sends),
#   Sec-Fetch-Site is same-origin. The browser sets Sec-Fetch-Site; a page
#   cannot forge it. Anything else is refused with 403.
SIGN_OUT_PATHS = {"/signout", "/auth/logout"}
_app = urlsplit(APP_URL)
SIGN_OUT_ORIGINS = {f"{_app.scheme}://{_app.netloc}"} | {
    o.strip().rstrip("/") for o in os.environ.get("SIGNOUT_ALLOWED_ORIGINS", "").split(",") if o.strip()
}
CONFIRM_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign out</title></head>
<body><p>Do you want to sign out?</p>
<form method="post" action="{path}"><button type="submit">Sign out</button></form>
</body></html>
"""


@app.middleware("http")
async def sign_out_guard(request: Request, call_next):
    path = request.url.path
    if path not in SIGN_OUT_PATHS:
        return await call_next(request)
    site = request.headers.get("sec-fetch-site")
    if request.method in ("GET", "HEAD"):
        if site in ("same-origin", "none"):
            return await call_next(request)
        return HTMLResponse(CONFIRM_PAGE.format(path=path), headers={
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            # Not no-referrer: then the button's POST would carry Origin "null".
            "Referrer-Policy": "same-origin",
            # No form-action: the sign-out redirects to LumoAuth, and Chromium
            # applies form-action to every redirect after a form submission.
            "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
        })
    if request.method == "POST":
        origin = request.headers.get("origin")
        if origin == "null":
            origin = None
        if (origin in SIGN_OUT_ORIGINS) if origin else site == "same-origin":
            return await call_next(request)
        return PlainTextResponse("Sign-out refused: the request did not come from this app.", status_code=403)
    return Response(status_code=405, headers={"Allow": "GET, POST"})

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
# GET for the page's link, POST for the confirmation page of sign_out_guard.
@app.api_route("/signout", methods=["GET", "POST"])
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
