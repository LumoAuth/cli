# LumoAuth FastAPI Starter

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload --port 3000
```

Then visit http://localhost:3000.

Sets up `/auth/login`, `/auth/callback`, `/auth/logout` via the LumoAuth
Python SDK's FastAPI router. The `get_current_user` dependency injects the
signed-in user into protected routes (`/api/me`).

OAuth client redirect URI: `http://localhost:3000/auth/callback` (already
allowed on the **Starter App** client). If you run on another port, register
that port's `/auth/callback` on the client too.

## Sign out

`/auth/logout` of the router ends only the app's session: the person stays
signed in at LumoAuth, so the next `/auth/login` needs no password. The page
links to `/signout` instead, which removes the router's data from the session
and sends the browser to LumoAuth's end-session endpoint. LumoAuth ends its
session and redirects to `APP_URL/` (`http://localhost:3000/`).

Register that address on the client: in the portal, open the application's
**Configuration** tab, expand **Logout**, enter `http://localhost:3000/` under
**Post-logout redirect URIs**, and click **Save configuration**. The Starter
App has none. Without it, sign-out still ends the LumoAuth session, but the
browser stays on LumoAuth's signed-out page. In production, set `APP_URL` to
your public address and register `APP_URL/`.

## Where the tokens are kept

The router keeps the profile and the access, refresh and ID tokens in
Starlette's session, which is a cookie that is signed with `SESSION_SECRET`,
not encrypted: anyone who holds the cookie can read the tokens. Serve the app
over HTTPS in production and set `https_only=True` on `SessionMiddleware`.
The cookie is about 3,200 characters with the default scopes; browsers refuse
a cookie above 4,096 bytes, so request only the scopes that you need.

## Sign-out protection

Another site must not be able to sign the person out (logout CSRF), so the
sign-out routes `/signout` and `/auth/logout` check where the request comes from:

- A GET from this app's own pages (a click on **Sign out**) or a typed
  address signs out at once. A GET from another site, or from a browser that
  does not say where the request comes from (no `Sec-Fetch-Site` header),
  shows a page that asks "Do you want to sign out?" with a **Sign out**
  button. That page changes nothing.
- A POST signs out only when its `Origin` is this app (`APP_URL`), or, without
  `Origin` (or with `Origin: null`, which a page with
  `Referrer-Policy: no-referrer` sends), when `Sec-Fetch-Site` is
  `same-origin`. Anything else gets 403.

To let pages of another trusted origin POST a sign-out, list it in
`SIGNOUT_ALLOWED_ORIGINS` (comma-separated, empty by default). Keep `APP_URL`
the public address of the app, because the check compares origins with it.
