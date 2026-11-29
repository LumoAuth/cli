# LumoAuth Express Starter

```bash
npm install
npm start
```

`/auth/login` → LumoAuth → `/auth/callback` → session cookie → `/`.
`req.user` populated for every request after sign-in.

OAuth client redirect URI: `http://localhost:3000/auth/callback` (already
allowed on the **Starter App** client). To use a client of your own, create it
in the portal under **Applications → New application** with that redirect URI
and the grant types `authorization_code,refresh_token`, then set
`LUMO_CLIENT_ID` (and `LUMO_CLIENT_SECRET` for a confidential client) in `.env`.

## Sign out

`/auth/logout` clears the app's session, revokes the refresh token and sends
the browser to LumoAuth's end-session endpoint, which ends the LumoAuth
session and redirects to `APP_URL/` (`http://localhost:3000/`).

Register that address on the client: in the portal, open the application's
**Configuration** tab, expand **Logout**, enter `http://localhost:3000/` under
**Post-logout redirect URIs**, and click **Save configuration**. The Starter
App has no post-logout redirect URI. Without one, sign-out still ends the
LumoAuth session, but the browser stays on LumoAuth's signed-out page.

Keep `APP_URL` an absolute address: with a relative path, `@lumoauth/express`
clears only the app's session and the person stays signed in at LumoAuth.
In production, set `APP_URL` to your public address and register
`APP_URL/` on the client.

## Sign-out protection

Another site must not be able to sign the person out (logout CSRF), so the
sign-out route `/auth/logout` checks where the request comes from:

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
