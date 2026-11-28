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
