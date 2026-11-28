# LumoAuth Go Starter

```bash
go mod tidy
go run .
```

Visit http://localhost:3000. `/auth/login` redirects to LumoAuth; on return
your session cookie is set and `lumoauth.UserFromContext(ctx)` resolves to
the signed-in user.

OAuth client redirect URI: `http://localhost:3000/auth/callback` (already
allowed on the **Starter App** client).

## Before the first sign-in: opaque access tokens

`lumo-auth-go` keeps the profile and the access, refresh and ID tokens in one
signed session cookie, which must fit in 4,096 characters. A JWT access token
(the default, also on the Starter App) and an ID token together do not fit,
and the sign-in stops at `/auth/callback` with
`could not save the session: securecookie: the value is too long`.

Set the client to opaque access tokens: in the portal, open the application's
**Security** tab, choose **Opaque tokens** under **Token settings** →
**Access token format**, and click **Save token settings**.

The cookie is signed with `SESSION_SECRET`, not encrypted: anyone who holds it
can read the tokens. Keep `APP_ENV=production` (Secure cookie, HTTPS only)
when you deploy.

## Sign out

`/auth/logout` ends only the app's session: the person stays signed in at
LumoAuth, so the next `/auth/login` needs no password. The page links to
`/signout` instead, which also revokes the refresh token and sends the browser
to LumoAuth's end-session endpoint. LumoAuth ends its session and redirects to
`APP_URL/` (`http://localhost:3000/`).

Register that address on the client: open the application's
**Configuration** tab, expand **Logout**, enter `http://localhost:3000/` under
**Post-logout redirect URIs**, and click **Save configuration**. The Starter
App has none. Without it, sign-out still ends the LumoAuth session, but the
browser stays on LumoAuth's signed-out page. In production, set `APP_URL` to
your public address and register `APP_URL/`.
