# LumoAuth Go Starter

A Go service on `chi` with sign-in routes, a guard for sign-out and one protected API route.

```bash
go mod tidy
go run .
```

Visit http://localhost:3000. `/auth/login` redirects to LumoAuth. After sign-in, the SDK sets an encrypted session cookie, and `lumoauth.UserFromContext(ctx)` returns the signed-in user.

## The application in LumoAuth

`LUMOAUTH_CLIENT_ID` in `.env` is the client ID of your application. The **Starter App** of your organization already allows the redirect URI `http://localhost:3000/auth/callback`. Copy its client ID from **Applications** in the portal. To use an application of your own, create it there with that redirect URI.

The Starter App already has the address that sign-out returns to. On an OAuth client of your own, register it: open the application's **Configuration** tab, expand **Logout**, enter `http://localhost:3000/` under **Post-logout redirect URIs**, and click **Save configuration**. Check this also when sign-out does not come back to the app. Without it, sign-out still ends the LumoAuth session, but the browser stays on the LumoAuth signed-out page.

## Routes

- `GET /`: sends a signed-out visitor to `/auth/login`, or greets the signed-in person.
- `GET /api/me`: the signed-in user as JSON, or `401` without a session.
- `GET /auth/login` and `GET /auth/callback`: the sign-in, with Authorization Code and PKCE.
- `GET` and `POST /signout` and `/auth/logout`: revokes the refresh token, clears the session cookies and ends the LumoAuth session.

## Sign-out protection

Another site must not be able to sign the person out (logout CSRF), so `signout.go` checks where a request to `/signout` or `/auth/logout` comes from:

- A GET from this app's own pages (a click on **Sign out**) or a typed address signs out at once. A GET from another site, or from a browser that does not send `Sec-Fetch-Site`, shows a page that asks "Do you want to sign out?" with a button. That page changes nothing.
- A POST signs out only when its `Origin` is this app (`APP_URL`), or, without `Origin` (or with `Origin: null`), when `Sec-Fetch-Site` is `same-origin`. Anything else gets `403`.

To let pages of another trusted origin POST a sign-out, list it in `SIGNOUT_ALLOWED_ORIGINS` (comma-separated, empty by default).

## In production

Set `APP_URL` to your public `https://` address. The session cookie then carries the `Secure` attribute, and the sign-out guard compares origins with that address. Register `APP_URL/auth/callback` as a redirect URI and `APP_URL/` as a post-logout redirect URI.

Text that comes from a person or a token, such as an email address, can contain `<` and `>`. `main.go` escapes it with `html.EscapeString`. Do the same for everything that you add, or use `html/template`.
