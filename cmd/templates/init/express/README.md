# LumoAuth Express Starter

An Express service with sign-in routes and one protected API route.

```bash
npm install
npm start
```

Visit http://localhost:3000. The app sends you to the sign-in page of your organization and back.

## The application in LumoAuth

`LUMOAUTH_CLIENT_ID` in `.env` is the client ID of your application. The **Starter App** of your organization already allows the redirect URI `http://localhost:3000/auth/callback`. Copy its client ID from **Applications** in the portal. To use an application of your own, create it there with that redirect URI. For the type **Web application**, set `LUMOAUTH_CLIENT_SECRET` too.

The Starter App already has the address that sign-out returns to. On an OAuth client of your own, register it: open the application's **Configuration** tab, expand **Logout**, enter `http://localhost:3000/` under **Post-logout redirect URIs**, and click **Save configuration**. Check this also when sign-out does not come back to the app. Without it, sign-out still ends the LumoAuth session, but the browser stays on the LumoAuth signed-out page.

## Routes

- `GET /`: sends a signed-out visitor to `/auth/login`, or greets the signed-in person.
- `GET /api/me`: the profile of the signed-in person as JSON, or `401` without a session.
- `GET /auth/login` and `GET /auth/callback`: the sign-in, with Authorization Code and PKCE.
- `GET` and `POST /auth/logout`: clears the session, revokes the refresh token and ends the LumoAuth session. Another site cannot sign the person out: a link there leads to a page that asks first, and a form there gets `403`.

## In production

- Set `APP_URL` to your public `https://` address. The browser then sends the session cookie over HTTPS only. Register `APP_URL/auth/callback` as a redirect URI and `APP_URL/` as a post-logout redirect URI.
- When a proxy ends HTTPS in front of the app, set `TRUST_PROXY`. Express then reads the public address from `X-Forwarded-Proto` and `X-Forwarded-Host`. Without it, the redirect URI starts with `http:` and sign-in fails. Any client can send these headers, so name only your own proxy: its address or network (`10.0.0.5`, `loopback`), or the number of proxies (`1`). Use a number only when clients cannot reach the app past the proxy.
- `express-session` keeps the sessions in memory, so they are gone after a restart. Choose a [session store](https://expressjs.com/en/resources/middleware/session.html#compatible-session-stores).

Text that comes from a person or a token, such as an email address, can contain `<` and `>`. `server.js` escapes it with `escapeHtml`. Do the same for everything that you add.
