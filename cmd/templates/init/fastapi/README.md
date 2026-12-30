# LumoAuth FastAPI Starter

A FastAPI service with sign-in routes and one protected API route.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload --port 3000
```

Visit http://localhost:3000. The app sends you to the sign-in page of your organization and back.

## The application in LumoAuth

`LUMOAUTH_CLIENT_ID` in `.env` is the client ID of your application. The **Starter App** of your organization already allows the redirect URI `http://localhost:3000/auth/callback`. Copy its client ID from **Applications** in the portal. To use an application of your own, create it there with that redirect URI. For the type **Web application**, set `LUMOAUTH_CLIENT_SECRET` too. If you run on another port, register that port's `/auth/callback` and change `APP_URL`.

The Starter App already has the address that sign-out returns to. On an OAuth client of your own, register it: open the application's **Configuration** tab, expand **Logout**, enter `http://localhost:3000/` under **Post-logout redirect URIs**, and click **Save configuration**. Check this also when sign-out does not come back to the app. Without it, sign-out still ends the LumoAuth session, but the browser stays on the LumoAuth signed-out page.

## Routes

- `GET /`: sends a signed-out visitor to `/auth/login`, or greets the signed-in person.
- `GET /api/me`: the profile of the signed-in person as JSON, or `401` without a session.
- `GET /auth/login` and `GET /auth/callback`: the sign-in, with Authorization Code and PKCE.
- `GET` and `POST /auth/logout`: clears the session, revokes the refresh token and ends the LumoAuth session. Another site cannot sign the person out: a link there leads to a page that asks first, and a form there gets `403`.

## In production

- Set `APP_URL` to your public `https://` address. The browser then sends the session cookie over HTTPS only. Register `APP_URL/auth/callback` as a redirect URI and `APP_URL/` as a post-logout redirect URI.
- When a proxy ends HTTPS in front of the app, tell Uvicorn its address, so that it reads the public address from the headers of the proxy. Name only your own proxy, because any client can send these headers:

  ```bash
  uvicorn main:app --port 3000 --proxy-headers --forwarded-allow-ips 10.0.0.5
  ```

- The session cookie holds the profile and the tokens. `SESSION_SECRET` signs it and does not encrypt it, so a person who has the cookie can read the tokens. Browsers refuse a cookie above 4,096 bytes: ask only for the scopes that you need.
- The session lasts as long as its cookie, 14 days by default. Set `max_age` of `SessionMiddleware` to change it.

Text that comes from a person or a token, such as an email address, can contain `<` and `>`. `main.py` escapes it with `html.escape`. Do the same for everything that you add, or use a template engine that escapes by itself.
