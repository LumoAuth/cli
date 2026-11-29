import "dotenv/config";
import express from "express";
import session from "express-session";
import cookieParser from "cookie-parser";
import { lumoAuthMiddleware, requireAuth } from "@lumoauth/express";

const app = express();
app.use(cookieParser());
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production" },
}));

const port = process.env.PORT || 3000;
// The app's own address. Sign-out comes back to APP_URL + "/".
const appUrl = (process.env.APP_URL || `http://localhost:${port}`).replace(/\/+$/, "");

// Keeps other sites from signing the person out (logout CSRF). Runs before
// the SDK's /auth/logout:
// - GET signs out at once only when the browser says that the request is not
//   cross-site (Sec-Fetch-Site same-origin, or none for a typed address or a
//   bookmark). Otherwise it answers a confirmation page with a button that
//   POSTs to the same route, and changes nothing.
// - POST signs out only when it comes from this app: Origin is the app's own
//   origin (or one of SIGNOUT_ALLOWED_ORIGINS), or, without Origin (or with
//   Origin "null", which a page with Referrer-Policy: no-referrer sends),
//   Sec-Fetch-Site is same-origin. The browser sets Sec-Fetch-Site; a page
//   cannot forge it. Anything else is refused with 403.
const signOutOrigins = new Set([
  new URL(appUrl).origin,
  ...(process.env.SIGNOUT_ALLOWED_ORIGINS || "").split(",").map((o) => o.trim().replace(/\/+$/, "")).filter(Boolean),
]);
app.all("/auth/logout", (req, res, next) => {
  const site = req.get("sec-fetch-site");
  if (req.method === "GET" || req.method === "HEAD") {
    if (site === "same-origin" || site === "none") return next();
    return res
      .status(200)
      .set({
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        // Not no-referrer: then the button's POST would carry Origin "null".
        "Referrer-Policy": "same-origin",
        // No form-action: the sign-out redirects to LumoAuth, and Chromium
        // applies form-action to every redirect after a form submission.
        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
      })
      .type("html")
      .send(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign out</title></head>
<body><p>Do you want to sign out?</p>
<form method="post" action="/auth/logout"><button type="submit">Sign out</button></form>
</body></html>
`);
  }
  if (req.method === "POST") {
    const origin = req.get("origin") === "null" ? undefined : req.get("origin");
    if (origin ? signOutOrigins.has(origin) : site === "same-origin") return next();
    return res.status(403).type("text").send("Sign-out refused: the request did not come from this app.");
  }
  return res.status(405).set("Allow", "GET, POST").end();
});

// Wires GET /auth/login, GET /auth/callback, GET|POST /auth/logout. Sets
// req.user from the session for downstream handlers.
app.use(lumoAuthMiddleware({
  baseUrl: process.env.LUMO_BASE_URL,
  organization: process.env.LUMO_ORG_ID,
  clientId: process.env.LUMO_CLIENT_ID,
  // Leave LUMO_CLIENT_SECRET empty for a public (PKCE-only) client such as
  // the Starter App.
  clientSecret: process.env.LUMO_CLIENT_SECRET || undefined,
  // An absolute address, so that /auth/logout also ends the LumoAuth
  // session (with a relative path such as "/", @lumoauth/express 1.7.0
  // clears only this app's session and the person stays signed in at
  // LumoAuth). Register it as a post-logout redirect URI on the client.
  postLogoutRedirect: `${appUrl}/`,
}));

app.get("/", (req, res) => {
  if (!req.user) return res.redirect("/auth/login");
  res.send(`<h1>Hi ${req.user.email}</h1><a href="/auth/logout">Sign out</a>`);
});

// Protected route: requireAuth() rejects with 401 when no session.
app.get("/api/me", requireAuth(), (req, res) => res.json(req.user));

app.listen(port, () => console.log(appUrl));
