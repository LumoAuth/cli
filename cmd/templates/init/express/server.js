import "dotenv/config";
import express from "express";
import session from "express-session";
import cookieParser from "cookie-parser";
import { lumoAuthMiddleware, requireAuth } from "@lumoauth/express";

const port = process.env.PORT || 3000;
// The app's own address, as the browser sees it.
const appUrl = new URL(process.env.APP_URL || `http://localhost:${port}`);
const localHttp = appUrl.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(appUrl.hostname);

const app = express();

// Behind a proxy that ends HTTPS, Express must read the public address from the
// X-Forwarded-* headers. Any client can send these headers, so name the proxies
// that may set them: TRUST_PROXY is their addresses or networks ("10.0.0.5",
// "loopback"), or the number of proxies in front of the app ("1").
const trustProxy = (process.env.TRUST_PROXY || "").trim();
if (trustProxy.toLowerCase() === "true") {
  throw new Error("TRUST_PROXY=true trusts every client. Name your proxy: its address, or the number of proxies.");
}
if (trustProxy) app.set("trust proxy", /^\d+$/.test(trustProxy) ? Number(trustProxy) : trustProxy);
else if (appUrl.protocol === "https:") {
  console.warn("APP_URL is https and TRUST_PROXY is empty. If a proxy ends HTTPS in front of this app, sign-in fails until you set TRUST_PROXY.");
}

app.use(cookieParser());
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  // The cookie goes over HTTPS only, except on http://localhost.
  cookie: { httpOnly: true, sameSite: "lax", secure: !localHttp },
}));

// Wires GET /auth/login, GET /auth/callback, GET|POST /auth/logout. Sets
// req.user from the session for downstream handlers.
app.use(lumoAuthMiddleware({
  baseUrl: process.env.LUMOAUTH_URL,
  organization: process.env.LUMOAUTH_ORG_ID,
  clientId: process.env.LUMOAUTH_CLIENT_ID,
  // Leave LUMOAUTH_CLIENT_SECRET empty for a public (PKCE-only) client such as
  // the Starter App.
  clientSecret: process.env.LUMOAUTH_CLIENT_SECRET || undefined,
  // Register this address as a post-logout redirect URI on the client.
  postLogoutRedirect: `${appUrl.origin}/`,
}));

// Text that comes from a person or a token is not safe in HTML: an email
// address can contain < and >. Escape each value that you put into a page.
const escapeHtml = (value) =>
  String(value).replace(/[&<>"']/g, (ch) => `&#${ch.charCodeAt(0)};`);

// A second line of defence: the browser runs no script, style or frame on
// these pages. Allow here what your own pages need.
const sendPage = (res, html) =>
  res
    .set({
      "Content-Security-Policy": "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
      "X-Content-Type-Options": "nosniff",
    })
    .type("html")
    .send(`<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>LumoAuth Express starter</title></head>\n<body>${html}</body></html>\n`);

app.get("/", (req, res) => {
  if (!req.user) return res.redirect("/auth/login");
  sendPage(res, `<h1>Hi ${escapeHtml(req.user.email ?? req.user.sub)}</h1><a href="/auth/logout">Sign out</a>`);
});

// Protected route: requireAuth() rejects with 401 when no session.
app.get("/api/me", requireAuth(), (req, res) => res.json(req.user));

app.listen(port, () => console.log(appUrl.origin));
