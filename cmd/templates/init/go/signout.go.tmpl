package main

import (
	"net/http"
	"net/url"
	"strings"
)

// signOutPaths are the routes that sign the person out: /signout (this
// app) and /auth/logout (lumo-auth-go's router).
var signOutPaths = map[string]bool{"/signout": true, "/auth/logout": true}

// signOutGuard stops other sites from signing the person out (logout CSRF):
//   - GET signs out at once only when the browser reports that the request is
//     not cross-site (Sec-Fetch-Site same-origin, or none for a typed
//     address or a bookmark). Otherwise it returns a confirmation page with
//     a button that sends a POST request to the same route, and changes nothing.
//   - HEAD always returns the confirmation page without changing state.
//   - POST signs out only when it comes from this app: Origin is the app's
//     own origin (or one of allowedOrigins), or, without Origin (or with
//     Origin "null", which a page with Referrer-Policy: no-referrer sends),
//     Sec-Fetch-Site is same-origin. The browser sets Sec-Fetch-Site; a page
//     cannot forge it. Anything else receives 403.
//
// appURL is the app's public address (APP_URL). allowedOrigins lists other
// trusted origins whose pages may send a POST sign-out request; it is empty by default.
func signOutGuard(appURL string, allowedOrigins []string, next http.Handler) http.Handler {
	allowed := map[string]bool{}
	if u, err := url.Parse(appURL); err == nil && u.Scheme != "" && u.Host != "" {
		allowed[u.Scheme+"://"+u.Host] = true
	}
	for _, o := range allowedOrigins {
		if o = strings.TrimRight(strings.TrimSpace(o), "/"); o != "" {
			allowed[o] = true
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !signOutPaths[req.URL.Path] {
			next.ServeHTTP(w, req)
			return
		}
		site := req.Header.Get("Sec-Fetch-Site")
		switch req.Method {
		case http.MethodGet:
			if site == "same-origin" || site == "none" {
				next.ServeHTTP(w, req)
				return
			}
			confirmSignOut(w, req.URL.Path)
		case http.MethodHead:
			confirmSignOut(w, req.URL.Path)
		case http.MethodPost:
			origin := req.Header.Get("Origin")
			if origin == "null" {
				origin = ""
			}
			if (origin != "" && allowed[origin]) || (origin == "" && site == "same-origin") {
				next.ServeHTTP(w, req)
				return
			}
			http.Error(w, "Sign-out refused: the request did not come from this app.", http.StatusForbidden)
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

// confirmSignOut returns the confirmation page: one sentence and a button
// that sends a POST request to the same route. It changes nothing.
func confirmSignOut(w http.ResponseWriter, path string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	// Not no-referrer: then the button's POST would carry Origin "null".
	h.Set("Referrer-Policy", "same-origin")
	// No form-action: sign-out redirects to LumoAuth, and Chromium applies
	// form-action to every redirect after a form submission.
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign out</title></head>
<body><p>Do you want to sign out?</p>
<form method="post" action="` + path + `"><button type="submit">Sign out</button></form>
</body></html>
`))
}
