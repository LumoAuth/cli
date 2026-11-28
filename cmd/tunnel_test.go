package cmd

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/lumoauth/cli/internal/client"
	"github.com/lumoauth/cli/internal/config"
)

// syncBuffer is a bytes.Buffer that the tunnel goroutine and the test can
// share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// fakeTunnelServer is the server side of `lumo tunnel`: start, stream, stop.
// stream writes one stream; it is called once per connection.
type fakeTunnelServer struct {
	t       *testing.T
	stream  func(w http.ResponseWriter, f http.Flusher, r *http.Request, n int)
	mu      sync.Mutex
	streams int
	stops   int
	auths   []string
	srv     *httptest.Server
	// start is the answer to /tunnel/start; empty = the answer of a server
	// that does not sign tunnel events (no signing_secret).
	start string
}

func newFakeTunnelServer(t *testing.T, stream func(w http.ResponseWriter, f http.Flusher, r *http.Request, n int)) *fakeTunnelServer {
	f := &fakeTunnelServer{t: t, stream: stream}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.auths = append(f.auths, r.Header.Get("Authorization"))
		f.mu.Unlock()
		base := "/orgs/acme/api/v1/admin/webhooks/tunnel"
		switch {
		case r.Method == "POST" && r.URL.Path == base+"/start":
			w.Header().Set("Content-Type", "application/json")
			start := f.start
			if start == "" {
				start = `{"data":{"webhook_id":7,"session_id":"s1","tunnel_url":"tunnel://s1"}}`
			}
			_, _ = w.Write([]byte(start))
		case r.Method == "POST" && r.URL.Path == base+"/7/stop":
			f.mu.Lock()
			f.stops++
			f.mu.Unlock()
			_, _ = w.Write([]byte(`{"message":"Tunnel closed"}`))
		case r.Method == "GET" && r.URL.Path == base+"/7/stream":
			f.mu.Lock()
			f.streams++
			n := f.streams
			f.mu.Unlock()
			fl, _ := w.(http.Flusher)
			f.stream(w, fl, r, n)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeTunnelServer) counts() (streams, stops int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.streams, f.stops
}

func (f *fakeTunnelServer) tunnel(to string, log io.Writer) *tunnel {
	return &tunnel{
		baseURL:  f.srv.URL,
		orgID:    "acme",
		auth:     "ApiKey lmk_test",
		to:       to,
		requests: client.NewHTTPClient(false, tunnelRequestTimeout),
		stream:   client.NewHTTPClient(false, 0),
		log:      log,
	}
}

func writeSSE(w http.ResponseWriter, f http.Flusher, s string) {
	_, _ = w.Write([]byte(s))
	if f != nil {
		f.Flush()
	}
}

// setTunnelTimeouts shortens the tunnel's timeouts for one test.
func setTunnelTimeouts(t *testing.T, request, idle, reconnect time.Duration) {
	t.Helper()
	oldReq, oldIdle, oldRe := tunnelRequestTimeout, tunnelIdleTimeout, tunnelReconnectDelay
	tunnelRequestTimeout, tunnelIdleTimeout, tunnelReconnectDelay = request, idle, reconnect
	t.Cleanup(func() {
		tunnelRequestTimeout, tunnelIdleTimeout, tunnelReconnectDelay = oldReq, oldIdle, oldRe
	})
}

// A stream that lives longer than the request timeout is not cut: the
// stream has no overall deadline, only the idle watchdog (CLI-1).
func TestTunnelStreamOutlivesRequestTimeout(t *testing.T) {
	setTunnelTimeouts(t, 150*time.Millisecond, 2*time.Second, 10*time.Millisecond)

	received := make(chan http.Header, 1)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.Header.Clone()
	}))
	defer hook.Close()

	srv := newFakeTunnelServer(t, func(w http.ResponseWriter, f http.Flusher, r *http.Request, n int) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, f, ": connected\n\n")
		// Heartbeats for four times the request timeout, then one event.
		for i := 0; i < 12; i++ {
			time.Sleep(50 * time.Millisecond)
			writeSSE(w, f, ": heartbeat\n\n")
		}
		writeSSE(w, f, "event: webhook\ndata: {\"delivery_id\":\"d1\",\"event_name\":\"user.created\",\"payload\":{\"id\":\"u1\"},\"received_at\":\"2026-11-27T10:00:00+00:00\"}\n\n")
		<-r.Context().Done()
	})

	var log syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.tunnel(hook.URL, &log).run(ctx) }()

	select {
	case h := <-received:
		if h.Get("X-LumoAuth-Event") != "user.created" || h.Get("X-LumoAuth-Delivery") != "d1" {
			t.Fatalf("forwarded headers = %v", h)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("event never reached the local handler; log:\n%s", log.String())
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run: %v", err)
	}
	streams, stops := srv.counts()
	if streams != 1 {
		t.Fatalf("stream was opened %d times, want 1 (it must not be cut by the request timeout); log:\n%s", streams, log.String())
	}
	if stops != 1 {
		t.Fatalf("stop called %d times, want 1", stops)
	}
	if strings.Contains(log.String(), "stream dropped") {
		t.Fatalf("stream should not drop; log:\n%s", log.String())
	}
}

// A silent stream (no heartbeat) is given up after the idle timeout and a
// new one is opened.
func TestTunnelReconnectsAfterIdleTimeout(t *testing.T) {
	setTunnelTimeouts(t, time.Second, 200*time.Millisecond, 10*time.Millisecond)

	srv := newFakeTunnelServer(t, func(w http.ResponseWriter, f http.Flusher, r *http.Request, n int) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, f, ": connected\n\n")
		<-r.Context().Done()
	})

	var log syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.tunnel("http://127.0.0.1:1/unused", &log).run(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if streams, _ := srv.counts(); streams >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no second stream after the idle timeout; log:\n%s", log.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	if !strings.Contains(log.String(), "no data from the server") {
		t.Fatalf("log should name the idle timeout; got:\n%s", log.String())
	}
}

// Ctrl+C ends the tunnel at once, also while the stream is silent, and
// deletes the tunnel webhook (CLI-1). Runs the real command and sends it
// SIGINT, so it covers the signal wiring too.
func TestTunnelCtrlCStopsAtOnceAndDeletesWebhook(t *testing.T) {
	setTunnelTimeouts(t, time.Second, time.Minute, 10*time.Millisecond)

	opened := make(chan struct{}, 1)
	srv := newFakeTunnelServer(t, func(w http.ResponseWriter, f http.Flusher, r *http.Request, n int) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, f, ": connected\n\n")
		opened <- struct{}{}
		// Silent well past the point where the test gives up.
		select {
		case <-r.Context().Done():
		case <-time.After(30 * time.Second):
		}
	})

	t.Setenv("LUMO_CONFIG_DIR", t.TempDir())
	t.Setenv(config.EnvProfile, "")
	config.SetProfileOverride("")
	t.Setenv("LUMO_API_KEY", "lmk_test")
	t.Setenv("LUMO_ORG", "acme")
	t.Setenv("LUMO_BASE_URL", srv.srv.URL)

	var log syncBuffer
	resetCommandFlags(rootCmd)
	rootCmd.SetArgs([]string{"tunnel", "--to", "http://127.0.0.1:1/unused"})
	rootCmd.SetErr(&log)
	defer func() {
		rootCmd.SetArgs(nil)
		rootCmd.SetErr(nil)
		resetCommandFlags(rootCmd)
	}()

	done := make(chan error, 1)
	go func() { done <- rootCmd.Execute() }()

	select {
	case <-opened:
	case <-time.After(5 * time.Second):
		t.Fatalf("stream never opened; log:\n%s", log.String())
	}
	// The stream is open, so the command has registered its signal handler.
	// Give the CLI time to block in its read of the silent stream.
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("tunnel: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("tunnel did not stop within 3 s of SIGINT; log:\n%s", log.String())
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("tunnel took %s to stop after SIGINT", took)
	}
	if _, stops := srv.counts(); stops != 1 {
		t.Fatalf("stop called %d times, want 1", stops)
	}
	if !strings.Contains(log.String(), "Tunnel closed") {
		t.Fatalf("log should confirm the close; got:\n%s", log.String())
	}
}

// A stream that the server refuses for good (the tunnel webhook is gone)
// ends the command with an error instead of reconnecting forever.
func TestTunnelStopsWhenStreamIsRefused(t *testing.T) {
	setTunnelTimeouts(t, time.Second, time.Minute, 10*time.Millisecond)
	srv := newFakeTunnelServer(t, func(w http.ResponseWriter, f http.Flusher, r *http.Request, n int) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"Webhook not found"}`))
	})
	var log syncBuffer
	err := srv.tunnel("http://127.0.0.1:1/unused", &log).run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("want an HTTP 404 error, got %v", err)
	}
	if streams, stops := srv.counts(); streams != 1 || stops != 1 {
		t.Fatalf("streams=%d stops=%d, want 1 and 1", streams, stops)
	}
}

// A 401 on the stream asks for a fresh credential once (an expired 'lumo
// login' token is refreshed) and carries on with it.
func TestTunnelRefreshesCredentialAfter401(t *testing.T) {
	setTunnelTimeouts(t, time.Second, time.Minute, 10*time.Millisecond)
	// 1: stale credential → 401; 2: fresh credential → a stream that ends;
	// 3: refused for good, so that run returns.
	srv := newFakeTunnelServer(t, func(w http.ResponseWriter, f http.Flusher, r *http.Request, n int) {
		switch {
		case r.Header.Get("Authorization") != "Bearer fresh":
			w.WriteHeader(http.StatusUnauthorized)
		case n == 2:
			w.Header().Set("Content-Type", "text/event-stream")
			writeSSE(w, f, ": connected\n\n")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	tun := srv.tunnel("http://127.0.0.1:1/unused", io.Discard)
	tun.auth = "Bearer stale"
	calls := 0
	tun.reauth = func() (string, error) { calls++; return "Bearer fresh", nil }

	err := tun.run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("want the final 404, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("reauth called %d times, want 1", calls)
	}
	if streams, _ := srv.counts(); streams != 3 {
		t.Fatalf("streams = %d, want 3 (401, fresh stream, 404)", streams)
	}
}

// Tunnel events are forwarded as the stream carries them: the event's data
// as the body, the event name and delivery id as headers, and no signature
// or signing time (the server's stream has none). The command says so when
// it opens and in its help (CLI-2).
func TestTunnelForwardsUnsignedDataAndSaysSo(t *testing.T) {
	setTunnelTimeouts(t, time.Second, 2*time.Second, 10*time.Millisecond)

	type got struct {
		header http.Header
		body   string
	}
	received := make(chan got, 1)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		received <- got{r.Header.Clone(), string(b)}
	}))
	defer hook.Close()

	srv := newFakeTunnelServer(t, func(w http.ResponseWriter, f http.Flusher, r *http.Request, n int) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, f, ": connected\n\nevent: webhook\ndata: {\"delivery_id\":\"d9\",\"event_name\":\"webhook.test\",\"payload\":{\"type\":\"test_notification\"},\"received_at\":\"2026-11-27T10:00:00+00:00\"}\n\n")
		<-r.Context().Done()
	})

	var log syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.tunnel(hook.URL, &log).run(ctx) }()

	var g got
	select {
	case g = <-received:
	case <-time.After(5 * time.Second):
		t.Fatalf("event never forwarded; log:\n%s", log.String())
	}
	cancel()
	<-done

	if g.body != `{"type":"test_notification"}` {
		t.Fatalf("body = %s, want the event's data only", g.body)
	}
	if g.header.Get("X-LumoAuth-Event") != "webhook.test" || g.header.Get("X-LumoAuth-Delivery") != "d9" {
		t.Fatalf("headers = %v", g.header)
	}
	for _, h := range []string{"X-LumoAuth-Signature", "X-LumoAuth-Timestamp"} {
		if g.header.Get(h) != "" {
			t.Fatalf("%s must not be sent: the stream carries no signature", h)
		}
	}
	if !strings.Contains(log.String(), "Events arrive unsigned") {
		t.Fatalf("the open message should say that events are unsigned; log:\n%s", log.String())
	}
	for _, want := range []string{"unsigned", "X-LumoAuth-Signature", "envelope", "signing secret"} {
		if !strings.Contains(tunnelCmd.Long, want) {
			t.Fatalf("help should mention %q", want)
		}
	}
}

// SRV-61: a server that signs tunnel events sends the real request on the
// stream. The CLI POSTs that body byte for byte with exactly those headers,
// so the receiver's signature check passes with the secret printed at open.
// An event without a stored request falls back to the unsigned data-only
// form and is marked "unsigned".
func TestTunnelForwardsTheSignedRequestExactly(t *testing.T) {
	setTunnelTimeouts(t, time.Second, 2*time.Second, 10*time.Millisecond)
	const secret = "6a1f0c9e2b7d4a35c8e1f06b9d2a47e3c5b8d1f40e7a2c96b3d5e8f1a4c7b0d2"
	const deliveryID = "3f1c9a7e5b2d4c60a1b2c3d4e5f60718"
	const ts = "1764201600"
	// The exact bytes the server signed, with its escapes.
	body := `{"event":"user.created","timestamp":"2026-11-27T00:00:00+00:00","tenant":"acme","data":{"email":"a\u0026b@example.com","name":"\u003cA\u003e"}}`
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "." + deliveryID + "." + body))
	sig := "kid=v1,t=" + ts + ",id=" + deliveryID + ",v1=" + hex.EncodeToString(mac.Sum(nil))

	type got struct {
		header http.Header
		body   string
	}
	received := make(chan got, 2)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		received <- got{r.Header.Clone(), string(b)}
	}))
	defer hook.Close()

	signedEvent, _ := json.Marshal(map[string]interface{}{
		"delivery_id": deliveryID, "event_name": "user.created", "payload": map[string]string{"email": "a&b@example.com"},
		"received_at": "2026-11-27T00:00:00+00:00", "body": body,
		"headers": map[string]string{
			"Content-Type": "application/json", "X-LumoAuth-Event": "user.created", "X-LumoAuth-Timestamp": ts,
			"X-LumoAuth-Delivery": deliveryID, "User-Agent": "LumoAuth-Webhook/1.0", "X-LumoAuth-Signature": sig,
		},
	})
	srv := newFakeTunnelServer(t, func(w http.ResponseWriter, f http.Flusher, r *http.Request, n int) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, f, ": connected\n\nevent: webhook\ndata: "+string(signedEvent)+"\n\n")
		// A row stored without its request: body and headers are null.
		writeSSE(w, f, "event: webhook\ndata: {\"delivery_id\":\"d2\",\"event_name\":\"user.updated\",\"payload\":{\"id\":\"u1\"},\"received_at\":\"2026-11-27T00:00:01+00:00\",\"body\":null,\"headers\":null}\n\n")
		<-r.Context().Done()
	})
	srv.start = `{"data":{"webhook_id":7,"session_id":"s1","tunnel_url":"tunnel://s1","signing_secret":"` + secret + `"}}`

	var log syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.tunnel(hook.URL, &log).run(ctx) }()

	var first, second got
	for i, dst := range []*got{&first, &second} {
		select {
		case *dst = <-received:
		case <-time.After(5 * time.Second):
			t.Fatalf("event %d never forwarded; log:\n%s", i+1, log.String())
		}
	}
	// The result line is written after the handler answered.
	for i := 0; i < 100 && !strings.Contains(log.String(), "user.updated"); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done

	if first.body != body {
		t.Fatalf("signed body changed on the way:\n got %s\nwant %s", first.body, body)
	}
	// What a receiver does (docs/api-reference/webhooks.md).
	check := hmac.New(sha256.New, []byte(secret))
	check.Write([]byte(first.header.Get("X-LumoAuth-Timestamp") + "." + first.header.Get("X-LumoAuth-Delivery") + "." + first.body))
	if !strings.HasSuffix(first.header.Get("X-LumoAuth-Signature"), "v1="+hex.EncodeToString(check.Sum(nil))) {
		t.Fatalf("signature does not verify: headers %v", first.header)
	}
	for name, want := range map[string]string{"X-LumoAuth-Event": "user.created", "X-LumoAuth-Delivery": deliveryID, "User-Agent": "LumoAuth-Webhook/1.0", "Content-Type": "application/json"} {
		if first.header.Get(name) != want {
			t.Fatalf("%s = %q, want %q", name, first.header.Get(name), want)
		}
	}

	if second.body != `{"id":"u1"}` || second.header.Get("X-LumoAuth-Signature") != "" || second.header.Get("X-LumoAuth-Event") != "user.updated" {
		t.Fatalf("fallback event: body %q headers %v", second.body, second.header)
	}
	out := log.String()
	if !strings.Contains(out, "Signing secret: "+secret) || strings.Contains(out, "Events arrive unsigned") {
		t.Fatalf("the open message should show the signing secret instead of the unsigned notice:\n%s", out)
	}
	if !strings.Contains(out, "user.updated") || !strings.Contains(out, "unsigned") {
		t.Fatalf("the fallback event should be marked unsigned:\n%s", out)
	}
}
