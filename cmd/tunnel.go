package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/lumoauth/cli/internal/client"
	"github.com/spf13/cobra"
)

var (
	tunnelTo     string
	tunnelEvents []string
)

// Timeouts of `lumo tunnel`. Variables so that tests can shorten them.
var (
	// tunnelRequestTimeout bounds one plain request: start, stop, and the
	// POST of an event to the local handler.
	tunnelRequestTimeout = 30 * time.Second
	// tunnelIdleTimeout is how long the event stream may stay silent. The
	// server sends a heartbeat comment about every 15 seconds while idle, so
	// a longer silence means that the connection is dead: the CLI then opens
	// a new stream. The stream itself has no overall time limit.
	tunnelIdleTimeout = 45 * time.Second
	// tunnelReconnectDelay is the pause before a new stream after a drop.
	tunnelReconnectDelay = 2 * time.Second
	// tunnelStopTimeout bounds the stop request after Ctrl+C.
	tunnelStopTimeout = 10 * time.Second
)

func init() {
	rootCmd.AddCommand(tunnelCmd)
	tunnelCmd.Flags().StringVar(&tunnelTo, "to", "http://localhost:3000/webhooks", "Local URL to forward webhook events to")
	tunnelCmd.Flags().StringArrayVar(&tunnelEvents, "filter", nil, "Only forward these event types (repeatable)")
}

var tunnelCmd = &cobra.Command{
	Use:   "tunnel",
	Short: "Forward webhook events to a local URL (like 'stripe listen')",
	Long: `Open a temporary tunnel that forwards every webhook event of the current
organization to a local URL. Useful for developing webhook handlers without
ngrok or a public hostname.

How it works:
  1. The CLI asks the server to register a transient 'tunnel://' webhook
     subscribed to all events.
  2. The CLI opens a Server-Sent Events stream of that webhook's deliveries.
     The stream has no time limit; when it stays silent for longer than the
     server's heartbeat interval allows, or the server closes it, the CLI
     opens a new one.
  3. Each event is replayed as a POST to the --to URL with the original
     event name in the X-LumoAuth-Event header.
  4. On Ctrl+C the CLI stops at once and deletes the tunnel webhook.

What your handler receives:
  - The same request as a real delivery: the {event, timestamp, tenant, data}
    envelope as the body, byte for byte, and the X-LumoAuth-Event,
    X-LumoAuth-Delivery, X-LumoAuth-Timestamp and X-LumoAuth-Signature
    headers. The signature is made with the tunnel's own signing secret,
    which the CLI prints once when the tunnel opens: give that secret to your
    handler to verify events. Each tunnel has a new secret. The timestamp is
    the server's signing time, so verify soon after the event arrives.
  - An event that the server stored without its request (for example from a
    LumoAuth server that does not sign tunnel events yet) is forwarded
    unsigned: no X-LumoAuth-Signature or X-LumoAuth-Timestamp, and the body
    is the event's data only, not the envelope. The CLI marks such an event
    "unsigned" in its output.

The tunnel is per-CLI-session — running 'lumo tunnel' twice gives two
independent tunnels that each receive every event.`,
	RunE: runTunnel,
}

// tunnelUnsignedNotice is printed when the tunnel opens without a signing
// secret (a LumoAuth server that does not sign tunnel events): the stream
// then carries {delivery_id, event_name, payload, received_at} only. The CLI
// forwards what it gets and invents no signature.
const tunnelUnsignedNotice = "  Events arrive unsigned (no X-LumoAuth-Signature) and the body is the event's data only. See 'lumo tunnel --help'."

type tunnelStartResponse struct {
	Data struct {
		WebhookID int    `json:"webhook_id"`
		SessionID string `json:"session_id"`
		// SigningSecret signs this tunnel's events; returned only here.
		SigningSecret string `json:"signing_secret"`
	} `json:"data"`
}

func runTunnel(cmd *cobra.Command, args []string) error {
	cfg, err := getConfigValidated()
	if err != nil {
		return err
	}
	auth, err := authHeader(cfg)
	if err != nil {
		return err
	}

	// Ctrl+C (or SIGTERM) cancels the context: the stream read, a pending
	// reconnect pause and a pending forward all end at once.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	t := &tunnel{
		baseURL: strings.TrimRight(cfg.BaseURL, "/"),
		orgID:   cfg.OrgID,
		auth:    auth,
		to:      tunnelTo,
		// Two clients: plain requests have an overall timeout, the event
		// stream has none (it is watched by the idle timeout instead).
		requests: client.NewHTTPClient(cfg.Insecure, tunnelRequestTimeout),
		stream:   client.NewHTTPClient(cfg.Insecure, 0),
		log:      cmd.ErrOrStderr(),
		reauth:   func() (string, error) { return authHeader(cfg) },
	}
	return t.run(ctx)
}

// tunnel holds one `lumo tunnel` session.
type tunnel struct {
	baseURL  string
	orgID    string
	auth     string
	to       string
	requests *http.Client
	stream   *http.Client
	log      io.Writer
	// reauth returns the current credential header, refreshing an expired
	// 'lumo login' token. Asked once after a 401.
	reauth func() (string, error)
}

// refreshAuth swaps in a new credential header; false when there is none.
func (t *tunnel) refreshAuth() bool {
	if t.reauth == nil {
		return false
	}
	a, err := t.reauth()
	if err != nil || a == "" || a == t.auth {
		return false
	}
	t.auth = a
	return true
}

func (t *tunnel) url(suffix string) string {
	return fmt.Sprintf("%s/orgs/%s/api/v1/admin/webhooks/tunnel%s", t.baseURL, t.orgID, suffix)
}

func (t *tunnel) newRequest(ctx context.Context, method, url string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", t.auth)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	return req, nil
}

func (t *tunnel) run(ctx context.Context) error {
	// 1. Start the tunnel webhook.
	req, err := t.newRequest(ctx, "POST", t.url("/start"))
	if err != nil {
		return err
	}
	resp, err := t.requests.Do(req)
	if err != nil {
		return fmt.Errorf("tunnel start: %w", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("tunnel start failed (HTTP %d): %s", resp.StatusCode, string(body))
	}
	var startBody tunnelStartResponse
	if err := json.Unmarshal(body, &startBody); err != nil {
		return fmt.Errorf("decode tunnel start: %w", err)
	}
	webhookID := startBody.Data.WebhookID
	sessionID := startBody.Data.SessionID

	// The stop request runs however we leave, with a context of its own:
	// the main one is already cancelled after Ctrl+C.
	defer t.stop(webhookID)

	fmt.Fprintf(t.log, "✓ Tunnel open (session %s)\n", sessionID)
	fmt.Fprintf(t.log, "  Forwarding events from %s → %s\n", t.orgID, t.to)
	if len(tunnelEvents) > 0 {
		fmt.Fprintf(t.log, "  Filter: %s\n", strings.Join(tunnelEvents, ", "))
	}
	if secret := startBody.Data.SigningSecret; secret != "" {
		fmt.Fprintf(t.log, "  Signing secret: %s\n", secret)
		fmt.Fprintln(t.log, "  Events are signed with this secret as real deliveries are (X-LumoAuth-Signature). It is shown once and is new for every tunnel.")
	} else {
		fmt.Fprintln(t.log, tunnelUnsignedNotice)
	}
	fmt.Fprintln(t.log, "  Press Ctrl+C to close.")
	fmt.Fprintln(t.log)

	streamURL := t.url(fmt.Sprintf("/%d/stream", webhookID))

	// Reconnect loop: the server closes each stream after 10 minutes, and a
	// silent connection is given up after tunnelIdleTimeout.
	for {
		err := t.streamOnce(ctx, streamURL)
		if ctx.Err() != nil {
			return nil
		}
		var fatal *tunnelFatalError
		if errors.As(err, &fatal) {
			if fatal.status == http.StatusUnauthorized && t.refreshAuth() {
				continue
			}
			return fatal.err
		}
		if err == nil {
			// The server ended the stream normally: open the next one.
			continue
		}
		fmt.Fprintf(t.log, "  stream dropped (%v) — reconnecting in %s\n", err, tunnelReconnectDelay)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(tunnelReconnectDelay):
		}
	}
}

// stop deletes the tunnel webhook on the server.
func (t *tunnel) stop(webhookID int) {
	ctx, cancel := context.WithTimeout(context.Background(), tunnelStopTimeout)
	defer cancel()
	status, err := t.postStop(ctx, webhookID)
	if status == http.StatusUnauthorized && t.refreshAuth() {
		status, err = t.postStop(ctx, webhookID)
	}
	if err == nil && status >= 300 && status != http.StatusNotFound {
		err = fmt.Errorf("HTTP %d", status)
	}
	if err != nil {
		fmt.Fprintf(t.log, "\n⚠ Could not delete the tunnel webhook (%v). Delete it with 'lumo webhooks delete %d'.\n", err, webhookID)
		return
	}
	fmt.Fprintln(t.log, "\n✓ Tunnel closed")
}

func (t *tunnel) postStop(ctx context.Context, webhookID int) (int, error) {
	req, err := t.newRequest(ctx, "POST", t.url(fmt.Sprintf("/%d/stop", webhookID)))
	if err != nil {
		return 0, err
	}
	resp, err := t.requests.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// tunnelFatalError ends the tunnel instead of reconnecting: the server
// refused the stream for a reason that a new attempt cannot change.
type tunnelFatalError struct {
	status int
	err    error
}

func (e *tunnelFatalError) Error() string { return e.err.Error() }

var errTunnelIdle = errors.New("no data from the server")

type tunnelEvent struct {
	DeliveryID string          `json:"delivery_id"`
	EventName  string          `json:"event_name"`
	Payload    json.RawMessage `json:"payload"`
	ReceivedAt string          `json:"received_at"`
	// Body and Headers are the request that a real delivery sends: the
	// exact signed body and its headers. Both are null for a delivery that
	// the server stored without its request.
	Body    *string           `json:"body"`
	Headers map[string]string `json:"headers"`
}

// streamOnce reads one event stream until the server closes it (nil), the
// context ends (nil), the stream stays silent for tunnelIdleTimeout, or the
// connection fails.
func (t *tunnel) streamOnce(parent context.Context, url string) error {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)

	req, err := t.newRequest(ctx, "GET", url)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")

	// The idle watchdog cancels the request when nothing arrives in time;
	// every line read from the stream resets it.
	idle := time.AfterFunc(tunnelIdleTimeout, func() {
		cancel(fmt.Errorf("%w for %s", errTunnelIdle, tunnelIdleTimeout))
	})
	defer idle.Stop()

	resp, err := t.stream.Do(req)
	if err != nil {
		if cause := context.Cause(ctx); cause != nil && errors.Is(cause, errTunnelIdle) {
			return cause
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		err := fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		switch resp.StatusCode {
		case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
			return &tunnelFatalError{status: resp.StatusCode, err: fmt.Errorf("tunnel stream refused: %w", err)}
		}
		return err
	}

	reader := bufio.NewReader(resp.Body)
	var dataBuf strings.Builder

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			if ctx.Err() != nil {
				if cause := context.Cause(ctx); errors.Is(cause, errTunnelIdle) {
					return cause
				}
				return nil
			}
			if err == io.EOF {
				return nil
			}
			return err
		}
		idle.Reset(tunnelIdleTimeout)
		line = strings.TrimRight(line, "\r\n")

		switch {
		case line == "":
			if dataBuf.Len() > 0 {
				// The local handler's time does not count as silence of
				// the stream, and a forward is not cut off by the watchdog.
				idle.Stop()
				t.forward(parent, dataBuf.String())
				idle.Reset(tunnelIdleTimeout)
				dataBuf.Reset()
			}
		case strings.HasPrefix(line, ":"):
			// heartbeat / comment
		case strings.HasPrefix(line, "data:"):
			if dataBuf.Len() > 0 {
				dataBuf.WriteString("\n")
			}
			dataBuf.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		case strings.HasPrefix(line, "event:"):
			// only one event type
		}
	}
}

// forward replays one stream event as a POST to the local handler.
func (t *tunnel) forward(ctx context.Context, raw string) {
	var ev tunnelEvent
	if err := json.Unmarshal([]byte(raw), &ev); err != nil {
		fmt.Fprintf(t.log, "  ⚠ malformed event: %v\n", err)
		return
	}
	if !matchesFilter(ev.EventName) {
		return
	}

	req, signed, err := tunnelRelayRequest(ctx, t.to, ev)
	if err != nil {
		fmt.Fprintf(t.log, "  ⚠ build relay request: %v\n", err)
		return
	}

	start := time.Now()
	resp, err := t.requests.Do(req)
	dur := time.Since(start)
	if err != nil {
		if ctx.Err() == nil {
			fmt.Fprintf(t.log, "  ✗ %-28s  -> %s (%v)\n", ev.EventName, t.to, err)
		}
		return
	}
	resp.Body.Close()

	statusMark := "✓"
	if resp.StatusCode >= 400 {
		statusMark = "✗"
	}
	note := ""
	if !signed {
		note = "  unsigned"
	}
	fmt.Fprintf(t.log, "  %s %-28s  → HTTP %d  (%s)%s\n",
		statusMark, ev.EventName, resp.StatusCode, dur.Round(time.Millisecond), note)
}

// tunnelRelayRequest builds the POST to the local handler. When the stream
// carries the real request (body and headers), it is sent byte for byte with
// exactly those headers, so that the signature verifies. Otherwise the
// event's data goes out with the event and delivery headers, unsigned.
func tunnelRelayRequest(ctx context.Context, to string, ev tunnelEvent) (*http.Request, bool, error) {
	if ev.Body != nil && ev.Headers != nil {
		req, err := http.NewRequestWithContext(ctx, "POST", to, strings.NewReader(*ev.Body))
		if err != nil {
			return nil, false, err
		}
		for name, value := range ev.Headers {
			req.Header.Set(name, value)
		}
		return req, req.Header.Get("X-LumoAuth-Signature") != "", nil
	}
	payload := []byte(ev.Payload)
	if len(payload) == 0 {
		payload = []byte("null")
	}
	req, err := http.NewRequestWithContext(ctx, "POST", to, bytes.NewReader(payload))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-LumoAuth-Event", ev.EventName)
	req.Header.Set("X-LumoAuth-Delivery", ev.DeliveryID)
	return req, false, nil
}

func matchesFilter(name string) bool {
	if len(tunnelEvents) == 0 {
		return true
	}
	for _, f := range tunnelEvents {
		if f == name {
			return true
		}
	}
	return false
}
