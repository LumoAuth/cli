package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/lumoauth/cli/internal/client"
	"github.com/lumoauth/cli/internal/config"
)

// The Admin API marks a cut export in a header only: the file itself looks
// complete, so the client has to hand the header on.
func TestExportHeaderReachesTheCommand(t *testing.T) {
	t.Setenv("LUMO_CONFIG_DIR", t.TempDir())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Export-Truncated", "true")
		_, _ = io.WriteString(w, "id\n1\n")
	}))
	defer srv.Close()
	c := client.New(&config.Config{BaseURL: srv.URL, OrgID: "acme", APIKey: "lmk_key"})
	body, header, err := c.GetWithHeader("/audit-logs/export", nil)
	if err != nil || string(body) != "id\n1\n" || !exportTruncated(header) {
		t.Fatalf("body=%q header=%v err=%v", body, header, err)
	}

	old := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w
	warnIfTruncated(header)
	warnIfTruncated(http.Header{"X-Export-Truncated": {"false"}})
	w.Close()
	os.Stderr = old
	out, _ := io.ReadAll(r)
	if strings.Count(string(out), "Warning:") != 1 {
		t.Fatalf("stderr = %q", out)
	}
}
