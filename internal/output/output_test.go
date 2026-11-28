package output

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

func TestDefaultFormatIsATableOnATerminalAndJSONInAPipe(t *testing.T) {
	cases := []struct {
		format   string
		terminal bool
		want     Format
	}{
		{"", true, FormatTable},
		{"", false, FormatJSON},
		{"auto", true, FormatTable},
		{"auto", false, FormatJSON},
		{" AUTO ", false, FormatJSON},
		// An explicit format is used as given, also in a pipe.
		{"table", false, FormatTable},
		{"json", true, FormatJSON},
		{"YAML", false, FormatYAML},
	}
	for _, tc := range cases {
		got := newPrinter(tc.format, false, tc.terminal).format
		if got != tc.want {
			t.Errorf("newPrinter(%q, terminal=%v) = %q, want %q", tc.format, tc.terminal, got, tc.want)
		}
	}
}

// A body that is not JSON (a CSV export) is printed unchanged in every
// format instead of being dropped (CLI-3).
func TestPrintResultWritesANonJSONBodyUnchanged(t *testing.T) {
	csv := "id,eventType\n1,user.login\n"
	for _, f := range []string{"json", "yaml", "table"} {
		got := captureStdout(t, func() {
			newPrinter(f, false, false).PrintResult(json.RawMessage(csv))
		})
		if got != csv {
			t.Errorf("format %s: printed %q, want the body unchanged", f, got)
		}
	}
	// JSON still goes through the formatter.
	got := captureStdout(t, func() { newPrinter("json", false, false).PrintResult(json.RawMessage(`{"a":1}`)) })
	if got != "{\n  \"a\": 1\n}\n" {
		t.Errorf("JSON printed %q", got)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	fn()
	w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	return buf.String()
}
