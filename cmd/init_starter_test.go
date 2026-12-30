package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func initStarter(t *testing.T, answer func(recordedRequest) (int, string)) string {
	t.Helper()
	dir := t.TempDir()
	before, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(before) })
	fakeRun{login: true, answer: answer}.run(t, "init", "--framework", "express").ok(t)
	var all strings.Builder
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(path)
			all.Write(b)
		}
		return nil
	})
	return all.String()
}

func TestInitFillsInTheStarterApp(t *testing.T) {
	files := initStarter(t, func(r recordedRequest) (int, string) {
		return 200, `{"data":[
			{"clientId":"client_other","name":"Starter App","isPublic":false,"isActive":true},
			{"clientId":"client_off","name":"Starter App","isPublic":true,"isActive":false},
			{"clientId":"client_starter","name":"Starter App","isPublic":true,"isActive":true}]}`
	})
	if !strings.Contains(files, "client_starter") {
		t.Fatal("the starter does not hold the client ID of the Starter App")
	}
}

func TestInitWorksWhenApplicationsCannotBeRead(t *testing.T) {
	files := initStarter(t, func(recordedRequest) (int, string) { return 403, `{"error":"forbidden"}` })
	if files == "" || strings.Contains(files, "client_starter") {
		t.Fatal("the starter must be written, with a client ID to fill in")
	}
}
