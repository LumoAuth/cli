package cmd

import (
	"reflect"
	"testing"
)

// A new email address is a new way to sign in, so the server asks a
// 'lumo login' session for a step-up before it changes one. The id of the
// approved challenge travels in X-MFA-Challenge.
func TestUsersUpdateEmailSendsTheStepUpChallenge(t *testing.T) {
	resp := `{"data":{"id":"u-1","email":"new@acme.test"}}`
	_, reqs, err := runAgainstFakeServer(t, 200, resp,
		"users", "update", "u-1", "--email", "new@acme.test", "--mfa-challenge", "ch_1", "-o", "json")
	if err != nil {
		t.Fatalf("command failed: %v", err)
	}
	r := expectOneRequest(t, reqs, "PATCH", adminBase+"/users/u-1")
	if want := map[string]interface{}{"email": "new@acme.test"}; !reflect.DeepEqual(r.Body, want) {
		t.Fatalf("body = %v, want %v", r.Body, want)
	}
	if r.Header.Get("X-MFA-Challenge") != "ch_1" {
		t.Fatalf("X-MFA-Challenge header = %q", r.Header.Get("X-MFA-Challenge"))
	}
}

// Without the flag no header is sent, and the challenge id never becomes a
// field of the user.
func TestUsersUpdateWithoutTheChallengeSendsNoHeader(t *testing.T) {
	_, reqs, err := runAgainstFakeServer(t, 200, `{"data":{"id":"u-1"}}`,
		"users", "update", "u-1", "--name", "Ada Lovelace", "-o", "json")
	if err != nil {
		t.Fatalf("command failed: %v", err)
	}
	r := expectOneRequest(t, reqs, "PATCH", adminBase+"/users/u-1")
	if want := map[string]interface{}{"name": "Ada Lovelace"}; !reflect.DeepEqual(r.Body, want) {
		t.Fatalf("body = %v, want %v", r.Body, want)
	}
	if r.Header.Get("X-MFA-Challenge") != "" {
		t.Fatalf("unexpected X-MFA-Challenge header %q", r.Header.Get("X-MFA-Challenge"))
	}
}

// The flag alone changes nothing: it is not a field, so the command still
// asks for one.
func TestUsersUpdateWithOnlyTheChallengeIsRefusedLocally(t *testing.T) {
	_, reqs, err := runAgainstFakeServer(t, 200, `{}`, "users", "update", "u-1", "--mfa-challenge", "ch_1")
	if err == nil {
		t.Fatalf("expected an error for an update without fields")
	}
	if len(reqs) != 0 {
		t.Fatalf("no request expected, got %+v", reqs)
	}
}
