package cmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/lumoauth/cli/internal/config"
)

const recordsBase = adminBase + "/action-records"
const recordKeysPath = "/orgs/acme/api/v1/.well-known/action-record-keys.json"

// ── A signer that writes exports like the server does ───────────────────

type testRecordSigner struct {
	kid string
	alg string
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey
}

var (
	testRSAKeys     = map[string]*rsa.PrivateKey{}
	testRSAKeysLock sync.Mutex
)

// testRSAKey returns one RSA key per name and size for the whole test run:
// generating a key takes a moment.
func testRSAKey(t *testing.T, name string, bits int) *rsa.PrivateKey {
	t.Helper()
	testRSAKeysLock.Lock()
	defer testRSAKeysLock.Unlock()
	id := fmt.Sprintf("%s/%d", name, bits)
	if key := testRSAKeys[id]; key != nil {
		return key
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	testRSAKeys[id] = key
	return key
}

func newTestRecordSigner(t *testing.T, alg, kid string) *testRecordSigner {
	t.Helper()
	s := &testRecordSigner{kid: kid, alg: alg}
	switch alg {
	case "ES256", "ES384", "ES512":
		curve := map[string]elliptic.Curve{"ES256": elliptic.P256(), "ES384": elliptic.P384(), "ES512": elliptic.P521()}[alg]
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s.ec = key
	default:
		s.rsa = testRSAKey(t, kid, 2048)
	}
	return s
}

func b64u(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

// jwk is the public key as the keys address publishes it.
func (s *testRecordSigner) jwk(status string) map[string]interface{} {
	jwk := map[string]interface{}{"kid": s.kid, "alg": s.alg, "use": "sig"}
	if status != "" {
		jwk["lumo_key_status"] = status
	}
	if s.ec != nil {
		size := (s.ec.Curve.Params().BitSize + 7) / 8
		jwk["kty"] = "EC"
		jwk["crv"] = s.ec.Curve.Params().Name
		jwk["x"] = b64u(s.ec.X.FillBytes(make([]byte, size)))
		jwk["y"] = b64u(s.ec.Y.FillBytes(make([]byte, size)))
		return jwk
	}
	jwk["kty"] = "RSA"
	jwk["n"] = b64u(s.rsa.N.Bytes())
	jwk["e"] = b64u(big.NewInt(int64(s.rsa.E)).Bytes())
	return jwk
}

func testJWKS(t *testing.T, keys ...map[string]interface{}) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]interface{}{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (s *testRecordSigner) jwks(t *testing.T) []byte { return testJWKS(t, s.jwk("active")) }

// signWith signs payload under the given header algorithm and typ.
func (s *testRecordSigner) signWith(t *testing.T, alg, typ string, payload []byte) string {
	t.Helper()
	header := fmt.Sprintf(`{"alg":%q,"kid":%q,"typ":%q}`, alg, s.kid, typ)
	input := b64u([]byte(header)) + "." + b64u(payload)
	rule := recordAlgorithms[alg]
	hasher := rule.hash.New()
	hasher.Write([]byte(input))
	digest := hasher.Sum(nil)
	var signature []byte
	var err error
	switch rule.family {
	case "RS":
		signature, err = rsa.SignPKCS1v15(rand.Reader, s.rsa, rule.hash, digest)
	case "PS":
		signature, err = rsa.SignPSS(rand.Reader, s.rsa, rule.hash, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case "ES":
		var r, sig *big.Int
		r, sig, err = ecdsa.Sign(rand.Reader, s.ec, digest)
		if err == nil {
			size := (s.ec.Curve.Params().BitSize + 7) / 8
			signature = append(r.FillBytes(make([]byte, size)), sig.FillBytes(make([]byte, size))...)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64u(signature)
}

func (s *testRecordSigner) sign(t *testing.T, typ string, payload []byte) string {
	return s.signWith(t, s.alg, typ, payload)
}

// testExport is an export file in parts, so that a test can change one part.
type testExport struct {
	org        string
	payloads   []string // the canonical JSON of each record
	entries    []string // each entry of "records" as JSON text
	count      int64
	firstSeq   int64
	lastSeq    int64
	digest     string
	exportedAt string
	// manifest is the manifest as the server writes it (not in canonical order).
	manifest    string
	manifestJWS string
	keys        string
}

func testRecordID(seq int64) string { return fmt.Sprintf("act_%024x", seq) }

// testRecordPayload is the canonical JSON of a record, written by hand so
// that the test does not lean on the code under test.
func testRecordPayload(org string, seq int64, prev string) string {
	prevJSON := "null"
	if prev != "" {
		prevJSON = `"` + prev + `"`
	}
	return fmt.Sprintf(`{"agent":"agt_1","event":"ask","id":%q,"kind":"decision","org":%q,"prev":%s,"result":"allowed","seq":%d,"target":{"action":"invoices:read"},"task":"t1","time":"2026-12-24T09:15:02.418Z","v":1}`,
		testRecordID(seq), org, prevJSON, seq)
}

func sha256HexOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return fmt.Sprintf("%x", sum[:])
}

// newTestExport builds an intact export of the given positions. Positions
// that follow each other directly are linked with prev.
func newTestExport(t *testing.T, s *testRecordSigner, org string, seqs ...int64) *testExport {
	t.Helper()
	e := &testExport{org: org, exportedAt: "2026-12-24T09:20:11Z", keys: `{"keys":[]}`}
	for i, seq := range seqs {
		prev := ""
		switch {
		case seq == 1:
		case i > 0 && seqs[i-1] == seq-1:
			prev = "sha256:" + sha256HexOf(e.payloads[i-1])
		default:
			prev = "sha256:" + sha256HexOf(fmt.Sprintf("a record of another task at %d", seq-1))
		}
		e.addRecord(t, s, seq, testRecordPayload(org, seq, prev))
	}
	e.seal(t, s)
	return e
}

func (e *testExport) addRecord(t *testing.T, s *testRecordSigner, seq int64, payload string) {
	t.Helper()
	e.payloads = append(e.payloads, payload)
	e.entries = append(e.entries, fmt.Sprintf(`{"seq":%d,"jws":%q}`, seq, s.sign(t, recordJWSType, []byte(payload))))
}

// describe fills count, first_seq, last_seq and records_digest from the
// payloads, as the server does at export time.
func (e *testExport) describe(seqs ...int64) {
	hashes := make([]string, len(e.payloads))
	for i, payload := range e.payloads {
		hashes[i] = sha256HexOf(payload)
	}
	e.count = int64(len(e.payloads))
	e.digest = "sha256:" + sha256HexOf(strings.Join(hashes, "\n"))
	if len(seqs) > 0 {
		e.firstSeq, e.lastSeq = seqs[0], seqs[len(seqs)-1]
	}
}

// seal describes the records and signs the manifest.
func (e *testExport) seal(t *testing.T, s *testRecordSigner) {
	t.Helper()
	var seqs []int64
	for _, entry := range e.entries {
		var parsed struct {
			Seq int64 `json:"seq"`
		}
		if err := json.Unmarshal([]byte(entry), &parsed); err != nil {
			t.Fatal(err)
		}
		seqs = append(seqs, parsed.Seq)
	}
	e.describe(seqs...)
	e.signManifest(t, s)
}

func (e *testExport) signManifest(t *testing.T, s *testRecordSigner) {
	t.Helper()
	e.manifest = fmt.Sprintf(`{"format":"lumo-action-records","version":1,"org":%q,"exported_at":%q,"selection":{"task":"t1"},"count":%d,"first_seq":%d,"last_seq":%d,"records_digest":%q}`,
		e.org, e.exportedAt, e.count, e.firstSeq, e.lastSeq, e.digest)
	canonical := fmt.Sprintf(`{"count":%d,"exported_at":%q,"first_seq":%d,"format":"lumo-action-records","last_seq":%d,"org":%q,"records_digest":%q,"selection":{"task":"t1"},"version":1}`,
		e.count, e.exportedAt, e.firstSeq, e.lastSeq, e.org, e.digest)
	e.manifestJWS = s.sign(t, exportJWSType, []byte(canonical))
}

func (e *testExport) file() []byte {
	return []byte(fmt.Sprintf(`{"manifest":%s,"manifest_jws":%q,"keys":%s,"records":[%s]}`,
		e.manifest, e.manifestJWS, e.keys, strings.Join(e.entries, ",")))
}

// changePayload replaces text inside the signed payload of entry i and keeps
// the header and the signature, as someone without the key would.
func (e *testExport) changePayload(t *testing.T, i int, old, new string) {
	t.Helper()
	var entry struct {
		Seq int64  `json:"seq"`
		JWS string `json:"jws"`
	}
	if err := json.Unmarshal([]byte(e.entries[i]), &entry); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(entry.JWS, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !strings.Contains(string(payload), old) {
		t.Fatalf("payload of entry %d does not hold %q", i, old)
	}
	parts[1] = b64u([]byte(strings.Replace(string(payload), old, new, 1)))
	e.entries[i] = fmt.Sprintf(`{"seq":%d,"jws":%q}`, entry.Seq, strings.Join(parts, "."))
}

func checkExport(t *testing.T, file, jwks []byte, org string) *recordsVerification {
	t.Helper()
	keys, err := loadRecordKeys(jwks)
	if err != nil {
		t.Fatalf("keys: %v", err)
	}
	return verifyRecordsExport(file, keys, org)
}

func wantVerified(t *testing.T, res *recordsVerification) {
	t.Helper()
	if !res.OK || res.ProblemCount != 0 || !res.ManifestVerified {
		t.Fatalf("expected an intact export, got: %+v", res.Problems)
	}
}

// wantRecordProblem checks that the check failed with this problem code. A
// record > 0 is the position of the record in the file that must carry it.
func wantRecordProblem(t *testing.T, res *recordsVerification, code string, record int) recordsProblem {
	t.Helper()
	if res.OK {
		t.Fatalf("the check passed, expected %s", code)
	}
	for _, p := range res.Problems {
		if p.Problem == code && (record == 0 || p.Record == record) {
			return p
		}
	}
	t.Fatalf("no problem %s (record %d) in: %+v", code, record, res.Problems)
	return recordsProblem{}
}

// ── Canonical JSON and the strict reader ────────────────────────────────

func TestRecordsCanonicalJSONFollowsRFC8785(t *testing.T) {
	// RFC 8785 §3.2.2 and §3.2.3.
	for in, want := range map[string]string{
		`{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/","literals":[null,true,false]}`: `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`,
		`{"\u20ac":1,"\r":2,"\ufb33":3,"1":4,"\ud83d\ude00":5,"\u0080":6,"\u00f6":7}`:                                                                                         "{\"\\r\":2,\"1\":4,\"\u0080\":6,\"\u00f6\":7,\"\u20ac\":1,\"\U0001F600\":5,\"\ufb33\":3}",
		`[0, -0, 1e21, 1e-7, 0.000001, 100, 123456789012345680000, -1.5, 9007199254740992]`:                                                                                   `[0,0,1e+21,1e-7,0.000001,100,123456789012345680000,-1.5,9007199254740992]`,
		` { "b" : [ ] , "a" : { } } `: `{"a":{},"b":[]}`,
	} {
		value, err := parseStrictJSON([]byte(in))
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		got, err := canonicalJSON(value)
		if err != nil || got != want {
			t.Errorf("canonical form of %s\n got: %s (%v)\nwant: %s", in, got, err, want)
		}
	}
	// The hand-written payload of the tests is already in canonical form.
	payload := testRecordPayload("acme", 7, "sha256:"+strings.Repeat("ab", 32))
	value, _ := parseStrictJSON([]byte(payload))
	if got, _ := canonicalJSON(value); got != payload {
		t.Errorf("a record payload changed:\n got: %s\nwant: %s", got, payload)
	}
}

func TestRecordsStrictJSONRefusesWhatReadersDisagreeOn(t *testing.T) {
	for in, part := range map[string]string{
		`{"a":1,"a":2}`:          "appears twice",
		`{"a":{"b":1,"b":2}}`:    "appears twice",
		`{"a":1} {"b":2}`:        "more text follows",
		`{"a":1`:                 "ends too early",
		`{"a":[1,2`:              "ends too early",
		``:                       "ends too early",
		"{\"a\":\"\xff\"}":       "not valid UTF-8",
		strings.Repeat("[", 100): "nested too deeply",
		`{"a":1,}`:               "invalid character",
		`{"a":NaN}`:              "invalid character",
	} {
		if _, err := parseStrictJSON([]byte(in)); err == nil || !strings.Contains(err.Error(), part) {
			t.Errorf("%q: got %v, want an error with %q", in, err, part)
		}
	}
	// A number that no double holds has no canonical form.
	tooLarge, err := parseStrictJSON([]byte(`{"a":1e999}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := canonicalJSON(tooLarge); err == nil {
		t.Error("1e999 got a canonical form")
	}
	if _, ok := decodeBase64URL("QQ"); !ok {
		t.Error("QQ is valid BASE64URL")
	}
	for _, bad := range []string{"", "QR", "QQ==", "Q Q", "QQ\n", "Q+Q/", "Q"} {
		if _, ok := decodeBase64URL(bad); ok {
			t.Errorf("%q was accepted as BASE64URL", bad)
		}
	}
}

// ── The check: what passes ──────────────────────────────────────────────

func TestRecordsVerifyAcceptsEveryAlgorithmOfTheServer(t *testing.T) {
	for alg := range recordAlgorithms {
		s := newTestRecordSigner(t, alg, "key-"+alg)
		e := newTestExport(t, s, "acme", 5, 6, 7, 9, 10)
		res := checkExport(t, e.file(), s.jwks(t), "acme")
		if !res.OK {
			t.Errorf("%s: %+v", alg, res.Problems)
			continue
		}
		if res.Records != 5 || res.Signed != 5 || res.LinksChecked != 3 || res.StepsOverOne != 1 || *res.FirstSeq != 5 || *res.LastSeq != 10 {
			t.Errorf("%s: counts %+v", alg, res)
		}
		if res.ExportedAt != "2026-12-24T09:20:11Z" || res.Selection["task"] != "t1" || res.Organization != "acme" {
			t.Errorf("%s: manifest values %+v", alg, res)
		}
	}
	if len(recordAlgorithms) != 9 {
		t.Errorf("the allow-list has %d algorithms, the server signs with 9", len(recordAlgorithms))
	}
}

func TestRecordsVerifyAcceptsAChainThatStartsAtOne(t *testing.T) {
	s := newTestRecordSigner(t, "ES256", "k1")
	wantVerified(t, checkExport(t, newTestExport(t, s, "acme", 1, 2).file(), s.jwks(t), "acme"))
	// A rotated and a removed key still verify what they signed.
	for _, status := range []string{"rotated", "removed", ""} {
		wantVerified(t, checkExport(t, newTestExport(t, s, "acme", 4, 5).file(), testJWKS(t, s.jwk(status)), "acme"))
	}
}

// ── The check: what fails ───────────────────────────────────────────────

func TestRecordsVerifyNamesAChangedRecord(t *testing.T) {
	s := newTestRecordSigner(t, "RS256", "k1")
	e := newTestExport(t, s, "acme", 5, 6, 7)
	e.changePayload(t, 1, `"result":"allowed"`, `"result":"denied"`)
	res := checkExport(t, e.file(), s.jwks(t), "acme")
	p := wantRecordProblem(t, res, "signature_invalid", 2)
	if *p.Seq != 6 || p.ID != testRecordID(6) || p.Where != "record 2 (seq 6, "+testRecordID(6)+")" {
		t.Errorf("the problem does not name the record: %+v", p)
	}
	if res.FirstFailedRecord == nil || res.FirstFailedRecord.Record != 2 || res.FirstFailedRecord.Problem != "signature_invalid" {
		t.Errorf("first failed record: %+v", res.FirstFailedRecord)
	}
	// The record after it no longer names it, and the set no longer matches.
	wantRecordProblem(t, res, "previous_hash_mismatch", 3)
	wantRecordProblem(t, res, "digest_mismatch", 0)
	if res.Signed != 2 {
		t.Errorf("signed = %d", res.Signed)
	}
}

func TestRecordsVerifyDetectsARemovedRecord(t *testing.T) {
	s := newTestRecordSigner(t, "ES256", "k1")

	middle := newTestExport(t, s, "acme", 5, 6, 7)
	middle.entries = append(middle.entries[:1], middle.entries[2:]...)
	res := checkExport(t, middle.file(), s.jwks(t), "acme")
	wantRecordProblem(t, res, "count_mismatch", 0)
	wantRecordProblem(t, res, "digest_mismatch", 0)

	// The last record leaves no mark on the records before it: only the
	// signed manifest shows that it is gone.
	last := newTestExport(t, s, "acme", 5, 6, 7)
	last.entries = last.entries[:2]
	res = checkExport(t, last.file(), s.jwks(t), "acme")
	wantRecordProblem(t, res, "count_mismatch", 0)
	wantRecordProblem(t, res, "range_mismatch", 0)
	wantRecordProblem(t, res, "digest_mismatch", 0)
	if res.FirstFailedRecord != nil {
		t.Errorf("no single record fails here: %+v", res.FirstFailedRecord)
	}

	empty := newTestExport(t, s, "acme", 5)
	empty.entries = nil
	wantRecordProblem(t, checkExport(t, empty.file(), s.jwks(t), "acme"), "count_mismatch", 0)
}

func TestRecordsVerifyDetectsSwappedAndAddedRecords(t *testing.T) {
	s := newTestRecordSigner(t, "ES256", "k1")
	swapped := newTestExport(t, s, "acme", 5, 6, 7)
	swapped.entries[0], swapped.entries[1] = swapped.entries[1], swapped.entries[0]
	res := checkExport(t, swapped.file(), s.jwks(t), "acme")
	p := wantRecordProblem(t, res, "out_of_order", 2)
	wantContains(t, p.Message, "seq does not rise", "seq 6")
	wantRecordProblem(t, res, "digest_mismatch", 0)
	wantRecordProblem(t, res, "range_mismatch", 0)

	// A record of the same organization from another export, put in twice.
	added := newTestExport(t, s, "acme", 5, 6)
	added.entries = append(added.entries, added.entries[1])
	res = checkExport(t, added.file(), s.jwks(t), "acme")
	wantRecordProblem(t, res, "out_of_order", 3)
	wantRecordProblem(t, res, "count_mismatch", 0)
}

func TestRecordsVerifyDetectsAChangedManifest(t *testing.T) {
	s := newTestRecordSigner(t, "ES256", "k1")
	e := newTestExport(t, s, "acme", 5, 6, 7)
	e.manifest = strings.Replace(e.manifest, `"selection":{"task":"t1"}`, `"selection":{"task":"another"}`, 1)
	res := checkExport(t, e.file(), s.jwks(t), "acme")
	wantRecordProblem(t, res, "manifest_differs", 0)
	if res.ManifestVerified || res.ExportedAt != "" || res.Selection != nil {
		t.Errorf("values of a manifest that failed were reported as checked: %+v", res)
	}

	// A manifest that was made to fit a shortened file.
	e = newTestExport(t, s, "acme", 5, 6, 7)
	e.entries, e.payloads = e.entries[:2], e.payloads[:2]
	e.describe(5, 6)
	e.manifest = fmt.Sprintf(`{"format":"lumo-action-records","version":1,"org":"acme","exported_at":%q,"selection":{"task":"t1"},"count":2,"first_seq":5,"last_seq":6,"records_digest":%q}`, e.exportedAt, e.digest)
	wantRecordProblem(t, checkExport(t, e.file(), s.jwks(t), "acme"), "manifest_differs", 0)

	e = newTestExport(t, s, "acme", 5)
	e.manifestJWS = ""
	wantRecordProblem(t, checkExport(t, e.file(), s.jwks(t), "acme"), "signature_missing", 0)
}

// The file carries a copy of the keys. A forger would put the forger's own
// key there, so the copy is never read.
func TestRecordsVerifyNeverUsesTheKeysInsideTheFile(t *testing.T) {
	real := newTestRecordSigner(t, "RS256", "k1")
	forger := &testRecordSigner{kid: "k1", alg: "RS256", rsa: testRSAKey(t, "forger", 2048)}

	sameKid := newTestExport(t, forger, "acme", 5, 6)
	sameKid.keys = string(forger.jwks(t))
	res := checkExport(t, sameKid.file(), real.jwks(t), "acme")
	wantRecordProblem(t, res, "signature_invalid", 1)
	if res.Signed != 0 || res.ManifestVerified {
		t.Errorf("a forged export counted as signed: %+v", res)
	}
	// The same file passes with the forger's keys: that is what a check with
	// the file's own keys would have said.
	wantVerified(t, checkExport(t, sameKid.file(), forger.jwks(t), "acme"))

	forger.kid = "forger-key"
	otherKid := newTestExport(t, forger, "acme", 5, 6)
	otherKid.keys = string(forger.jwks(t))
	res = checkExport(t, otherKid.file(), real.jwks(t), "acme")
	p := wantRecordProblem(t, res, "unknown_key", 1)
	wantContains(t, p.Message, `no key with kid "forger-key"`)
}

func TestRecordsVerifyAcceptsOnlyTheAlgorithmsOfTheServer(t *testing.T) {
	s := newTestRecordSigner(t, "RS256", "k1")
	e := newTestExport(t, s, "acme", 5, 6)
	payload := []byte(e.payloads[1])

	entry := func(jws string) string { return fmt.Sprintf(`{"seq":6,"jws":%q}`, jws) }
	header := func(alg string) string {
		return b64u([]byte(fmt.Sprintf(`{"alg":%q,"kid":"k1","typ":%q}`, alg, recordJWSType)))
	}

	// "none" with an empty signature and with a made-up one.
	for _, jws := range []string{
		header("none") + "." + b64u(payload) + ".",
		header("none") + "." + b64u(payload) + "." + b64u([]byte("x")),
		header("None") + "." + b64u(payload) + "." + b64u([]byte("x")),
	} {
		e.entries[1] = entry(jws)
		p := wantRecordProblem(t, checkExport(t, e.file(), s.jwks(t), "acme"), "algorithm_not_accepted", 2)
		wantContains(t, p.Message, "is not accepted", "RS256")
	}

	// HMAC with the public key as the secret.
	input := header("HS256") + "." + b64u(payload)
	mac := hmac.New(sha256.New, s.rsa.N.Bytes())
	mac.Write([]byte(input))
	e.entries[1] = entry(input + "." + b64u(mac.Sum(nil)))
	wantRecordProblem(t, checkExport(t, e.file(), s.jwks(t), "acme"), "algorithm_not_accepted", 2)

	// A valid PSS signature of the right key, where the key is for RS256.
	e.entries[1] = entry(s.signWith(t, "PS256", recordJWSType, payload))
	p := wantRecordProblem(t, checkExport(t, e.file(), s.jwks(t), "acme"), "signature_invalid", 2)
	wantContains(t, p.Message, "the key is for RS256", "PS256")

	// An EC key never verifies an RSA algorithm, and the other way round.
	ec := newTestRecordSigner(t, "ES256", "k1")
	e.entries[1] = entry(s.signWith(t, "RS256", recordJWSType, payload))
	jwk := ec.jwk("active")
	delete(jwk, "alg")
	wantRecordProblem(t, checkExport(t, e.file(), testJWKS(t, jwk), "acme"), "signature_invalid", 2)

	// A header that asks for more than this check knows is refused.
	crit := b64u([]byte(`{"alg":"RS256","kid":"k1","typ":"`+recordJWSType+`","crit":["b64"],"b64":false}`)) + "." + b64u(payload) + "." + b64u([]byte("x"))
	e.entries[1] = entry(crit)
	wantRecordProblem(t, checkExport(t, e.file(), s.jwks(t), "acme"), "signature_malformed", 2)
}

func TestRecordsVerifyRefusesMissingAndMalformedSignatures(t *testing.T) {
	s := newTestRecordSigner(t, "ES256", "k1")
	valid := newTestExport(t, s, "acme", 5, 6)
	parts := strings.Split(s.sign(t, recordJWSType, []byte(valid.payloads[1])), ".")

	for name, tc := range map[string]struct{ entry, code string }{
		"no signature yet":        {fmt.Sprintf(`{"seq":6,"payload":%q}`, valid.payloads[1]), "not_signed"},
		"neither jws nor payload": {`{"seq":6}`, "signature_missing"},
		"jws is not text":         {`{"seq":6,"jws":17}`, "signature_missing"},
		"entry is not an object":  {`"x"`, "payload_malformed"},
		"two parts":               {fmt.Sprintf(`{"seq":6,"jws":%q}`, parts[0]+"."+parts[1]), "signature_malformed"},
		"empty signature":         {fmt.Sprintf(`{"seq":6,"jws":%q}`, parts[0]+"."+parts[1]+"."), "signature_malformed"},
		"padded signature":        {fmt.Sprintf(`{"seq":6,"jws":%q}`, parts[0]+"."+parts[1]+"."+parts[2]+"=="), "signature_malformed"},
		"cut signature":           {fmt.Sprintf(`{"seq":6,"jws":%q}`, parts[0]+"."+parts[1]+"."+parts[2][:40]), "signature_invalid"},
		"payload is not a record": {fmt.Sprintf(`{"seq":6,"jws":%q}`, s.sign(t, recordJWSType, []byte(`{"hello":"world"}`))), "payload_malformed"},
		"typ of a manifest":       {fmt.Sprintf(`{"seq":6,"jws":%q}`, s.sign(t, exportJWSType, []byte(valid.payloads[1]))), "signature_malformed"},
	} {
		e := newTestExport(t, s, "acme", 5, 6)
		e.entries[1] = tc.entry
		res := checkExport(t, e.file(), s.jwks(t), "acme")
		wantRecordProblem(t, res, tc.code, 2)
		if res.OK {
			t.Errorf("%s: the check passed", name)
		}
	}

	// A record signature cannot stand in for the manifest signature.
	e := newTestExport(t, s, "acme", 5, 6)
	e.manifestJWS = s.sign(t, recordJWSType, []byte(`{"count":2}`))
	p := wantRecordProblem(t, checkExport(t, e.file(), s.jwks(t), "acme"), "signature_malformed", 0)
	wantContains(t, p.Message, "typ", exportJWSType)
}

// Problems that only someone with the signing key could produce are still
// reported: the check does not stop at the signature.
func TestRecordsVerifyChecksChainAndFormOfSignedRecords(t *testing.T) {
	s := newTestRecordSigner(t, "ES256", "k1")
	build := func(payloads map[int64]string, order ...int64) *testExport {
		e := &testExport{org: "acme", exportedAt: "2026-12-24T09:20:11Z", keys: `{"keys":[]}`}
		for _, seq := range order {
			e.addRecord(t, s, seq, payloads[seq])
		}
		e.seal(t, s)
		return e
	}
	five := testRecordPayload("acme", 5, "sha256:"+strings.Repeat("0", 64))
	linked := "sha256:" + sha256HexOf(five)
	other := "sha256:" + strings.Repeat("1", 64)

	for name, tc := range map[string]struct {
		export *testExport
		code   string
		record int
	}{
		"prev names another record": {build(map[int64]string{5: five, 6: testRecordPayload("acme", 6, other)}, 5, 6), "previous_hash_mismatch", 2},
		"prev is missing":           {build(map[int64]string{5: five, 6: testRecordPayload("acme", 6, "")}, 5, 6), "previous_hash_mismatch", 2},
		"prev is not a digest":      {build(map[int64]string{5: five, 9: testRecordPayload("acme", 9, "sha256:abc")}, 5, 9), "previous_hash_mismatch", 2},
		"first record with prev":    {build(map[int64]string{1: testRecordPayload("acme", 1, other)}, 1), "previous_hash_mismatch", 1},
		"wrong order":               {build(map[int64]string{5: five, 6: testRecordPayload("acme", 6, linked)}, 6, 5), "out_of_order", 2},
		"same position twice":       {build(map[int64]string{5: five}, 5, 5), "out_of_order", 2},
		"another organization":      {build(map[int64]string{5: five, 6: testRecordPayload("other-org", 6, linked)}, 5, 6), "other_organization", 2},
		"not canonical":             {build(map[int64]string{5: five, 6: strings.Replace(testRecordPayload("acme", 6, linked), `{"agent"`, `{ "agent"`, 1)}, 5, 6), "payload_not_canonical", 2},
		"member twice":              {build(map[int64]string{5: five, 6: strings.Replace(testRecordPayload("acme", 6, linked), `"result":"allowed"`, `"result":"denied","result":"allowed"`, 1)}, 5, 6), "payload_malformed", 2},
		"another record version":    {build(map[int64]string{5: strings.Replace(five, `"v":1`, `"v":2`, 1)}, 5), "version_unknown", 1},
		"seq is not whole":          {build(map[int64]string{5: strings.Replace(five, `"seq":5`, `"seq":5.0`, 1)}, 5), "payload_malformed", 1},
	} {
		res := checkExport(t, tc.export.file(), s.jwks(t), "acme")
		if res.OK {
			t.Errorf("%s: the check passed", name)
			continue
		}
		found := false
		for _, p := range res.Problems {
			found = found || (p.Problem == tc.code && p.Record == tc.record)
		}
		if !found {
			t.Errorf("%s: no %s on record %d in %+v", name, tc.code, tc.record, res.Problems)
		}
	}

	// The position in the file entry must be the signed one.
	e := newTestExport(t, s, "acme", 5, 6)
	e.entries[1] = strings.Replace(e.entries[1], `"seq":6`, `"seq":60`, 1)
	p := wantRecordProblem(t, checkExport(t, e.file(), s.jwks(t), "acme"), "seq_mismatch", 2)
	wantContains(t, p.Message, "the file says seq 60", "signed record says 6")

	// first_seq and last_seq of a signed manifest must fit the records.
	e = newTestExport(t, s, "acme", 5, 6)
	e.firstSeq = 1
	e.signManifest(t, s)
	p = wantRecordProblem(t, checkExport(t, e.file(), s.jwks(t), "acme"), "range_mismatch", 0)
	wantContains(t, p.Message, "first_seq")

	// A signed export without a record is not a result of an export.
	e = &testExport{org: "acme", exportedAt: "2026-12-24T09:20:11Z", keys: `{"keys":[]}`}
	e.seal(t, s)
	wantRecordProblem(t, checkExport(t, e.file(), s.jwks(t), "acme"), "no_records", 0)
}

// An export of another organization is intact and still not what was asked
// for. The platform key signs for more than one organization, so the name
// in the signed bytes is compared with the organization that the caller named.
func TestRecordsVerifyRefusesAnotherOrganization(t *testing.T) {
	s := newTestRecordSigner(t, "ES256", "lumo-rs256-key")
	e := newTestExport(t, s, "other-org", 5, 6)
	wantVerified(t, checkExport(t, e.file(), s.jwks(t), "other-org"))

	res := checkExport(t, e.file(), s.jwks(t), "acme")
	p := wantRecordProblem(t, res, "other_organization", 0)
	wantContains(t, p.Message, `"other-org"`, `you expect "acme"`)
	wantRecordProblem(t, res, "other_organization", 1)
	if res.ManifestVerified {
		t.Error("the manifest of another organization counted as checked")
	}
}

func TestRecordsVerifyKeyRules(t *testing.T) {
	s := newTestRecordSigner(t, "RS256", "k1")
	file := newTestExport(t, s, "acme", 5, 6).file()

	p := wantRecordProblem(t, checkExport(t, file, testJWKS(t, s.jwk("revoked")), "acme"), "key_revoked", 1)
	wantContains(t, p.Message, "revoked")

	withPrivate := s.jwk("active")
	withPrivate["d"] = b64u(s.rsa.D.Bytes())
	twice := testJWKS(t, s.jwk("active"), s.jwk("active"))
	unknownStatus := s.jwk("retired")
	encryption := s.jwk("active")
	encryption["use"] = "enc"
	small := &testRecordSigner{kid: "k1", alg: "RS256", rsa: testRSAKey(t, "small", 1024)}
	offCurve := newTestRecordSigner(t, "ES256", "k1").jwk("active")
	offCurve["y"] = b64u(make([]byte, 32))
	symmetric := map[string]interface{}{"kty": "oct", "kid": "k1", "k": b64u([]byte("secret"))}

	for name, tc := range map[string]struct {
		jwks []byte
		part string
	}{
		"private member":  {testJWKS(t, withPrivate), "private member"},
		"kid twice":       {twice, "names this kid twice"},
		"unknown status":  {testJWKS(t, unknownStatus), "lumo_key_status"},
		"not for signing": {testJWKS(t, encryption), "not a signing key"},
		"short RSA key":   {testJWKS(t, small.jwk("active")), "1024 bits"},
		"point off curve": {testJWKS(t, offCurve), "not a point on its curve"},
		"symmetric key":   {testJWKS(t, symmetric), "private member"},
	} {
		res := checkExport(t, file, tc.jwks, "acme")
		p := wantRecordProblem(t, res, "unknown_key", 1)
		if !strings.Contains(p.Message, tc.part) {
			t.Errorf("%s: %q does not say %q", name, p.Message, tc.part)
		}
		wantRecordProblem(t, res, "no_usable_key", 0)
	}

	if _, err := loadRecordKeys([]byte(`{"nokeys":[]}`)); err == nil {
		t.Error("a document without keys was accepted as a JWK Set")
	}
	if _, err := loadRecordKeys([]byte(`[]`)); err == nil {
		t.Error("a list was accepted as a JWK Set")
	}
}

func TestRecordsVerifyRefusesAFileThatIsNotACompleteExport(t *testing.T) {
	s := newTestRecordSigner(t, "ES256", "k1")
	file := newTestExport(t, s, "acme", 5, 6, 7).file()

	// A file that was cut off at any byte never passes.
	for cut := 0; cut < len(file); cut += 97 {
		res := checkExport(t, file[:cut], s.jwks(t), "acme")
		if res.OK {
			t.Fatalf("a file cut at byte %d of %d passed", cut, len(file))
		}
	}
	res := checkExport(t, file[:len(file)-1], s.jwks(t), "acme")
	p := wantRecordProblem(t, res, "file_unreadable", 0)
	wantContains(t, p.Message, "ends too early", "cut off")
	var out strings.Builder
	printRecordsVerification(&out, res)
	if strings.Contains(out.String(), "Records:") || !strings.Contains(out.String(), "FAILED: 1 problem.\n  - file: ") {
		t.Errorf("output for a file that cannot be read:\n%s", out.String())
	}

	for name, tc := range map[string]struct{ file, code string }{
		"not JSON":           {"hello", "file_unreadable"},
		"a list":             {"[]", "not_an_export"},
		"another format":     {`{"manifest":{"format":"something","version":1}}`, "not_an_export"},
		"another version":    {strings.Replace(string(file), `"version":1`, `"version":2`, 1), "not_an_export"},
		"records twice":      {strings.Replace(string(file), `"records":[`, `"records":[],"records":[`, 1), "file_unreadable"},
		"no list of records": {strings.Replace(string(file), `"records":[`, `"records":7,"other":[`, 1), "records_missing"},
		"text after the end": {string(file) + "{}", "file_unreadable"},
	} {
		res := checkExport(t, []byte(tc.file), s.jwks(t), "acme")
		if res.OK {
			t.Errorf("%s: the check passed", name)
		}
		wantRecordProblem(t, res, tc.code, 0)
	}
}

func TestRecordsVerifyCleansTextFromTheFile(t *testing.T) {
	if got := safeText("ok\x1b[31m\u202eevil\nline", 50); got != "ok?[31m?evil?line" {
		t.Errorf("safeText: %q", got)
	}
	if got := safeText("abcdef", 3); got != "abc…" {
		t.Errorf("safeText cut: %q", got)
	}
	s := newTestRecordSigner(t, "ES256", "k1")
	e := &testExport{org: "acme", exportedAt: "2026-12-24T09:20:11Z", keys: `{"keys":[]}`}
	payload := strings.Replace(testRecordPayload("acme", 5, "sha256:"+strings.Repeat("0", 64)), testRecordID(5), `act_\u001b[2Jx`, 1)
	e.addRecord(t, s, 5, payload)
	e.seal(t, s)
	e.changePayload(t, 0, "allowed", "denied")
	res := checkExport(t, e.file(), s.jwks(t), "acme")
	var out strings.Builder
	printRecordsVerification(&out, res)
	if strings.ContainsRune(out.String(), 0x1b) {
		t.Errorf("an escape character reached the terminal: %q", out.String())
	}
}

// ── Where the keys come from ────────────────────────────────────────────

func TestRecordsVerifyReadsKeysOnlyOverAVerifiedConnection(t *testing.T) {
	for _, tc := range []struct {
		base     string
		insecure bool
		refused  bool
	}{
		{"https://app.lumoauth.dev", false, false},
		{"https://app.lumoauth.dev/", true, true},
		{"http://app.lumoauth.dev", false, true},
		{"http://localhost:8000", false, false},
		{"https://localhost:8000", true, false},
		{"https://127.0.0.1:8000", true, false},
		{"http://[::1]:8000", false, false},
		{"http://localhost.evil.example", false, true},
		{"http://10.0.0.5:8000", false, true},
		{"not a url", false, true},
	} {
		if got := keysTransportRefusal(tc.base, tc.insecure) != ""; got != tc.refused {
			t.Errorf("%s (insecure %v): refused = %v, want %v", tc.base, tc.insecure, got, tc.refused)
		}
	}
	if got := recordKeysURL(&config.Config{BaseURL: "https://app.lumoauth.dev/"}, "acme corp"); got != "https://app.lumoauth.dev/orgs/acme%20corp/api/v1/.well-known/action-record-keys.json" {
		t.Errorf("keys URL: %s", got)
	}
	if _, err := expectedRecordsOrg(&config.Config{}); err == nil || !strings.Contains(err.Error(), "--org") || !strings.Contains(err.Error(), "LUMOAUTH_ORG_ID") {
		t.Errorf("without an organization: %v", err)
	}
}

// captureRecordsExit records the exit code of a failed check in place of
// ending the test process. -1 means that the command did not exit.
func captureRecordsExit(t *testing.T) *int {
	t.Helper()
	code := -1
	old := recordsExit
	recordsExit = func(c int) { code = c }
	t.Cleanup(func() { recordsExit = old })
	return &code
}

func writeTestFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRecordsVerifyCommandWithAKeyFileUsesNoNetwork(t *testing.T) {
	s := newTestRecordSigner(t, "ES256", "k1")
	e := newTestExport(t, s, "acme", 5, 6, 7)
	export := writeTestFile(t, "action-records.json", e.file())
	keys := writeTestFile(t, "keys.json", s.jwks(t))

	code := captureRecordsExit(t)
	res := fakeRun{}.run(t, "records", "verify", export, "--keys", keys, "-o", "table").ok(t)
	if len(res.reqs) != 0 {
		t.Fatalf("the check with --keys sent requests: %+v", res.reqs)
	}
	if *code != -1 {
		t.Errorf("an intact export ended with exit code %d", *code)
	}
	wantContains(t, res.stdout, "Organization:  acme", "Exported at:   2026-12-24T09:20:11Z", "Selection:     task t1",
		"Records:       3, seq 5 to 7, 3 with a valid signature", "2 checked between neighbours, 0 steps in seq of more than 1",
		"OK: the manifest and every record carry a valid signature")

	// The same file with one changed record: exit code 1, and the record is named.
	e.changePayload(t, 1, "allowed", "denied")
	export = writeTestFile(t, "changed.json", e.file())
	res = fakeRun{}.run(t, "records", "verify", export, "--keys", keys, "-o", "table").ok(t)
	if *code != ExitGeneral {
		t.Errorf("exit code %d, want %d", *code, ExitGeneral)
	}
	wantContains(t, res.stdout, "FAILED: 3 problems. The first record that fails is record 2 (seq 6, "+testRecordID(6)+").",
		"  - record 2 (seq 6, "+testRecordID(6)+"): the signature is not valid",
		"  - record 3 (seq 7, "+testRecordID(7)+"): prev does not name the record before it",
		"  - manifest: records_digest does not match the records")
	if strings.Contains(res.stdout, "OK:") {
		t.Errorf("a failed check printed OK:\n%s", res.stdout)
	}
}

func TestRecordsVerifyCommandReadsThePublishedKeysWithoutACredential(t *testing.T) {
	s := newTestRecordSigner(t, "ES256", "k1")
	e := newTestExport(t, s, "acme", 5, 6)
	// The copy inside the file would make a forgery pass. It must not count.
	forger := newTestRecordSigner(t, "ES256", "k1")
	forged := newTestExport(t, forger, "acme", 5, 6)
	forged.keys = string(forger.jwks(t))

	code := captureRecordsExit(t)
	published := fixed(200, string(s.jwks(t)))

	res := fakeRun{answer: published}.run(t, "records", "verify", writeTestFile(t, "a.json", e.file()), "-o", "table").ok(t)
	req := res.one(t, "GET", recordKeysPath)
	for _, name := range []string{"X-API-Key", "Authorization", "Cookie"} {
		if req.Header.Get(name) != "" {
			t.Errorf("the request for the public keys carried %s", name)
		}
	}
	if *code != -1 {
		t.Errorf("exit code %d", *code)
	}
	wantContains(t, res.stdout, "OK:", recordKeysPath)

	// A person who is signed in with 'lumo login' sends no token either.
	res = fakeRun{login: true, answer: published}.run(t, "records", "verify", writeTestFile(t, "a.json", e.file()), "-o", "table").ok(t)
	if got := res.one(t, "GET", recordKeysPath).Header.Get("Authorization"); got != "" {
		t.Errorf("the request for the public keys carried a token")
	}

	res = fakeRun{answer: published}.run(t, "records", "verify", writeTestFile(t, "forged.json", forged.file()), "-o", "table").ok(t)
	res.one(t, "GET", recordKeysPath)
	if *code != ExitGeneral {
		t.Errorf("a forged export with its own keys inside ended with exit code %d", *code)
	}
	wantContains(t, res.stdout, "FAILED", "the signature is not valid")
}

func TestRecordsVerifyCommandPrintsTheResultAsData(t *testing.T) {
	s := newTestRecordSigner(t, "ES256", "k1")
	e := newTestExport(t, s, "acme", 5, 6, 7)
	e.entries[0], e.entries[1] = e.entries[1], e.entries[0]
	export := writeTestFile(t, "swapped.json", e.file())
	keys := writeTestFile(t, "keys.json", s.jwks(t))

	for _, flags := range [][]string{{"--json"}, {"-o", "json"}, {"--json", "-o", "table"}} {
		code := captureRecordsExit(t)
		res := fakeRun{}.run(t, append([]string{"records", "verify", export, "--keys", keys}, flags...)...).ok(t)
		var got recordsVerification
		if err := json.Unmarshal([]byte(res.stdout), &got); err != nil {
			t.Fatalf("%v: stdout is not one JSON document: %v\n%s", flags, err, res.stdout)
		}
		if got.OK || *code != ExitGeneral || got.ProblemCount != len(got.Problems) || got.Records != 3 {
			t.Errorf("%v: %+v (exit %d)", flags, got, *code)
		}
		if got.FirstFailedRecord == nil || got.FirstFailedRecord.Record != 2 || got.FirstFailedRecord.Problem != "out_of_order" || *got.FirstFailedRecord.Seq != 5 {
			t.Errorf("%v: first failed record %+v", flags, got.FirstFailedRecord)
		}
		if got.ExpectedOrganization != "acme" || got.KeysSource != keys || got.File != export {
			t.Errorf("%v: sources %+v", flags, got)
		}
	}

	// An intact export as data: ok is true and there is no problem.
	code := captureRecordsExit(t)
	intact := writeTestFile(t, "intact.json", newTestExport(t, s, "acme", 5, 6, 7).file())
	res := fakeRun{}.run(t, "records", "verify", intact, "--keys", keys, "--json").ok(t)
	var got recordsVerification
	if err := json.Unmarshal([]byte(res.stdout), &got); err != nil || !got.OK || got.Problems == nil || len(got.Problems) != 0 || *code != -1 {
		t.Errorf("intact: %v %+v (exit %d)\n%s", err, got, *code, res.stdout)
	}
}

func TestRecordsVerifyCommandErrors(t *testing.T) {
	s := newTestRecordSigner(t, "ES256", "k1")
	export := writeTestFile(t, "a.json", newTestExport(t, s, "acme", 5).file())
	captureRecordsExit(t)

	res := fakeRun{}.run(t, "records", "verify", filepath.Join(t.TempDir(), "missing.json"), "--keys", export)
	res.refusedLocally(t, "cannot read", "missing.json")

	res = fakeRun{}.run(t, "records", "verify", export, "--keys", filepath.Join(t.TempDir(), "nokeys.json"))
	res.refusedLocally(t, "cannot read the key file")

	// The export file is no key file.
	res = fakeRun{}.run(t, "records", "verify", export, "--keys", export)
	res.refusedLocally(t, "cannot be used", "not a JWK Set")

	res = fakeRun{answer: fixed(404, `{"error":"invalid_tenant"}`)}.run(t, "records", "verify", export)
	if res.err == nil || !strings.Contains(res.err.Error(), `no active organization "acme"`) || !strings.Contains(res.err.Error(), "LUMOAUTH_ORG_ID") {
		t.Errorf("unknown organization: %v", res.err)
	}
	if strings.Contains(strings.ToLower(fmt.Sprint(res.err)), "tenant") {
		t.Errorf("the message says tenant: %v", res.err)
	}

	res = fakeRun{answer: fixed(503, `oops`)}.run(t, "records", "verify", export)
	if res.err == nil || !strings.Contains(res.err.Error(), "HTTP 503") || !strings.Contains(res.err.Error(), "--keys") {
		t.Errorf("keys not available: %v", res.err)
	}

	// The export from standard input.
	code := captureRecordsExit(t)
	keys := writeTestFile(t, "keys.json", s.jwks(t))
	raw, _ := os.ReadFile(export)
	res = fakeRun{stdin: string(raw)}.run(t, "records", "verify", "-", "--keys", keys, "-o", "table").ok(t)
	wantContains(t, res.stdout, "File:          standard input", "OK:")
	if *code != -1 {
		t.Errorf("exit code %d", *code)
	}
}

// ── list, show, export ──────────────────────────────────────────────────

const testRecordList = `{"data":[
 {"id":"act_5f2c0e9a7b3d4c1e8f6a2b1c","seq":4182,"kind":"decision","event":"mcp.tool","result":"denied","agentId":"agt_91827364a1b2c3d4","traceId":"0af7651916cd43dd8448eb211c80319c","taskId":"invoice-run-42","ref":null,"recordedAt":"2026-12-24T09:15:02+00:00","signed":true,"kid":"k1",
  "record":{"v":1,"id":"act_5f2c0e9a7b3d4c1e8f6a2b1c","seq":4182,"target":{"mcp_server":"mcp_tickets","tool":"close_ticket"}},"recordHash":"sha256:aa"},
 {"id":"act_000000000000000000000002","seq":4180,"kind":"decision","event":"ask","result":"allowed","agentId":"agt_91827364a1b2c3d4","traceId":null,"taskId":null,"ref":null,"recordedAt":"2026-12-24T09:14:00+00:00","signed":true,"kid":"k1",
  "record":{"v":1,"target":{"action":"invoices:read"}},"recordHash":"sha256:bb"}],
 "nextBefore":4180,"waiting":2,"resourceType":"action_records"}`

func TestRecordsListSendsTheFiltersOfTheRoute(t *testing.T) {
	res := fakeRun{answer: fixed(200, testRecordList)}.run(t, "records", "list",
		"--agent", "agt_91827364a1b2c3d4", "--event", "mcp.tool", "--result", "denied", "--kind", "decision",
		"--trace", "0af7651916cd43dd8448eb211c80319c", "--task", "invoice-run-42",
		"--from", "2026-12-01T00:00:00Z", "--to", "2026-12-24T23:59:59Z", "--limit", "20", "--before", "4200", "-o", "table").ok(t)
	req := res.one(t, "GET", recordsBase)
	for name, want := range map[string]string{
		"agentId": "agt_91827364a1b2c3d4", "event": "mcp.tool", "result": "denied", "kind": "decision",
		"traceId": "0af7651916cd43dd8448eb211c80319c", "taskId": "invoice-run-42",
		"from": "2026-12-01T00:00:00Z", "to": "2026-12-24T23:59:59Z", "limit": "20", "before": "4200",
	} {
		if got := req.Query.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if len(req.Query) != 10 {
		t.Errorf("unexpected parameters: %v", req.Query)
	}
	if req.Header.Get("X-API-Key") != "lmk_test" {
		t.Error("the Admin API call went without the API key")
	}
	wantContains(t, res.stdout, "RECORD ID", "act_5f2c0e9a7b3d4c1e8f6a2b1c", "4182", "mcp.tool", "denied",
		"mcp_tickets / close_ticket", "invoices:read", "invoice-run-42")
	wantContains(t, res.stderr, "Older records follow. Pass --before 4180 for the next page.",
		"Stored records that wait for a position in the chain: 2")
}

func TestRecordsListDefaultsAndJSON(t *testing.T) {
	res := fakeRun{answer: fixed(200, `{"data":[],"nextBefore":null,"waiting":0}`)}.run(t, "records", "list", "-o", "table").ok(t)
	if req := res.one(t, "GET", recordsBase); len(req.Query) != 0 {
		t.Errorf("a list without flags sent parameters: %v", req.Query)
	}
	if strings.Contains(res.stderr, "--before") || strings.Contains(res.stderr, "wait") {
		t.Errorf("notes without a reason: %s", res.stderr)
	}

	res = fakeRun{answer: fixed(200, testRecordList)}.run(t, "records", "list").ok(t)
	var parsed struct {
		Data       []map[string]interface{} `json:"data"`
		NextBefore int                      `json:"nextBefore"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &parsed); err != nil || len(parsed.Data) != 2 || parsed.NextBefore != 4180 {
		t.Errorf("JSON output: %v\n%s", err, res.stdout)
	}
}

func TestRecordsListByGrantShowsTheOutcomeOfARequest(t *testing.T) {
	list := `{"data":[
	 {"id":"act_000000000000000000000003","seq":12,"kind":"decision","event":"grant.redeem","result":"allowed","agentId":"agt_1","grantId":"approval:57","recordedAt":"2026-12-24T09:16:00+00:00","outcome":null,"record":{}},
	 {"id":"act_000000000000000000000002","seq":11,"kind":"decision","event":"approval.decision","result":"approved","agentId":"agt_1","grantId":"approval:57","recordedAt":"2026-12-24T09:15:30+00:00","outcome":null,"record":{}},
	 {"id":"act_000000000000000000000001","seq":10,"kind":"decision","event":"approval.request","result":"pending","agentId":"agt_1","grantId":"approval:57","recordedAt":"2026-12-24T09:15:00+00:00",
	  "outcome":{"result":"approved","recordId":"act_000000000000000000000002","recordedAt":"2026-12-24T09:15:30+00:00"},"record":{}}],"nextBefore":null,"waiting":0}`
	res := fakeRun{answer: fixed(200, list)}.run(t, "records", "list", "--grant-id", "approval:57", "--event", "grant.redeem", "-o", "table").ok(t)
	req := res.one(t, "GET", recordsBase)
	if req.Query.Get("grantId") != "approval:57" || req.Query.Get("event") != "grant.redeem" || len(req.Query) != 2 {
		t.Errorf("query = %v", req.Query)
	}
	wantContains(t, res.stdout, "GRANT", "approval:57", "grant.redeem", "pending -> approved")
	if strings.Count(res.stdout, "->") != 1 {
		t.Errorf("only the request has an outcome:\n%s", res.stdout)
	}

	fakeRun{}.run(t, "records", "list", "--grant-id", "57").refusedLocally(t, "--grant-id", "approval:<id>", "jit_request:<id>")
	fakeRun{}.run(t, "records", "list", "--grant-id", "capability:invoices:read").refusedLocally(t, "--grant-id")
	fakeRun{answer: fixed(200, list)}.run(t, "records", "list", "--grant-id", "jit_request:jit_0f0e").ok(t)

	// The help names the event, so that a person can filter on it.
	if !strings.Contains(recordsListCmd.Flags().Lookup("event").Usage, "grant.redeem") {
		t.Error("--event does not name grant.redeem")
	}
}

func TestRecordsShowNamesTheOutcomeOfARequest(t *testing.T) {
	const id = "act_000000000000000000000001"
	answer := func(outcome string) string {
		return `{"data":{"id":"` + id + `","seq":10,"kind":"decision","event":"approval.request","result":"pending","agentId":"agt_1","grantId":"approval:57",
		 "signed":true,"kid":"k1","outcome":` + outcome + `,"record":{"grant":{"type":"approval","id":"57"}}},"related":[]}`
	}
	res := fakeRun{answer: fixed(200, answer(`{"result":"denied","recordId":"act_000000000000000000000002","recordedAt":"2026-12-24T09:15:30+00:00"}`))}.run(t,
		"records", "show", id, "-o", "table").ok(t)
	wantContains(t, res.stdout, "Result:       pending", "Outcome:      denied, recorded 2026-12-24T09:15:30+00:00 in the record act_000000000000000000000002", "Grant ID:     approval:57")
	res = fakeRun{answer: fixed(200, answer("null"))}.run(t, "records", "show", id, "-o", "table").ok(t)
	wantContains(t, res.stdout, "Outcome:      no answer is recorded yet")
}

// The server corrects these values without a word. The command says so.
func TestRecordsListRefusesNumbersOutsideTheRange(t *testing.T) {
	fakeRun{}.run(t, "records", "list", "--limit", "0").refusedLocally(t, "--limit", "1 to 200")
	fakeRun{}.run(t, "records", "list", "--limit", "500").refusedLocally(t, "--limit", "1 to 200")
	fakeRun{}.run(t, "records", "list", "--before", "0").refusedLocally(t, "--before")
}

func TestRecordsListShowsWhatTheServerRefused(t *testing.T) {
	res := fakeRun{answer: fixed(400, `{"error":true,"message":"event must be one of: token.issued, ask.","status":400}`)}.run(t,
		"records", "list", "--event", "nope")
	if res.err == nil || exitCode(res.err) != ExitInput {
		t.Fatalf("err %v, exit %d", res.err, exitCode(res.err))
	}
	wantContains(t, res.err.Error(), "event must be one of")
}

func TestRecordsShow(t *testing.T) {
	const id = "act_5f2c0e9a7b3d4c1e8f6a2b1c"
	answer := `{"data":{"id":"` + id + `","seq":4182,"kind":"decision","event":"ask","result":"allowed","agentId":"agt_91827364a1b2c3d4",
	 "traceId":"0af7651916cd43dd8448eb211c80319c","taskId":"invoice-run-42","ref":null,"recordedAt":"2026-12-24T09:15:02+00:00","signed":true,"kid":"acme-key-1",
	 "record":{"v":1,"id":"` + id + `","org":"acme","seq":4182,"prev":"sha256:9c1f","time":"2026-12-24T09:15:02.418Z","kind":"decision","event":"ask","result":"allowed",
	   "agent":"agt_91827364a1b2c3d4","target":{"action":"invoices:read","resource_digest":"sha256:4b22"},"grant":{"type":"capability","id":"invoices:read"},
	   "decision":{"by":"rule","rule":"capability"},"act":{"sub":"agt_1","act":{"sub":"user_2"}},"task":"invoice-run-42\u001b[2J","audit_id":"8f3a"},
	 "recordHash":"sha256:7d1a","jws":"a.b.c"},
	 "related":[{"id":"act_000000000000000000000009","seq":4190,"kind":"report","event":"tool_call","result":"succeeded","recordedAt":"2026-12-24T09:15:09+00:00",
	   "record":{"reported":{"by":"agent","outcome":"succeeded"}}}]}`
	res := fakeRun{answer: fixed(200, answer)}.run(t, "records", "show", id, "-o", "table").ok(t)
	res.one(t, "GET", recordsBase+"/"+id)
	wantContains(t, res.stdout,
		"Record:       "+id, "Seq:          4182", "Time:         2026-12-24T09:15:02.418Z",
		"Kind:         decision (LumoAuth decided and wrote the record)",
		"Target:       action=invoices:read, resource_digest=sha256:4b22",
		"Grant:        id=invoices:read, type=capability", "Decision:     by=rule, rule=capability",
		"Actor chain:  act={sub=user_2}, sub=agt_1",
		"Signed:       yes, with the key acme-key-1", "Previous:     sha256:9c1f", "Hash:         sha256:7d1a",
		"What followed:", "act_000000000000000000000009", "tool_call", "succeeded", "REPORTED BY", "agent")

	// -o json returns the answer with the signed form.
	res = fakeRun{answer: fixed(200, answer)}.run(t, "records", "show", id).ok(t)
	wantContains(t, res.stdout, `"jws": "a.b.c"`, `"related"`)

	res = fakeRun{answer: fixed(200, `{"data":{"id":"`+id+`","seq":1,"kind":"report","event":"tool_call","result":"reported","signed":false,"kid":null,"record":{}},"related":[]}`)}.run(t,
		"records", "show", id, "-o", "table").ok(t)
	wantContains(t, res.stdout, "report (sent after a tool call; LumoAuth did not see the call run)",
		"Signed:       not yet", "What followed: no record continues this one.")
}

func TestRecordsShowRefusesAnIDThatIsNoRecordID(t *testing.T) {
	for _, bad := range []string{"nope", "act_123", "ACT_5f2c0e9a7b3d4c1e8f6a2b1c", "act_5f2c0e9a7b3d4c1e8f6a2b1c/export", "export"} {
		fakeRun{}.run(t, "records", "show", bad).refusedLocally(t, "is not a record id", "lumo records list")
	}
	res := fakeRun{answer: fixed(404, `{"error":true,"message":"Action record not found","status":404}`)}.run(t,
		"records", "show", "act_5f2c0e9a7b3d4c1e8f6a2b1c")
	if res.err == nil || exitCode(res.err) != ExitNotFound {
		t.Fatalf("err %v, exit %d", res.err, exitCode(res.err))
	}
	wantContains(t, res.err.Error(), "Action record not found", "Next:", "audit retention period")
}

func TestRecordsExportWritesAPrivateFileAndKeepsAnExistingOne(t *testing.T) {
	s := newTestRecordSigner(t, "ES256", "k1")
	export := string(newTestExport(t, s, "acme", 5, 6, 7).file())
	dir := t.TempDir()
	path := filepath.Join(dir, "action-records.json")

	res := fakeRun{answer: fixed(200, export)}.run(t, "records", "export", "--task", "t1",
		"--trace", "0af7651916cd43dd8448eb211c80319c", "--file", path, "-o", "table").ok(t)
	req := res.one(t, "GET", recordsBase+"/export")
	if req.Query.Get("taskId") != "t1" || req.Query.Get("traceId") != "0af7651916cd43dd8448eb211c80319c" || len(req.Query) != 2 {
		t.Errorf("query: %v", req.Query)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != export {
		t.Fatalf("the file does not hold the export byte for byte: %v", err)
	}
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", info.Mode().Perm())
	}
	wantContains(t, res.stdout, "Wrote the export to "+path+" (records: 3, seq 5 to 7)")
	wantContains(t, res.stderr, "lumo records verify "+path)

	// The name is taken: no request (an export is written to the audit log),
	// and the file stays as it is.
	res = fakeRun{answer: fixed(200, `{"other":true}`)}.run(t, "records", "export", "--task", "t1", "--file", path)
	res.refusedLocally(t, "exists already", "--force")
	if got, _ := os.ReadFile(path); string(got) != export {
		t.Error("the existing file was changed")
	}

	// --force replaces the file and makes it private again.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	res = fakeRun{answer: fixed(200, `{"manifest":{"org":"acme","count":1,"first_seq":9,"last_seq":9}}`)}.run(t,
		"records", "export", "--task", "t1", "--file", path, "--force").ok(t)
	if got, _ := os.ReadFile(path); string(got) != `{"manifest":{"org":"acme","count":1,"first_seq":9,"last_seq":9}}` {
		t.Errorf("--force did not replace the file: %s", got)
	}
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode after --force %v, want 0600", info.Mode().Perm())
	}
	var summary map[string]interface{}
	if err := json.Unmarshal([]byte(res.stdout), &summary); err != nil || summary["file"] != path || summary["count"] != float64(1) || summary["organization"] != "acme" {
		t.Errorf("summary as data: %v %v", err, summary)
	}

	// A write that fails leaves no half file behind.
	missingDir := filepath.Join(dir, "no-such-folder", "x.json")
	res = fakeRun{answer: fixed(200, export)}.run(t, "records", "export", "--task", "t1", "--file", missingDir)
	if res.err == nil || !strings.Contains(res.err.Error(), "cannot write") {
		t.Errorf("write into a missing folder: %v", res.err)
	}
}

func TestRecordsExportToStandardOutputIsByteForByte(t *testing.T) {
	s := newTestRecordSigner(t, "ES256", "k1")
	export := string(newTestExport(t, s, "acme", 5, 6).file())
	for _, format := range []string{"json", "table", "yaml"} {
		res := fakeRun{answer: fixed(200, export)}.run(t, "records", "export", "--trace", "0af7651916cd43dd8448eb211c80319c", "-o", format).ok(t)
		if res.stdout != export {
			t.Errorf("-o %s changed the export", format)
		}
	}
	// What was exported verifies.
	wantVerified(t, checkExport(t, []byte(export), s.jwks(t), "acme"))
}

func TestRecordsExportNeedsATaskOrATrace(t *testing.T) {
	fakeRun{}.run(t, "records", "export").refusedLocally(t, "--task", "--trace", "lumo records list")
	fakeRun{}.run(t, "records", "export", "--task", "  ").refusedLocally(t, "--task")

	res := fakeRun{answer: fixed(404, `{"error":true,"message":"No action record matches.","status":404}`)}.run(t, "records", "export", "--task", "unknown")
	if res.err == nil || exitCode(res.err) != ExitNotFound {
		t.Fatalf("err %v", res.err)
	}
	wantContains(t, res.err.Error(), "No action record matches", "Next:", "lumo records list")

	res = fakeRun{answer: fixed(400, `{"error":true,"message":"The selection holds more than 2000 records, the most that one export holds. Give both a task and a trace to narrow it.","status":400}`)}.run(t,
		"records", "export", "--task", "big")
	if res.err == nil || exitCode(res.err) != ExitInput || !strings.Contains(res.err.Error(), "more than 2000 records") {
		t.Errorf("err %v", res.err)
	}
}

func TestRecordsCommandsAreRegistered(t *testing.T) {
	for _, path := range [][]string{{"records", "list"}, {"records", "show"}, {"records", "export"}, {"records", "verify"}, {"action-records", "verify"}} {
		found, _, err := rootCmd.Find(path)
		if err != nil || found.Name() != path[len(path)-1] {
			t.Errorf("lumo %s is not registered (found %q, err %v)", strings.Join(path, " "), found.Name(), err)
		}
	}
	if shellWord("action-records.json") != "action-records.json" || shellWord("my file's.json") != `'my file'\''s.json'` {
		t.Errorf("shellWord: %s", shellWord("my file's.json"))
	}
}
