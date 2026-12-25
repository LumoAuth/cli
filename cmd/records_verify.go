package cmd

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512" // SHA-384 and SHA-512 for RS/PS/ES 384 and 512
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/lumoauth/cli/internal/client"
	"github.com/lumoauth/cli/internal/config"
	"github.com/spf13/cobra"
)

// `lumo records verify`: checks an export of action records with public keys
// only. The format is the one of the docs page "Signed action records" and of
// the server's ActionRecordExporter:
//
//	manifest      format, version, org, exported_at, selection, count,
//	              first_seq, last_seq, records_digest
//	manifest_jws  JWS over the canonical JSON (RFC 8785) of manifest
//	keys          the organization's keys at export time (NEVER used here)
//	records       [{seq, jws}], or {seq, payload} for a record without a
//	              signature
//
// Everything that is read from the file is treated as hostile: the check
// fails closed, and text from the file is cleaned before it reaches a
// terminal.

const (
	recordJWSType = "lumo-action-record+jws"
	exportJWSType = "lumo-action-records-export+jws"
	exportFormat  = "lumo-action-records"

	// An export holds at most 2,000 records of a few kilobytes each.
	maxExportBytes = 64 << 20
	maxKeysBytes   = 1 << 20
	maxJSONDepth   = 64
	// A broken chain can report every record after the break: keep the first ones.
	maxRecordProblems = 200
	minRSABits        = 2048
	maxRSABits        = 16384
)

// recordsExit ends the process after a failed check. Tests replace it.
var recordsExit = os.Exit

// The algorithms that LumoAuth signs with (the server's JwsSignatureVerifier).
// Nothing else is accepted: no "none", no HMAC.
type recordAlgorithm struct {
	family string // RS, PS or ES
	hash   crypto.Hash
	curve  elliptic.Curve
}

var recordAlgorithms = map[string]recordAlgorithm{
	"RS256": {family: "RS", hash: crypto.SHA256},
	"RS384": {family: "RS", hash: crypto.SHA384},
	"RS512": {family: "RS", hash: crypto.SHA512},
	"PS256": {family: "PS", hash: crypto.SHA256},
	"PS384": {family: "PS", hash: crypto.SHA384},
	"PS512": {family: "PS", hash: crypto.SHA512},
	"ES256": {family: "ES", hash: crypto.SHA256, curve: elliptic.P256()},
	"ES384": {family: "ES", hash: crypto.SHA384, curve: elliptic.P384()},
	"ES512": {family: "ES", hash: crypto.SHA512, curve: elliptic.P521()},
}

const recordAlgorithmNames = "RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512"

// ── Strict JSON ─────────────────────────────────────────────────────────

// parseStrictJSON reads exactly one JSON value. Unlike encoding/json it
// refuses an object that names a member twice, so that every reader of the
// file reads the same content. Numbers stay as they were written.
func parseStrictJSON(raw []byte) (interface{}, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("the text is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	value, err := strictValue(dec, 0)
	if err != nil {
		return nil, strictJSONError(err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("more text follows the JSON value")
	}
	return value, nil
}

func strictJSONError(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errors.New("the JSON text ends too early")
	}
	return err
}

func strictValue(dec *json.Decoder, depth int) (interface{}, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil // string, json.Number, bool or nil
	}
	if depth >= maxJSONDepth {
		return nil, errors.New("the JSON is nested too deeply")
	}
	switch delim {
	case '{':
		object := map[string]interface{}{}
		for dec.More() {
			nameTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			name, ok := nameTok.(string)
			if !ok {
				return nil, errors.New("an object member has no name")
			}
			if _, twice := object[name]; twice {
				return nil, fmt.Errorf("the member %q appears twice in one object", safeText(name, 60))
			}
			value, err := strictValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			object[name] = value
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return object, nil
	case '[':
		list := []interface{}{}
		for dec.More() {
			value, err := strictValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, value)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return list, nil
	}
	return nil, fmt.Errorf("unexpected %q", string(delim))
}

// ── Canonical JSON (RFC 8785) ───────────────────────────────────────────

// canonicalJSON writes a value from parseStrictJSON in the one form that RFC
// 8785 defines: member names sorted by UTF-16 code units, no white space,
// strings and numbers as ECMAScript's JSON.stringify writes them.
func canonicalJSON(value interface{}) (string, error) {
	var b strings.Builder
	if err := writeCanonical(&b, value); err != nil {
		return "", err
	}
	return b.String(), nil
}

func writeCanonical(b *strings.Builder, value interface{}) error {
	switch v := value.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if v {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		writeCanonicalString(b, v)
	case json.Number:
		f, err := strconv.ParseFloat(string(v), 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return fmt.Errorf("the number %s has no canonical form", safeText(string(v), 40))
		}
		b.WriteString(ecmaNumber(f))
	case []interface{}:
		b.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, item); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]interface{}:
		names := make([]string, 0, len(v))
		for name := range v {
			names = append(names, name)
		}
		sort.Slice(names, func(i, j int) bool { return utf16Less(names[i], names[j]) })
		b.WriteByte('{')
		for i, name := range names {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanonicalString(b, name)
			b.WriteByte(':')
			if err := writeCanonical(b, v[name]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("a value of type %T has no canonical form", value)
	}
	return nil
}

func utf16Less(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func writeCanonicalString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			b.WriteString(`\"`)
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\b':
			b.WriteString(`\b`)
		case c == '\t':
			b.WriteString(`\t`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\f':
			b.WriteString(`\f`)
		case c == '\r':
			b.WriteString(`\r`)
		case c < 0x20:
			fmt.Fprintf(b, `\u%04x`, c)
		default:
			b.WriteByte(c) // ASCII and the bytes of longer UTF-8 sequences, unchanged
		}
	}
	b.WriteByte('"')
}

// ecmaNumber is ECMAScript's Number::toString for a finite double.
func ecmaNumber(f float64) string {
	if f == 0 {
		return "0" // also for -0
	}
	sign := ""
	if f < 0 {
		sign = "-"
		f = -f
	}
	// The shortest digits that read back as f, as d.ddde±xx.
	text := strconv.FormatFloat(f, 'e', -1, 64)
	mantissa, exponent, _ := strings.Cut(text, "e")
	digits := strings.Replace(mantissa, ".", "", 1)
	exp, _ := strconv.Atoi(exponent)
	n := exp + 1 // f = 0.digits × 10^n
	k := len(digits)
	switch {
	case k <= n && n <= 21:
		return sign + digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		return sign + digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		return sign + "0." + strings.Repeat("0", -n) + digits
	}
	out := digits[:1]
	if k > 1 {
		out += "." + digits[1:]
	}
	if n-1 >= 0 {
		return sign + out + "e+" + strconv.Itoa(n-1)
	}
	return sign + out + "e-" + strconv.Itoa(1-n)
}

// ── Keys ────────────────────────────────────────────────────────────────

type recordKey struct {
	kid    string
	alg    string // the algorithm that the key document names, or ""
	status string // lumo_key_status, or ""
	rsa    *rsa.PublicKey
	ec     *ecdsa.PublicKey
}

type recordKeySet struct {
	usable map[string]*recordKey
	// skipped holds, per kid, why a key of the document is not used.
	skipped map[string]string
}

// The members of a JWK that belong to a private or a symmetric key.
var privateJWKMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// loadRecordKeys reads a JWK Set. A key that cannot be used is left out with
// its reason, so that a record signed with it fails with that reason.
func loadRecordKeys(raw []byte) (*recordKeySet, error) {
	doc, err := parseStrictJSON(raw)
	if err != nil {
		return nil, err
	}
	object, _ := doc.(map[string]interface{})
	list, ok := object["keys"].([]interface{})
	if !ok {
		return nil, errors.New("it is not a JWK Set: there is no list named keys")
	}
	set := &recordKeySet{usable: map[string]*recordKey{}, skipped: map[string]string{}}
	for _, item := range list {
		jwk, _ := item.(map[string]interface{})
		kid, _ := jwk["kid"].(string)
		if jwk == nil || kid == "" {
			continue // a key without a kid can never be named by a signature
		}
		if _, twice := set.usable[kid]; twice {
			delete(set.usable, kid)
			set.skipped[kid] = "the key set names this kid twice"
			continue
		}
		if _, twice := set.skipped[kid]; twice {
			set.skipped[kid] = "the key set names this kid twice"
			continue
		}
		key, reason := parseRecordKey(kid, jwk)
		if reason != "" {
			set.skipped[kid] = reason
			continue
		}
		set.usable[kid] = key
	}
	return set, nil
}

func parseRecordKey(kid string, jwk map[string]interface{}) (*recordKey, string) {
	for _, member := range privateJWKMembers {
		if _, has := jwk[member]; has {
			return nil, "the key holds a private member, and only public keys are used"
		}
	}
	if use, has := jwk["use"]; has && use != "sig" {
		return nil, "the key is not a signing key"
	}
	key := &recordKey{kid: kid}
	if alg, has := jwk["alg"]; has {
		name, _ := alg.(string)
		if _, known := recordAlgorithms[name]; !known {
			return nil, "the key names an algorithm that is not accepted"
		}
		key.alg = name
	}
	if status, has := jwk["lumo_key_status"]; has {
		name, _ := status.(string)
		switch name {
		case "active", "rotated", "removed", "revoked":
			key.status = name
		default:
			return nil, "the key has a lumo_key_status that this version of the CLI does not know"
		}
	}
	member := func(name string) []byte {
		text, _ := jwk[name].(string)
		raw, _ := decodeBase64URL(text)
		return raw
	}
	switch jwk["kty"] {
	case "RSA":
		n, e := member("n"), member("e")
		if n == nil || e == nil {
			return nil, "the RSA key has no readable n and e"
		}
		modulus := new(big.Int).SetBytes(n)
		exponent := new(big.Int).SetBytes(e)
		if modulus.BitLen() < minRSABits {
			return nil, fmt.Sprintf("the RSA key has %d bits, fewer than %d", modulus.BitLen(), minRSABits)
		}
		if modulus.BitLen() > maxRSABits {
			return nil, fmt.Sprintf("the RSA key has more than %d bits", maxRSABits)
		}
		if !exponent.IsInt64() || exponent.Int64() < 3 || exponent.Int64() > math.MaxInt32 || exponent.Bit(0) == 0 {
			return nil, "the RSA key has an unusable exponent"
		}
		if key.alg != "" && recordAlgorithms[key.alg].family == "ES" {
			return nil, "the key type does not fit the algorithm of the key"
		}
		key.rsa = &rsa.PublicKey{N: modulus, E: int(exponent.Int64())}
	case "EC":
		var curve elliptic.Curve
		var check ecdh.Curve
		switch jwk["crv"] {
		case "P-256":
			curve, check = elliptic.P256(), ecdh.P256()
		case "P-384":
			curve, check = elliptic.P384(), ecdh.P384()
		case "P-521":
			curve, check = elliptic.P521(), ecdh.P521()
		default:
			return nil, "the EC key is on a curve that is not accepted"
		}
		size := (curve.Params().BitSize + 7) / 8
		x, y := member("x"), member("y")
		if len(x) != size || len(y) != size {
			return nil, "the EC key has no readable x and y"
		}
		// NewPublicKey refuses a point that is not on the curve.
		if _, err := check.NewPublicKey(append(append([]byte{4}, x...), y...)); err != nil {
			return nil, "the EC key is not a point on its curve"
		}
		if key.alg != "" && recordAlgorithms[key.alg].curve != curve {
			return nil, "the key type does not fit the algorithm of the key"
		}
		key.ec = &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	default:
		return nil, "the key is neither an RSA key nor an EC key"
	}
	return key, ""
}

// signatureProblem returns "" for a valid signature, else the reason.
func (k *recordKey) signatureProblem(alg, signingInput string, signature []byte) string {
	rule, ok := recordAlgorithms[alg]
	if !ok {
		return "the algorithm is not accepted"
	}
	if k.alg != "" && k.alg != alg {
		return fmt.Sprintf("the signature is not valid: the key is for %s, and the signature names %s", k.alg, alg)
	}
	hasher := rule.hash.New()
	hasher.Write([]byte(signingInput))
	digest := hasher.Sum(nil)

	valid := false
	switch rule.family {
	case "RS":
		valid = k.rsa != nil && rsa.VerifyPKCS1v15(k.rsa, rule.hash, digest, signature) == nil
	case "PS":
		// RFC 7518 §3.5: the salt is as long as the hash. The server checks the same.
		options := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: rule.hash}
		valid = k.rsa != nil && rsa.VerifyPSS(k.rsa, rule.hash, digest, signature, options) == nil
	case "ES":
		// A JWS carries an ECDSA signature as R || S of fixed width, not as DER.
		if k.ec != nil && k.ec.Curve == rule.curve {
			size := (rule.curve.Params().BitSize + 7) / 8
			if len(signature) == 2*size {
				r := new(big.Int).SetBytes(signature[:size])
				s := new(big.Int).SetBytes(signature[size:])
				valid = ecdsa.Verify(k.ec, digest, r, s)
			}
		}
	}
	if !valid {
		return "the signature is not valid"
	}
	return ""
}

// decodeBase64URL reads BASE64URL without padding, as RFC 7515 writes it.
// White space, padding and unused bits that are not zero are all refused.
func decodeBase64URL(text string) ([]byte, bool) {
	if text == "" || len(text)%4 == 1 {
		return nil, false
	}
	var out []byte
	var acc uint32
	bits := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		var v uint32
		switch {
		case c >= 'A' && c <= 'Z':
			v = uint32(c - 'A')
		case c >= 'a' && c <= 'z':
			v = uint32(c-'a') + 26
		case c >= '0' && c <= '9':
			v = uint32(c-'0') + 52
		case c == '-':
			v = 62
		case c == '_':
			v = 63
		default:
			return nil, false
		}
		acc = acc<<6 | v
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>uint(bits)))
			acc &= 1<<uint(bits) - 1
		}
	}
	if acc != 0 {
		return nil, false // two encodings of the same bytes are not accepted
	}
	return out, true
}

// ── The check ───────────────────────────────────────────────────────────

type recordsProblem struct {
	// Where names the part of the file: "file", "keys", "manifest" or
	// "record 3 (seq 4184, act_…)".
	Where string `json:"where"`
	// Record is the position of the record in the file, counted from 1.
	Record  int    `json:"record,omitempty"`
	Seq     *int64 `json:"seq,omitempty"`
	ID      string `json:"id,omitempty"`
	Problem string `json:"problem"`
	Message string `json:"message"`
}

type recordsVerification struct {
	OK                   bool              `json:"ok"`
	File                 string            `json:"file"`
	ExpectedOrganization string            `json:"expected_organization"`
	Organization         string            `json:"organization,omitempty"`
	ExportedAt           string            `json:"exported_at,omitempty"`
	Selection            map[string]string `json:"selection,omitempty"`
	KeysSource           string            `json:"keys_source"`
	ManifestVerified     bool              `json:"manifest_verified"`
	Records              int               `json:"records"`
	Signed               int               `json:"signed"`
	NotSigned            int               `json:"not_signed"`
	FirstSeq             *int64            `json:"first_seq"`
	LastSeq              *int64            `json:"last_seq"`
	LinksChecked         int               `json:"links_checked"`
	StepsOverOne         int               `json:"steps_over_one"`
	ProblemCount         int               `json:"problem_count"`
	FirstFailedRecord    *recordsProblem   `json:"first_failed_record,omitempty"`
	Problems             []recordsProblem  `json:"problems"`

	// notRead is true when the file is not an export that could be read, so
	// that there are no records to count.
	notRead bool
}

func (v *recordsVerification) problem(where, code, message string) {
	v.add(recordsProblem{Where: where, Problem: code, Message: message})
}

func (v *recordsVerification) add(p recordsProblem) {
	v.ProblemCount++
	if p.Record > 0 && v.FirstFailedRecord == nil {
		first := p
		v.FirstFailedRecord = &first
	}
	if len(v.Problems) < maxRecordProblems {
		v.Problems = append(v.Problems, p)
	}
}

type jwsProblem struct{ code, message string }

// checkJWS checks one JWS compact string against the keys. It returns the
// payload bytes, or nil when the string has no readable payload. A signature
// problem still returns the payload, so that the chain can be followed.
func checkJWS(jws, wantType string, keys *recordKeySet) ([]byte, *jwsProblem) {
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		return nil, &jwsProblem{"signature_malformed", "the signature is not a JWS of three parts"}
	}
	payload, ok := decodeBase64URL(parts[1])
	if !ok {
		return nil, &jwsProblem{"signature_malformed", "the payload of the JWS is not BASE64URL text"}
	}
	headerBytes, ok := decodeBase64URL(parts[0])
	if !ok {
		return payload, &jwsProblem{"signature_malformed", "the header of the JWS is not BASE64URL text"}
	}
	parsed, err := parseStrictJSON(headerBytes)
	header, _ := parsed.(map[string]interface{})
	alg, _ := header["alg"].(string)
	kid, _ := header["kid"].(string)
	if err != nil || header == nil || alg == "" || kid == "" {
		return payload, &jwsProblem{"signature_malformed", "the header of the JWS has no alg and kid"}
	}
	if _, has := header["crit"]; has {
		return payload, &jwsProblem{"signature_malformed", "the header of the JWS has a crit member, which is not accepted"}
	}
	if _, accepted := recordAlgorithms[alg]; !accepted {
		return payload, &jwsProblem{"algorithm_not_accepted", fmt.Sprintf("the algorithm %q is not accepted (accepted: %s)", safeText(alg, 20), recordAlgorithmNames)}
	}
	if typ, _ := header["typ"].(string); typ != wantType {
		return payload, &jwsProblem{"signature_malformed", fmt.Sprintf("the header typ is %q, expected %s", safeText(typ, 60), wantType)}
	}
	signature, ok := decodeBase64URL(parts[2])
	if !ok {
		return payload, &jwsProblem{"signature_malformed", "the signature of the JWS is missing or is not BASE64URL text"}
	}
	key := keys.usable[kid]
	if key == nil {
		if reason, skipped := keys.skipped[kid]; skipped {
			return payload, &jwsProblem{"unknown_key", fmt.Sprintf("the key %q cannot be used: %s", safeText(kid, 80), reason)}
		}
		return payload, &jwsProblem{"unknown_key", fmt.Sprintf("no key with kid %q among the keys of the organization", safeText(kid, 80))}
	}
	if key.status == "revoked" {
		return payload, &jwsProblem{"key_revoked", fmt.Sprintf("the key %q is marked revoked, so its signatures prove nothing", safeText(kid, 80))}
	}
	if reason := key.signatureProblem(alg, parts[0]+"."+parts[1], signature); reason != "" {
		return payload, &jwsProblem{"signature_invalid", reason}
	}
	return payload, nil
}

var recordDigestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// recordWholeNumber reads a JSON number that was written as a whole number.
func recordWholeNumber(value interface{}) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(string(number), 10, 64)
	return n, err == nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// verifyRecordsExport checks the bytes of an export file. keys are the keys
// that the caller relies on; the keys inside the file are never read.
// expectedOrg is the organization whose records the caller expects.
func verifyRecordsExport(raw []byte, keys *recordKeySet, expectedOrg string) *recordsVerification {
	res := &recordsVerification{ExpectedOrganization: expectedOrg, Problems: []recordsProblem{}}
	defer func() { res.OK = res.ProblemCount == 0 }()

	doc, err := parseStrictJSON(raw)
	if err != nil {
		res.notRead = true
		res.problem("file", "file_unreadable", fmt.Sprintf("the file is not one complete JSON document: %s. The file may be cut off or changed", err))
		return res
	}
	file, _ := doc.(map[string]interface{})
	manifest, _ := file["manifest"].(map[string]interface{})
	version, _ := recordWholeNumber(manifest["version"])
	if manifest == nil || manifest["format"] != exportFormat || version != 1 {
		res.notRead = true
		res.problem("file", "not_an_export", "the file is not a LumoAuth action record export of version 1")
		return res
	}
	if len(keys.usable) == 0 {
		res.problem("keys", "no_usable_key", "the key set holds no usable public key")
	}

	// 1. The manifest: signed, and equal to what was signed.
	manifestJWS, _ := file["manifest_jws"].(string)
	if manifestJWS == "" {
		res.problem("manifest", "signature_missing", "the file has no signature of the manifest (manifest_jws)")
	} else {
		signed, problem := checkJWS(manifestJWS, exportJWSType, keys)
		if problem != nil {
			res.problem("manifest", problem.code, problem.message)
		}
		canonical, err := canonicalJSON(manifest)
		switch {
		case signed == nil:
		case err != nil || canonical != string(signed):
			res.problem("manifest", "manifest_differs", "the manifest in the file differs from the manifest that was signed")
		default:
			res.ManifestVerified = problem == nil
		}
	}

	// 2. The organization: the one that the caller expects, not the one that
	// the file claims. The platform key signs for more than one organization,
	// so the name inside the signed bytes is what tells them apart.
	org, _ := manifest["org"].(string)
	res.Organization = org
	if org != expectedOrg {
		res.ManifestVerified = false
		res.problem("manifest", "other_organization", fmt.Sprintf("the export belongs to the organization %q, and you expect %q", safeText(org, 80), safeText(expectedOrg, 80)))
	}
	if res.ManifestVerified {
		res.ExportedAt, _ = manifest["exported_at"].(string)
		if selection, _ := manifest["selection"].(map[string]interface{}); len(selection) > 0 {
			res.Selection = map[string]string{}
			for name, value := range selection {
				if text, ok := value.(string); ok {
					res.Selection[name] = text
				}
			}
		}
	}

	// 3. Every record: signature, canonical form, organization, order, links.
	entries, isList := file["records"].([]interface{})
	if !isList {
		res.problem("file", "records_missing", "the file has no list of records")
	}
	res.Records = len(entries)
	type position struct {
		seq  int64
		hash string
	}
	var previous *position
	var firstSeq, lastSeq *int64 // of the first and the last entry of the file
	hashes := make([]string, 0, len(entries))

	for i, item := range entries {
		at := recordsProblem{Where: fmt.Sprintf("record %d", i+1), Record: i + 1}
		fail := func(code, message string) {
			p := at
			p.Problem, p.Message = code, message
			res.add(p)
		}

		// The signature is checked first and reported after the payload was
		// read, so that the problem can name the seq and the id of the record.
		entry, _ := item.(map[string]interface{})
		var payload []byte
		var unsigned *jwsProblem
		switch jws, _ := entry["jws"].(string); {
		case entry == nil:
			unsigned = &jwsProblem{"payload_malformed", "the entry is not an object"}
		case jws != "":
			payload, unsigned = checkJWS(jws, recordJWSType, keys)
			if unsigned == nil {
				res.Signed++
			}
		default:
			if text, ok := entry["payload"].(string); ok {
				payload = []byte(text)
				res.NotSigned++
				unsigned = &jwsProblem{"not_signed", "the record has no signature yet. Export again in a moment"}
			} else {
				unsigned = &jwsProblem{"signature_missing", "the entry has no signature (jws)"}
			}
		}
		if payload == nil {
			hashes = append(hashes, "")
		} else {
			hashes = append(hashes, sha256Hex(payload))
		}

		var record map[string]interface{}
		if payload != nil {
			if parsed, err := parseStrictJSON(payload); err == nil {
				record, _ = parsed.(map[string]interface{})
			}
		}
		seq, hasSeq := recordWholeNumber(record["seq"])
		id, _ := record["id"].(string)
		if record == nil || !hasSeq || seq < 1 || id == "" {
			if unsigned != nil {
				fail(unsigned.code, unsigned.message)
			}
			if payload != nil {
				fail("payload_malformed", "the payload is not an action record")
			}
			previous = nil // without a position the chain cannot be followed past this entry
			lastSeq = nil
			continue
		}
		// The seq and the id come from the file. They are signed only when
		// the signature above was valid.
		at.Seq, at.ID = &seq, safeText(id, 40)
		at.Where = fmt.Sprintf("record %d (seq %d, %s)", i+1, seq, at.ID)
		if unsigned != nil {
			fail(unsigned.code, unsigned.message)
		}
		if i == 0 {
			first := seq
			firstSeq = &first
		}
		last := seq
		lastSeq = &last

		if canonical, err := canonicalJSON(record); err != nil || canonical != string(payload) {
			fail("payload_not_canonical", "the payload is not canonical JSON (RFC 8785)")
		}
		if fileSeq, ok := recordWholeNumber(entry["seq"]); !ok || fileSeq != seq {
			fail("seq_mismatch", fmt.Sprintf("the file says seq %s, and the signed record says %d", safeText(fmt.Sprint(entry["seq"]), 24), seq))
		}
		if v, ok := recordWholeNumber(record["v"]); !ok || v != 1 {
			fail("version_unknown", "the record has another format version than 1, which this version of the CLI cannot check")
		}
		if recordOrg, _ := record["org"].(string); recordOrg != expectedOrg {
			fail("other_organization", fmt.Sprintf("the record belongs to the organization %q", safeText(recordOrg, 80)))
		}

		prev, prevIsText := record["prev"].(string)
		switch {
		case seq == 1 && record["prev"] != nil:
			fail("previous_hash_mismatch", "the first record of a chain must have prev null")
		case seq > 1 && (!prevIsText || !recordDigestRe.MatchString(prev)):
			fail("previous_hash_mismatch", "prev is not sha256: and 64 hexadecimal characters")
		}
		switch {
		case previous == nil:
		case seq <= previous.seq:
			fail("out_of_order", fmt.Sprintf("seq does not rise: the record before it in the file has seq %d", previous.seq))
		case seq == previous.seq+1:
			// Neighbours in the chain: prev must name the record before it.
			res.LinksChecked++
			if prev != "sha256:"+previous.hash {
				fail("previous_hash_mismatch", "prev does not name the record before it (a record was changed, replaced or moved)")
			}
		default:
			res.StepsOverOne++
		}
		previous = &position{seq: seq, hash: hashes[i]}
	}
	res.FirstSeq, res.LastSeq = firstSeq, lastSeq

	// 4. The set: the manifest binds the number of records, the first and the
	// last position, and the digest of all payloads.
	if isList {
		if len(entries) == 0 {
			res.problem("manifest", "no_records", "the export holds no record")
		}
		if count, ok := recordWholeNumber(manifest["count"]); !ok || count != int64(len(entries)) {
			res.problem("manifest", "count_mismatch", fmt.Sprintf("count is %s, and the number of records in the file is %d: a record was added or removed", safeText(fmt.Sprint(manifest["count"]), 24), len(entries)))
		}
		for _, edge := range []struct {
			name string
			seq  *int64
		}{{"first_seq", firstSeq}, {"last_seq", lastSeq}} {
			if want, ok := recordWholeNumber(manifest[edge.name]); !ok || edge.seq == nil || want != *edge.seq {
				res.problem("manifest", "range_mismatch", fmt.Sprintf("%s of the manifest does not match the records in the file", edge.name))
			}
		}
		digest := "sha256:" + sha256Hex([]byte(strings.Join(hashes, "\n")))
		if manifest["records_digest"] != digest {
			res.problem("manifest", "digest_mismatch", "records_digest does not match the records: a record was added, removed, replaced or moved")
		}
	}
	return res
}

// safeText makes text from a file or a server safe for a terminal: control
// and format characters become "?", and long text is cut.
func safeText(s string, max int) string {
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= max {
			b.WriteString("…")
			break
		}
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

// ── Where the keys come from ────────────────────────────────────────────

// recordsVerifyConfig resolves the organization and the base URL like every
// other command (flag, environment, config file, active profile), without a
// credential: the check needs no sign-in.
func recordsVerifyConfig() (*config.Config, error) {
	cfg, err := getConfig()
	if err != nil {
		return nil, err
	}
	creds, _ := config.LoadCredentials()
	cfg.InheritFromProfile(creds)
	return cfg, nil
}

// expectedRecordsOrg is the organization whose records the person expects.
// It never comes from the export file.
func expectedRecordsOrg(cfg *config.Config) (string, error) {
	org := strings.TrimSpace(cfg.OrgID)
	if org == "" {
		return "", errors.New("name the organization whose records you expect: pass --org, or set LUMOAUTH_ORG_ID. " +
			"The check compares it with the organization inside the signed records, and it never takes the name from the file")
	}
	return org, nil
}

func recordKeysURL(cfg *config.Config, org string) string {
	return strings.TrimRight(cfg.BaseURL, "/") + "/orgs/" + url.PathEscape(org) + "/api/v1/.well-known/action-record-keys.json"
}

// keysTransportRefusal returns why keys must not be read from this address:
// the keys decide what counts as valid, so they travel over verified HTTPS.
// A server on this computer is the one exception.
func keysTransportRefusal(baseURL string, insecure bool) string {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return "the base URL is not a valid address"
	}
	if host := u.Hostname(); host == "localhost" || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()) {
		return ""
	}
	if u.Scheme != "https" {
		return "the keys would travel without TLS, so anyone on the network could replace them"
	}
	if insecure {
		return "TLS certificate verification is switched off, so anyone on the network could replace the keys"
	}
	return ""
}

// fetchRecordKeys reads the published keys of the organization. The request
// carries no credential and follows no redirect.
func fetchRecordKeys(cfg *config.Config, org string) ([]byte, string, error) {
	address := recordKeysURL(cfg, org)
	offline := "Or save the keys once with a tool that you rely on and pass the file with --keys."
	if reason := keysTransportRefusal(cfg.BaseURL, cfg.Insecure); reason != "" {
		return nil, address, fmt.Errorf("the keys were not read from %s: %s.\n  Next: use an https address with a valid certificate. %s", address, reason, offline)
	}
	httpClient := client.NewHTTPClient(cfg.Insecure, 30*time.Second)
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		return nil, address, fmt.Errorf("cannot read the keys from %s: %w", address, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "lumo-cli/"+Version)
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, address, fmt.Errorf("cannot read the keys from %s: %w.\n  Next: check LUMOAUTH_URL (or --base-url) and the network. %s", address, err, offline)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxKeysBytes+1))
	if err != nil {
		return nil, address, fmt.Errorf("cannot read the keys from %s: %w", address, err)
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, address, fmt.Errorf("%s has no active organization %q (HTTP 404).\n  Next: check --org (or LUMOAUTH_ORG_ID) and LUMOAUTH_URL (or --base-url).", strings.TrimRight(cfg.BaseURL, "/"), org)
	case resp.StatusCode != http.StatusOK:
		return nil, address, fmt.Errorf("cannot read the keys from %s: HTTP %d.\n  Next: try again in a moment. %s", address, resp.StatusCode, offline)
	case len(body) > maxKeysBytes:
		return nil, address, fmt.Errorf("the key document at %s is larger than 1 MB and was not used", address)
	}
	return body, address, nil
}

// readExportFile reads the export from a file, or from stdin for "-".
func readExportFile(path string) ([]byte, string, error) {
	var in io.Reader = os.Stdin
	name := "standard input"
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, path, fmt.Errorf("cannot read %s: %w", path, err)
		}
		defer f.Close()
		in, name = f, path
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxExportBytes+1))
	if err != nil {
		return nil, name, fmt.Errorf("cannot read %s: %w", name, err)
	}
	if len(raw) > maxExportBytes {
		return nil, name, fmt.Errorf("%s is larger than 64 MB. An export holds at most 2,000 records and is far smaller", name)
	}
	return raw, name, nil
}

var recordsVerifyCmd = &cobra.Command{
	Use:   "verify <file>",
	Short: "Check an export of action records on your own computer",
	Long: `Check an export file from 'lumo records export' or from the portal. The
command needs no sign-in, and it sends nothing about the file to LumoAuth.
The file name - reads the export from standard input.

The command checks, in this order:

  1. the signature of the manifest, and that the manifest in the file is
     the manifest that was signed
  2. that the export belongs to the organization that you expect
  3. the signature of every record
  4. that every record is canonical JSON (RFC 8785) and names the same
     organization
  5. that seq rises from record to record
  6. that prev holds the SHA-256 of the record before it, where two records
     are neighbours in the chain (seq differs by 1)
  7. that count, first_seq, last_seq and records_digest of the manifest
     match the records in the file

The organization that you expect comes from --org, from LUMOAUTH_ORG_ID or
from the active profile. It never comes from the file.

The command never uses the keys inside the export file. Without --keys it
reads the published keys of the organization from the address
/orgs/{org}/api/v1/.well-known/action-record-keys.json under LUMOAUTH_URL.
That request carries no credential, and it needs HTTPS with a valid
certificate unless the server runs on this computer. --keys takes a saved
copy of that document. The command then uses no network at all.

The check fails when a record has no signature yet, when a key is marked
revoked, when an algorithm is not one of RS256, RS384, RS512, PS256, PS384,
PS512, ES256, ES384 and ES512, and on every other problem. The command then
prints each problem and the first record that fails, and it ends with exit
code 1. --json and -o json print the same result as data.

A passed check proves that the file holds the set of records that LumoAuth
signed at the time of the export. It does not prove that the set lists
every record of the task: an older export of the same task passes too. A
step in seq of more than 1 is normal, because the positions between two
records of an export can belong to other tasks.`,
	Example: `  lumo records verify action-records.json`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := recordsVerifyConfig()
		if err != nil {
			return err
		}
		org, err := expectedRecordsOrg(cfg)
		if err != nil {
			return err
		}
		raw, name, err := readExportFile(args[0])
		if err != nil {
			return err
		}

		var keyBytes []byte
		keysSource, _ := cmd.Flags().GetString("keys")
		if keysSource != "" {
			if keyBytes, err = os.ReadFile(keysSource); err != nil {
				return fmt.Errorf("cannot read the key file %s: %w", keysSource, err)
			}
			if len(keyBytes) > maxKeysBytes {
				return fmt.Errorf("the key file %s is larger than 1 MB", keysSource)
			}
		} else if keyBytes, keysSource, err = fetchRecordKeys(cfg, org); err != nil {
			return err
		}
		keys, err := loadRecordKeys(keyBytes)
		if err != nil {
			return fmt.Errorf("the keys from %s cannot be used: %w", keysSource, err)
		}

		result := verifyRecordsExport(raw, keys, org)
		result.File, result.KeysSource = name, keysSource

		asJSON, _ := cmd.Flags().GetBool("json")
		p := getPrinter()
		switch {
		case asJSON || p.IsJSON():
			enc := json.NewEncoder(os.Stdout)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			_ = enc.Encode(result)
		case !p.IsTable():
			p.PrintResult(result)
		default:
			printRecordsVerification(os.Stdout, result)
		}
		if !result.OK {
			recordsExit(ExitGeneral)
		}
		return nil
	},
}

func printRecordsVerification(w io.Writer, v *recordsVerification) {
	line := func(label, value string) { fmt.Fprintf(w, "%-14s %s\n", label+":", value) }
	line("File", safeText(v.File, 200))
	line("Organization", safeText(v.ExpectedOrganization, 80))
	if v.ExportedAt != "" {
		line("Exported at", safeText(v.ExportedAt, 40))
	}
	if len(v.Selection) > 0 {
		parts := []string{}
		for _, name := range []string{"task", "trace"} {
			if value := v.Selection[name]; value != "" {
				parts = append(parts, name+" "+safeText(value, 100))
			}
		}
		line("Selection", strings.Join(parts, ", "))
	}
	line("Keys", safeText(v.KeysSource, 200))
	if !v.notRead {
		records := strconv.Itoa(v.Records)
		if v.FirstSeq != nil && v.LastSeq != nil {
			records += fmt.Sprintf(", seq %d to %d", *v.FirstSeq, *v.LastSeq)
		}
		records += fmt.Sprintf(", %d with a valid signature", v.Signed)
		if v.NotSigned > 0 {
			records += fmt.Sprintf(", %d without a signature", v.NotSigned)
		}
		line("Records", records)
		steps := "steps"
		if v.StepsOverOne == 1 {
			steps = "step"
		}
		line("Chain links", fmt.Sprintf("%d checked between neighbours, %d %s in seq of more than 1", v.LinksChecked, v.StepsOverOne, steps))
	}

	if v.OK {
		fmt.Fprintln(w, "OK: the manifest and every record carry a valid signature, and the file holds exactly the signed set, in order.")
		return
	}
	noun := "problems"
	if v.ProblemCount == 1 {
		noun = "problem"
	}
	head := fmt.Sprintf("FAILED: %d %s.", v.ProblemCount, noun)
	// The list below is in the order of the checks, so the line of this
	// record says why it fails.
	if first := v.FirstFailedRecord; first != nil {
		head += fmt.Sprintf(" The first record that fails is %s.", first.Where)
	}
	fmt.Fprintln(w, head)
	const shown = 20
	for i, p := range v.Problems {
		if i == shown {
			fmt.Fprintf(w, "  … and %d more. --json lists the first %d.\n", v.ProblemCount-shown, maxRecordProblems)
			break
		}
		fmt.Fprintf(w, "  - %s: %s\n", p.Where, p.Message)
	}
}

func init() {
	recordsVerifyCmd.Flags().String("keys", "", "JWK Set file with the action record keys of the organization; the check then uses no network")
	recordsVerifyCmd.Flags().Bool("json", false, "Print the result as JSON (the same as -o json)")
	recordsCmd.AddCommand(recordsVerifyCmd)
}
