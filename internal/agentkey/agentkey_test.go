package agentkey

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The vector of sdk-contract/vectors/agent-enrollment.json.
func TestThumbprintAndFingerprintMatchTheContractVector(t *testing.T) {
	got := jwkThumbprint("Bwr1UwiVwDky8vN27ext8zPaN8G1y8skbN5mNdvkZ8o", "rpor_oKgARCEpS84PtCjxFibCW8zgK3TP9kloeQB0Jo")
	if got != "0wrSNmDSVqtN9lFDMDvVmA8l2fSVb9j1Tk8_1QVgiIE" {
		t.Fatalf("thumbprint = %s", got)
	}
	if fp := FormatFingerprint(got); fp != "0wrS-NmDS-VqtN-9lFD" {
		t.Fatalf("fingerprint = %s", fp)
	}
}

func decodePart(t *testing.T, part string) map[string]interface{} {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]interface{}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func verify(t *testing.T, k *Key, jwt string) (header, claims map[string]interface{}) {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %d parts", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("signature must be R||S of 64 octets, got %d (%v)", len(sig), err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(&k.priv.PublicKey, digest[:], r, s) {
		t.Fatal("signature does not verify")
	}
	return decodePart(t, parts[0]), decodePart(t, parts[1])
}

func TestProofCarriesTheRequestAndNeverThePrivateKey(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := k.Proof("post", "https://mcp.example.com/mcp?x=1#frag", "token-value", "nonce-1")
	if err != nil {
		t.Fatal(err)
	}
	header, claims := verify(t, k, proof)
	if header["typ"] != "dpop+jwt" || header["alg"] != "ES256" {
		t.Fatalf("header = %v", header)
	}
	jwk, _ := header["jwk"].(map[string]interface{})
	if _, hasD := jwk["d"]; hasD || jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
		t.Fatalf("jwk must be the public key only: %v", jwk)
	}
	if claims["htm"] != "POST" || claims["htu"] != "https://mcp.example.com/mcp" || claims["nonce"] != "nonce-1" {
		t.Fatalf("claims = %v", claims)
	}
	sum := sha256.Sum256([]byte("token-value"))
	if claims["ath"] != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Fatalf("ath = %v", claims["ath"])
	}
	if claims["jti"] == "" || claims["iat"] == nil {
		t.Fatalf("jti and iat are required: %v", claims)
	}
	// A proof for a token request has no ath.
	tokenProof, _ := k.Proof("POST", "https://as.example.com/token", "", "")
	if _, c := verify(t, k, tokenProof); c["ath"] != nil || c["nonce"] != nil {
		t.Fatalf("token request proof must have no ath and no nonce: %v", c)
	}
}

func TestClientAssertionFollowsTheContract(t *testing.T) {
	k, _ := Generate()
	a1, err := k.ClientAssertion("agt_1", "https://app.example.com/orgs/acme/api/v1", "")
	if err != nil {
		t.Fatal(err)
	}
	header, claims := verify(t, k, a1)
	if header["typ"] != "client-authentication+jwt" || header["kid"] != k.Thumbprint() {
		t.Fatalf("header = %v", header)
	}
	if claims["iss"] != "agt_1" || claims["sub"] != "agt_1" || claims["aud"] != "https://app.example.com/orgs/acme/api/v1" {
		t.Fatalf("claims = %v", claims)
	}
	if claims["exp"].(float64)-claims["iat"].(float64) != 60 {
		t.Fatalf("the assertion must live 60 seconds: %v", claims)
	}
	a2, _ := k.ClientAssertion("agt_1", "https://app.example.com/orgs/acme/api/v1", "")
	if _, c2 := verify(t, k, a2); c2["jti"] == claims["jti"] {
		t.Fatal("every assertion needs its own jti")
	}
}

func TestSaveWritesAPrivateFileAndLoadRefusesALooseOne(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits")
	}
	k, _ := Generate()
	dir := filepath.Join(t.TempDir(), "agents", "host", "org")
	path := filepath.Join(dir, "default.key.pem")
	if err := k.Save(path, false); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %o", info.Mode().Perm())
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode = %o", info.Mode().Perm())
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
	if err := k.Save(path, false); err == nil {
		t.Fatal("a stored key must not be replaced without replace")
	}
	loaded, err := Load(path)
	if err != nil || loaded.Thumbprint() != k.Thumbprint() {
		t.Fatalf("load: %v", err)
	}
	other, _ := Generate()
	if err := other.Save(path, true); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("a key that others can read must be refused with the fix, got %v", err)
	}
}

func TestParsePEMRefusesOtherKeys(t *testing.T) {
	if _, err := ParsePEM([]byte("not pem")); err == nil {
		t.Fatal("no PEM block must be an error")
	}
	k, _ := Generate()
	pemBytes, _ := k.MarshalPEM()
	if !strings.HasPrefix(string(pemBytes), "-----BEGIN PRIVATE KEY-----") {
		t.Fatal("the key file must be PKCS#8 PEM")
	}
	back, err := ParsePEM(pemBytes)
	if err != nil || back.Thumbprint() != k.Thumbprint() {
		t.Fatalf("round trip: %v", err)
	}
}

func TestHTUDropsQueryAndFragment(t *testing.T) {
	if got := HTU("https://a.example/x/y?z=1#f"); got != "https://a.example/x/y" {
		t.Fatalf("htu = %s", got)
	}
}
