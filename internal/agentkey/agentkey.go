// Package agentkey holds the small amount of JOSE that the CLI needs: a
// P-256 key, its JWK and RFC 7638 thumbprint, ES256 JWTs, DPoP proofs
// (RFC 9449) and client assertions (RFC 7523 as updated by RFC 10070).
//
// It uses the standard library only. A private key leaves this package in
// one form, the PKCS#8 PEM that Save writes to a 0600 file; nothing here
// prints or logs key material.
package agentkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Key is a P-256 private key.
type Key struct {
	priv *ecdsa.PrivateKey
}

// Generate makes a new P-256 key.
func Generate() (*Key, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("could not generate a key: %w", err)
	}
	return &Key{priv: priv}, nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// coordinates returns the 32-byte X and Y of the public key.
func (k *Key) coordinates() (x, y []byte) {
	// The uncompressed point is 0x04 || X || Y; this avoids the big.Int
	// fields and their missing leading zero octets.
	pub, err := k.priv.PublicKey.ECDH()
	if err != nil {
		// A key from Generate or Load is always on the curve.
		panic("agentkey: " + err.Error())
	}
	raw := pub.Bytes()
	return raw[1:33], raw[33:65]
}

// PublicJWK returns the public key as a JWK. It never contains the private
// member "d".
func (k *Key) PublicJWK() map[string]string {
	x, y := k.coordinates()
	return map[string]string{"kty": "EC", "crv": "P-256", "x": b64(x), "y": b64(y)}
}

// Thumbprint returns the RFC 7638 SHA-256 thumbprint of the public key,
// base64url without padding. LumoAuth stores it as the key's kid.
func (k *Key) Thumbprint() string {
	x, y := k.coordinates()
	return jwkThumbprint(b64(x), b64(y))
}

// jwkThumbprint hashes the required members of a P-256 JWK in
// lexicographic order, without spaces (RFC 7638 §3.2).
func jwkThumbprint(x, y string) string {
	canonical := `{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return b64(sum[:])
}

// Fingerprint returns the form that the approval page shows: the first 16
// characters of the thumbprint in groups of four.
func (k *Key) Fingerprint() string { return FormatFingerprint(k.Thumbprint()) }

// FormatFingerprint groups the first 16 characters of a thumbprint by four.
func FormatFingerprint(thumbprint string) string {
	if len(thumbprint) > 16 {
		thumbprint = thumbprint[:16]
	}
	var parts []string
	for i := 0; i < len(thumbprint); i += 4 {
		end := i + 4
		if end > len(thumbprint) {
			end = len(thumbprint)
		}
		parts = append(parts, thumbprint[i:end])
	}
	return strings.Join(parts, "-")
}

// SignJWT returns a compact ES256 JWS over the claims. The header always
// carries alg ES256; extra header members come from header.
func (k *Key) SignJWT(header, claims map[string]interface{}) (string, error) {
	h := map[string]interface{}{}
	for name, v := range header {
		h[name] = v
	}
	h["alg"] = "ES256"
	hb, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := b64(hb) + "." + b64(cb)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, digest[:])
	if err != nil {
		return "", fmt.Errorf("could not sign: %w", err)
	}
	// JWS ES256: R || S, each 32 octets (RFC 7518 §3.4), not ASN.1.
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + b64(sig), nil
}

func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b64(b), nil
}

// HTU returns the value of the DPoP htu claim for a request URL: the URL
// without query and fragment (RFC 9449 §4.2).
func HTU(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// Proof returns a DPoP proof for one request. accessToken is empty for a
// token request; for a resource request the proof carries its hash (ath).
// nonce is the server's DPoP-Nonce, if it sent one.
func (k *Key) Proof(method, rawURL, accessToken, nonce string) (string, error) {
	jti, err := randomID()
	if err != nil {
		return "", err
	}
	claims := map[string]interface{}{
		"jti": jti,
		"htm": strings.ToUpper(method),
		"htu": HTU(rawURL),
		"iat": time.Now().Unix(),
	}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		claims["ath"] = b64(sum[:])
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	return k.SignJWT(map[string]interface{}{"typ": "dpop+jwt", "jwk": k.PublicJWK()}, claims)
}

// ClientAssertion returns the JWT that authenticates a private_key_jwt
// agent at the token endpoint. audience is the issuer identifier, one
// string (never the token endpoint URL). The assertion lives 60 seconds
// and carries a single-use jti.
func (k *Key) ClientAssertion(clientID, audience, keyID string) (string, error) {
	jti, err := randomID()
	if err != nil {
		return "", err
	}
	now := time.Now().Unix()
	if keyID == "" {
		keyID = k.Thumbprint()
	}
	return k.SignJWT(
		map[string]interface{}{"typ": "client-authentication+jwt", "kid": keyID},
		map[string]interface{}{"iss": clientID, "sub": clientID, "aud": audience, "iat": now, "exp": now + 60, "jti": jti},
	)
}

// MarshalPEM returns the private key as PKCS#8 PEM. Callers write it to a
// file with Save and never print it.
func (k *Key) MarshalPEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k.priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParsePEM reads a P-256 private key from PKCS#8 or SEC 1 PEM.
func ParsePEM(data []byte) (*Key, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("the file holds no PEM block")
	}
	var priv *ecdsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		ec, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("the key is not an EC key")
		}
		priv = ec
	} else if ec, err2 := x509.ParseECPrivateKey(block.Bytes); err2 == nil {
		priv = ec
	} else {
		return nil, errors.New("the PEM block is not a PKCS#8 or SEC 1 private key")
	}
	if priv.Curve != elliptic.P256() {
		return nil, errors.New("the key is not on curve P-256")
	}
	return &Key{priv: priv}, nil
}

// Save writes the private key to path with mode 0600, in a directory of
// mode 0700. It refuses to replace an existing file unless replace is set.
func (k *Key) Save(path string, replace bool) error {
	data, err := k.MarshalPEM()
	if err != nil {
		return err
	}
	return WriteFileExclusive(path, data, replace)
}

// WriteFileExclusive writes a private file: the directory is created with
// mode 0700, and the file is created with its final mode 0600 as a
// temporary file in the same directory (exclusive create) and then renamed,
// so that it is never readable by others and never half written.
func WriteFileExclusive(path string, data []byte, replace bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("could not create %s: %w", dir, err)
	}
	if _, err := os.Lstat(path); err == nil && !replace {
		return fmt.Errorf("%s exists already; a stored file is never replaced without --replace", path)
	}
	suffix, err := randomID()
	if err != nil {
		return err
	}
	tmpPath := path + "." + suffix + ".tmp"
	tmp, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("could not write %s: %w", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("could not write %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		os.Remove(tmpPath)
		return err
	}
	return nil
}

// Load reads a key file written by Save. On a POSIX system it refuses a
// file that the group or others can read or write, or that another user
// owns: such a key must be treated as disclosed.
func Load(path string) (*Key, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if looseMode(info.Mode()) {
		return nil, fmt.Errorf("%s can be read or written by other accounts (mode %04o). Run 'chmod 600 %s', or enroll again if the key may have been copied", path, info.Mode().Perm(), path)
	}
	if ownedByAnotherUser(info) {
		return nil, fmt.Errorf("%s belongs to another user. Enroll again as the user that runs the agent", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePEM(data)
}
