package cmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// The server key of an MCP server (lmsk_…) is the seed of an Ed25519 key
// pair. The MCP server never sends the key: it signs a short assertion for
// each request, and so does `lumo mcp check-tool`.
//
//	header  {"alg":"EdDSA","typ":"lumoauth-mcp-server+jwt","kid":"<kid>"}
//	claims  {"iss":"<server id>","sub":"<server id>","aud":"<issuer>","iat":…,"exp":…,"jti":"<random>"}
//
// kid is the first 16 hexadecimal characters of SHA-256 over the raw public
// key. The assertion lives 30 seconds, and LumoAuth accepts it once for a
// call that changes something.

const (
	mcpServerKeyPrefix   = "lmsk_"
	mcpServerAssertionTy = "lumoauth-mcp-server+jwt"
)

var errServerKeyForm = errors.New(envMcpServerKey + " is not a server key: it starts with lmsk_ and is shown once by 'lumo mcp servers key create'")

// parseMcpServerKey reads a server key into its private key.
func parseMcpServerKey(raw string) (ed25519.PrivateKey, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, mcpServerKeyPrefix) {
		return nil, errServerKeyForm
	}
	seed, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimPrefix(raw, mcpServerKeyPrefix), "="))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errServerKeyForm
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func mcpServerKeyID(key ed25519.PrivateKey) string {
	sum := sha256.Sum256(key.Public().(ed25519.PublicKey))
	return hex.EncodeToString(sum[:])[:16]
}

// mcpServerAssertion signs one assertion of the MCP server for the issuer.
func mcpServerAssertion(key ed25519.PrivateKey, serverID, issuer string, now time.Time) (string, error) {
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	header, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": mcpServerAssertionTy, "kid": mcpServerKeyID(key)})
	claims, _ := json.Marshal(map[string]interface{}{
		"iss": serverID, "sub": serverID, "aud": issuer,
		"iat": now.Unix(), "exp": now.Add(30 * time.Second).Unix(), "jti": hex.EncodeToString(jti),
	})
	signed := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	return signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(signed))), nil
}
