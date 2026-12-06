package github

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"time"
)

func (v *Verifier) signingKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := time.Now()
	if now.Before(v.expires) {
		if key := v.keys[kid]; key != nil {
			return key, nil
		}
	}
	if now.Before(v.nextRefresh) {
		if now.Before(v.expires) {
			return nil, ErrInvalidOIDCToken
		}
		return nil, ErrOIDCKeysUnavailable
	}
	// Unknown IDs can signal rotation, but must not trigger unbounded fetches.
	v.nextRefresh = now.Add(30 * time.Second)
	keys, err := v.fetchSigningKeys(ctx)
	if err != nil {
		return nil, err
	}
	v.keys, v.expires = keys, time.Now().Add(5*time.Minute)
	if key := keys[kid]; key != nil {
		return key, nil
	}
	return nil, ErrInvalidOIDCToken
}

type oidcJWK struct {
	KID       string `json:"kid"`
	Type      string `json:"kty"`
	Use       string `json:"use"`
	Algorithm string `json:"alg"`
	Modulus   string `json:"n"`
	Exponent  string `json:"e"`
}

func (v *Verifier) fetchSigningKeys(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, OIDCIssuer+"/.well-known/jwks", nil)
	if err != nil {
		return nil, ErrOIDCKeysUnavailable
	}
	request.Header.Set("Accept", "application/json")
	response, err := v.http.Do(request)
	if err != nil {
		return nil, ErrOIDCKeysUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, ErrOIDCKeysUnavailable
	}
	const maxKeyDocument = 128 << 10
	body, err := io.ReadAll(io.LimitReader(response.Body, maxKeyDocument+1))
	if err != nil || len(body) > maxKeyDocument {
		return nil, ErrOIDCKeysUnavailable
	}
	var set struct {
		Keys []oidcJWK `json:"keys"`
	}
	if json.Unmarshal(body, &set) != nil || len(set.Keys) > 32 {
		return nil, ErrOIDCKeysUnavailable
	}
	keys := make(map[string]*rsa.PublicKey)
	for _, jwk := range set.Keys {
		key := jwk.publicKey()
		if key == nil {
			continue
		}
		if keys[jwk.KID] != nil {
			return nil, ErrOIDCKeysUnavailable
		}
		keys[jwk.KID] = key
	}
	if len(keys) == 0 {
		return nil, ErrOIDCKeysUnavailable
	}
	return keys, nil
}

func (j oidcJWK) publicKey() *rsa.PublicKey {
	if len(j.KID) == 0 || len(j.KID) > 256 || j.Type != "RSA" ||
		(j.Use != "" && j.Use != "sig") || (j.Algorithm != "" && j.Algorithm != "RS256") {
		return nil
	}
	rawN, errN := base64.RawURLEncoding.Strict().DecodeString(j.Modulus)
	rawE, errE := base64.RawURLEncoding.Strict().DecodeString(j.Exponent)
	if errN != nil || errE != nil || len(rawN) < 256 || len(rawN) > 512 || len(rawE) == 0 || len(rawE) > 4 {
		return nil
	}
	n := new(big.Int).SetBytes(rawN)
	e := new(big.Int).SetBytes(rawE).Int64()
	if n.BitLen() < 2048 || n.Bit(0) == 0 || e < 3 || e > 1<<31-1 || e%2 == 0 {
		return nil
	}
	return &rsa.PublicKey{N: n, E: int(e)}
}
