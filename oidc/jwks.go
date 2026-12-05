package oidc

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type keySnapshot struct {
	expires time.Time
	keys    []jose.JSONWebKey
}

// The gate serializes refreshes and lets canceled waiters leave independently.
type keySet struct {
	gate        chan struct{}
	hc          *http.Client
	options     *Options
	url         string
	lastAttempt time.Time
	retryAt     time.Time
	current     keySnapshot
}

func newKeySet(endpoint string, hc *http.Client, options *Options) *keySet {
	return &keySet{url: endpoint, hc: hc, options: options, gate: make(chan struct{}, 1)}
}

func signingAlgs() []string {
	return []string{"RS256", "RS384", "RS512", "PS256", "ES256", "ES384", "EdDSA"}
}

func (k *keySet) verifySignature(ctx context.Context, jwt string) ([]byte, error) {
	list := signingAlgs()
	algs := make([]jose.SignatureAlgorithm, len(list))
	for i, alg := range list {
		algs[i] = jose.SignatureAlgorithm(alg)
	}
	jws, err := jose.ParseSignedCompact(jwt, algs)
	if err != nil || len(jws.Signatures) != 1 {
		return nil, fmt.Errorf("%w: malformed compact signed token", ErrInvalidToken)
	}

	set, err := k.fetch(ctx, false)
	if err != nil {
		return nil, err
	}
	if payload, ok := verifyWithKeys(jws, set.keys); ok {
		return payload, nil
	}
	set, err = k.fetch(ctx, true)
	if err != nil {
		return nil, err
	}
	if payload, ok := verifyWithKeys(jws, set.keys); ok {
		return payload, nil
	}
	return nil, fmt.Errorf("%w: signature does not verify", ErrInvalidToken)
}

func verifyWithKeys(jws *jose.JSONWebSignature, keys []jose.JSONWebKey) ([]byte, bool) {
	h := jws.Signatures[0].Header
	for _, key := range keys {
		if (h.KeyID != "" && h.KeyID != key.KeyID) || (key.Algorithm != "" && key.Algorithm != h.Algorithm) {
			continue
		}
		if payload, err := jws.Verify(key.Key); err == nil {
			return payload, true
		}
	}
	return nil, false
}

func (k *keySet) fetch(ctx context.Context, force bool) (keySnapshot, error) {
	select {
	case k.gate <- struct{}{}:
		defer func() { <-k.gate }()
	case <-ctx.Done():
		return keySnapshot{}, unavailable(ctx.Err())
	}
	if err := ctx.Err(); err != nil {
		return keySnapshot{}, unavailable(err)
	}
	now := k.options.Now()
	current := k.current
	staleUntil := current.expires.Add(k.options.StaleGrace)
	if k.usable(now, staleUntil, force) {
		return current, nil
	}

	next, err := k.load(ctx)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return keySnapshot{}, unavailable(ctxErr)
	}
	now = k.options.Now()
	k.lastAttempt = now
	if err == nil {
		k.current, k.retryAt = next, time.Time{}
		return next, nil
	}
	if len(current.keys) != 0 && now.Before(staleUntil) {
		k.retryAt = now.Add(k.options.RefreshGap)
		return current, nil
	}
	return keySnapshot{}, err
}

func (k *keySet) load(ctx context.Context) (keySnapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return keySnapshot{}, fmt.Errorf("%w: JWKS request: %w", ErrProviderResponse, err)
	}
	body, header, err := readOKResponse(k.hc, req)
	if err != nil {
		return keySnapshot{}, err
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(body, &set); err != nil {
		return keySnapshot{}, fmt.Errorf("%w: JWKS: %w", ErrProviderResponse, err)
	}
	keys := set.Keys[:0]
	for _, key := range set.Keys {
		if (key.Use == "" || key.Use == "sig") && key.IsPublic() && key.Valid() {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return keySnapshot{}, fmt.Errorf("%w: JWKS has no public signing key", ErrProviderResponse)
	}
	ttl := cacheTTL(header.Get("Cache-Control"), k.options.JWKSMinTTL, k.options.JWKSMaxTTL)
	return keySnapshot{keys: keys, expires: k.options.Now().Add(ttl)}, nil
}

func cacheTTL(cc string, low, high time.Duration) time.Duration {
	for directive := range strings.SplitSeq(cc, ",") {
		key, raw, ok := strings.Cut(strings.TrimSpace(directive), "=")
		if !ok || !strings.EqualFold(key, "max-age") {
			continue
		}
		if n, err := strconv.ParseUint(strings.Trim(raw, `"`), 10, 64); err == nil {
			if n > uint64(math.MaxInt64/time.Second) {
				return high
			}
			return min(max(time.Duration(n)*time.Second, low), high)
		}
	}
	return low
}

func (k *keySet) usable(now, staleUntil time.Time, force bool) bool {
	if len(k.current.keys) == 0 {
		return false
	}
	return (now.Before(k.current.expires) && (!force || now.Before(k.lastAttempt.Add(k.options.RefreshGap)))) ||
		(now.Before(k.retryAt) && now.Before(staleUntil))
}
