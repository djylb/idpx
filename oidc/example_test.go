package oidc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/djylb/idpx/oidc"
)

// The authorization code flow against an in-process provider. The provider
// is a TLS test server, so the example needs no network. The client trusts
// its certificate through the injected transport, and a fixed clock keeps
// the token times stable.
func Example() {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var nonce string
	srv, err := exampleProvider(now, &nonce)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer srv.Close()
	ctx := context.Background()
	client := oidc.New(oidc.Options{Transport: srv.Client().Transport, Now: func() time.Time { return now }})
	cfg := oidc.Config{
		Issuer:      srv.URL,
		ClientID:    "web-client",
		RedirectURL: "https://app.example/callback",
		Scopes:      []string{"profile", claimEmail},
	}

	// Start: build the authorization URL and save the request.
	request := oidc.AuthRequest{
		State:    oidc.GenerateState(),
		Nonce:    oidc.GenerateNonce(),
		Verifier: oidc.GenerateVerifier(),
	}
	nonce = request.Nonce // the provider remembers the nonce of the redirect
	authorizationURL, err := client.AuthURL(ctx, cfg, request)
	if err != nil {
		fmt.Println(err)
		return
	}
	u, err := url.Parse(authorizationURL)
	if err != nil {
		fmt.Println(err)
		return
	}
	q := u.Query()
	fmt.Println(u.Path, q.Get("code_challenge_method"), q.Get("scope"))

	// Callback: exchange the code and read UserInfo.
	token, err := client.Exchange(ctx, cfg, "good-code", request)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(token.Claims["sub"])
	info, err := client.UserInfo(ctx, token)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(info[claimEmail])
	// Output:
	// /auth S256 openid profile email
	// user-1
	// user@example.com
}

func exampleProvider(now time.Time, nonce *string) (*httptest.Server, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate example signing key: %w", err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithHeader("kid", "k1"))
	if err != nil {
		return nil, fmt.Errorf("create example signer: %w", err)
	}

	var issuer string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": issuer, "authorization_endpoint": issuer + "/auth", "token_endpoint": issuer + "/token",
			"jwks_uri": issuer + "/jwks", "userinfo_endpoint": issuer + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"ES256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"},
		}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("code") != "good-code" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		claims, _ := json.Marshal(map[string]any{
			claimIssuer: issuer, "sub": "user-1", "aud": "web-client", claimNonce: *nonce,
			claimIssuedAt: now.Unix(), "exp": now.Add(time.Hour).Unix(),
		})
		sig, err := signer.Sign(claims)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		idToken, _ := sig.CompactSerialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "access", "token_type": "Bearer", "id_token": idToken, "expires_in": 600,
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": "user-1", claimEmail: "user@example.com"})
	})
	srv := httptest.NewTLSServer(mux)
	issuer = srv.URL
	return srv, nil
}
