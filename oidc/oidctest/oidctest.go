// Package oidctest is an OpenID Connect provider double for tests of
// relying parties: discovery, a signing-key set, a token endpoint that
// returns an ID token built from the claims the test sets, and UserInfo.
//
// A Provider is either in-process (New: requests reach it through its
// RoundTrip method, so it needs no network and runs on every platform) or
// an httptest TLS server (NewTLS). It is a test double, not a conformant
// provider: it has no authorization endpoint UI and accepts one fixed
// authorization code.
package oidctest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"

	"github.com/go-jose/go-jose/v4"
)

// code is the authorization code the token endpoint accepts.
const code = "good-code"

// hmacSecret signs ID tokens in the HS256 mode of SetAlg.
const hmacSecret = "0123456789abcdef0123456789abcdef"

// Provider is the provider double. Each one signs with its own freshly
// generated RSA key, so a token from one provider fails verification
// against another. Its methods are safe for concurrent use.
type Provider struct {
	srv  *httptest.Server
	key  *rsa.PrivateKey
	mux  *http.ServeMux
	url  string
	kid  string
	alg  jose.SignatureAlgorithm
	post struct{ id, secret string }

	claims   map[string]any
	userinfo map[string]any
	verifier string

	mu         sync.Mutex
	jwksStatus int
	discovery  atomic.Int32
	jwks       atomic.Int32
}

// New returns an in-process provider with the given issuer identifier,
// which must have no path component.
// Route a client's requests to it by using the provider as its
// http.RoundTripper.
func New(issuer string) (*Provider, error) {
	p, err := newProvider()
	if err != nil {
		return nil, err
	}
	p.url = issuer
	return p, nil
}

// NewTLS starts a provider on a local TLS server; Close it when done. Its
// issuer is the server URL and its certificate is available from Certificate.
func NewTLS() (*Provider, error) {
	p, err := newProvider()
	if err != nil {
		return nil, err
	}
	p.srv = httptest.NewTLSServer(p.mux)
	p.url = p.srv.URL
	return p, nil
}

func newProvider() (*Provider, error) {
	key, err := rsa.GenerateKey(rand.Reader, fixtureRSAKeyBits)
	if err != nil {
		return nil, fmt.Errorf("generate fixture signing key: %w", err)
	}
	p := &Provider{key: key, kid: "k1", alg: jose.RS256, mux: http.NewServeMux()}
	p.mux.HandleFunc("/.well-known/openid-configuration", p.serveDiscovery)
	p.mux.HandleFunc("/jwks", p.serveJWKS)
	p.mux.HandleFunc("/token", p.serveToken)
	p.mux.HandleFunc("/userinfo", p.serveUserinfo)
	return p, nil
}

func (p *Provider) serveDiscovery(w http.ResponseWriter, _ *http.Request) {
	p.discovery.Add(1)
	u := p.url
	encodeResponse(w, map[string]any{
		"issuer": u, "authorization_endpoint": u + "/auth", "token_endpoint": u + "/token",
		"jwks_uri": u + "/jwks", "userinfo_endpoint": u + "/userinfo",
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (p *Provider) serveJWKS(w http.ResponseWriter, _ *http.Request) {
	p.jwks.Add(1)
	p.mu.Lock()
	kid, status := p.kid, p.jwksStatus
	p.mu.Unlock()
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	encodeResponse(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &p.key.PublicKey, KeyID: kid, Algorithm: "RS256", Use: "sig"},
	}})
}

func (p *Provider) serveToken(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	p.mu.Lock()
	p.verifier = r.Form.Get("code_verifier")
	postOK := p.post.id == "" || (r.Method == http.MethodPost && r.Header.Get("Authorization") == "" &&
		r.PostForm.Get("client_id") == p.post.id && r.PostForm.Get("client_secret") == p.post.secret)
	p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case !postOK:
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		return
	case r.Form.Get("code") != code:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	tok, err := p.Sign()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	encodeResponse(w, map[string]any{
		"access_token": "at", "token_type": "Bearer", "id_token": tok, "expires_in": fixtureTokenLifetimeSeconds,
	})
}

func (p *Provider) serveUserinfo(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	encodeResponse(w, p.userinfo)
}

// Close stops a TLS provider; it does nothing for an in-process one.
func (p *Provider) Close() {
	if p.srv != nil {
		p.srv.Close()
	}
}

// URL is the issuer identifier.
func (p *Provider) URL() string { return p.url }

// Handler serves the provider endpoints.
func (p *Provider) Handler() http.Handler { return p.mux }

// Certificate is the certificate of a TLS provider, for a client's root
// pool. It is nil for an in-process provider.
func (p *Provider) Certificate() *x509.Certificate {
	if p.srv == nil {
		return nil
	}
	return p.srv.Certificate()
}

// RoundTrip serves r in-process, whatever its host, so a Provider is an
// http.RoundTripper that stands in for the network.
func (p *Provider) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		defer func() { _ = r.Body.Close() }()
	}
	w := httptest.NewRecorder()
	p.mux.ServeHTTP(w, r)
	return w.Result(), nil
}

// Code is the authorization code the token endpoint accepts.
func (*Provider) Code() string { return code }

// SetClaims sets the claims of the next ID token. The provider keeps c: do
// not modify it afterwards.
func (p *Provider) SetClaims(c map[string]any) {
	p.mu.Lock()
	p.claims = c
	p.mu.Unlock()
}

// SetUserinfo sets the UserInfo response. The provider keeps c: do not
// modify it afterwards.
func (p *Provider) SetUserinfo(c map[string]any) {
	p.mu.Lock()
	p.userinfo = c
	p.mu.Unlock()
}

// SetKid sets the key id that the key set and the tokens carry.
func (p *Provider) SetKid(kid string) {
	p.mu.Lock()
	p.kid = kid
	p.mu.Unlock()
}

// SetAlg sets the signing algorithm of ID tokens: RS256 (the default) uses
// the published key; HS256 signs with a shared secret the key set does not
// publish, for tests that a client rejects it.
func (p *Provider) SetAlg(alg string) {
	p.mu.Lock()
	p.alg = jose.SignatureAlgorithm(alg)
	p.mu.Unlock()
}

// SetJWKSStatus makes the key set endpoint answer with the HTTP status
// instead of the keys. Zero restores the keys.
func (p *Provider) SetJWKSStatus(status int) {
	p.mu.Lock()
	p.jwksStatus = status
	p.mu.Unlock()
}

// RequireClientSecretPost makes the token endpoint demand the client
// credentials in the POST body, as client_secret_post does.
func (p *Provider) RequireClientSecretPost(id, secret string) {
	p.mu.Lock()
	p.post.id, p.post.secret = id, secret
	p.mu.Unlock()
}

// Verifier is the PKCE verifier of the last token request.
func (p *Provider) Verifier() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.verifier
}

// DiscoveryRequests is the number of discovery documents served.
func (p *Provider) DiscoveryRequests() int { return int(p.discovery.Load()) }

// JWKSRequests is the number of key set requests received.
func (p *Provider) JWKSRequests() int { return int(p.jwks.Load()) }

// Sign signs the current claims as an ID token.
func (p *Provider) Sign() (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var key any = p.key
	if p.alg == jose.HS256 {
		key = []byte(hmacSecret)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: p.alg, Key: key},
		(&jose.SignerOptions{}).WithHeader("kid", p.kid))
	if err != nil {
		return "", fmt.Errorf("create fixture signer: %w", err)
	}
	b, err := json.Marshal(p.claims)
	if err != nil {
		return "", fmt.Errorf("marshal fixture claims: %w", err)
	}
	o, err := s.Sign(b)
	if err != nil {
		return "", fmt.Errorf("sign fixture claims: %w", err)
	}
	compact, err := o.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("serialize fixture token: %w", err)
	}
	return compact, nil
}

const (
	fixtureRSAKeyBits           = 2048
	fixtureTokenLifetimeSeconds = 600
)

func encodeResponse(w http.ResponseWriter, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		return
	}
	_, _ = w.Write(append(data, '\n'))
}
