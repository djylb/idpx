package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"

	"github.com/go-jose/go-jose/v4"
)

// testProvider handles requests in-process, including on targets without TCP.
type testProvider struct {
	mux      *http.ServeMux
	key      *rsa.PrivateKey
	claims   map[string]any
	userinfo map[string]any
	kid      string
	alg      jose.SignatureAlgorithm
	code     string
	verifier string

	mu             sync.Mutex
	jwksStatus     atomic.Int32
	discoveryCount atomic.Int32
	JWKS           atomic.Int32
}

var testSigningKey = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
})

func newTestProvider() (*testProvider, error) {
	k, err := testSigningKey()
	if err != nil {
		return nil, err
	}
	is := &testProvider{key: k, kid: "k1", alg: jose.RS256, code: "good-code"}
	mux := http.NewServeMux()
	is.mux = mux
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		is.discoveryCount.Add(1)
		u := testIssuerURL
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": u, "authorization_endpoint": u + "/auth", "token_endpoint": u + "/token",
			"jwks_uri": u + "/jwks", "userinfo_endpoint": u + "/userinfo", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		is.JWKS.Add(1)
		if status := is.jwksStatus.Load(); status != 0 {
			w.WriteHeader(int(status))
			return
		}
		is.mu.Lock()
		kid := is.kid
		is.mu.Unlock()
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: kid, Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		is.mu.Lock()
		is.verifier = r.Form.Get("code_verifier")
		ok := r.Form.Get("code") == is.code
		is.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		tok, err := is.Sign()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": tok, "expires_in": 600})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		is.mu.Lock()
		defer is.mu.Unlock()
		_ = json.NewEncoder(w).Encode(is.userinfo)
	})
	return is, nil
}

const testIssuerURL = "https://issuer.example"

func (is *testProvider) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		defer func() { _ = r.Body.Close() }()
	}
	w := httptest.NewRecorder()
	is.mux.ServeHTTP(w, r)
	return w.Result(), nil
}

// SetClaims sets the claims of the next ID token.
func (is *testProvider) SetClaims(c map[string]any) {
	is.mu.Lock()
	is.claims = c
	is.mu.Unlock()
}

// SetKid sets the key id the JWKS and the tokens carry.
func (is *testProvider) SetKid(kid string) {
	is.mu.Lock()
	is.kid = kid
	is.mu.Unlock()
}

// SetAlg sets the signing algorithm (HS256 signs with a shared secret).
func (is *testProvider) SetAlg(a string) {
	is.mu.Lock()
	is.alg = jose.SignatureAlgorithm(a)
	is.mu.Unlock()
}

// SetUserinfo sets the userinfo response.
func (is *testProvider) SetUserinfo(c map[string]any) {
	is.mu.Lock()
	is.userinfo = c
	is.mu.Unlock()
}

// Verifier is the PKCE verifier of the last token request.
func (is *testProvider) Verifier() string {
	is.mu.Lock()
	defer is.mu.Unlock()
	return is.verifier
}

// Sign signs the current claims.
func (is *testProvider) Sign() (string, error) {
	is.mu.Lock()
	defer is.mu.Unlock()
	var key any = is.key
	if is.alg == jose.HS256 {
		key = []byte("0123456789abcdef0123456789abcdef")
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: is.alg, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", is.kid))
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(is.claims)
	if err != nil {
		return "", err
	}
	o, err := s.Sign(b)
	if err != nil {
		return "", err
	}
	return o.CompactSerialize()
}
