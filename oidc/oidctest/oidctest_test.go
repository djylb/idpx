//go:build !js && !wasip1

package oidctest_test

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"testing"
	"time"

	"github.com/djylb/idpx/oidc"
	"github.com/djylb/idpx/oidc/oidctest"
)

func TestTLSProviderServesAClient(t *testing.T) {
	t.Parallel()
	p, err := oidctest.NewTLS()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	roots := x509.NewCertPool()
	roots.AddCert(p.Certificate())
	client := oidc.New(oidc.Options{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}})
	cfg := oidc.Config{Issuer: p.URL(), ClientID: clientID, RedirectURL: "https://app.example/cb",
		Scopes: []string{"openid"}, ClockSkew: time.Minute}
	now := time.Now()
	p.SetClaims(map[string]any{"iss": p.URL(), "aud": clientID, "sub": "u1", "nonce": "n",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()})
	req := oidc.AuthRequest{State: "s", Nonce: "n", Verifier: "0123456789012345678901234567890123456789012"}
	tok, err := client.Exchange(t.Context(), cfg, p.Code(), req)
	if err != nil || tok.Claims["sub"] != "u1" || p.Verifier() != req.Verifier {
		t.Fatalf("exchange = %+v, %v, verifier %q", tok, err, p.Verifier())
	}
	if p.DiscoveryRequests() != 1 || p.JWKSRequests() != 1 {
		t.Fatalf("requests: discovery %d, jwks %d", p.DiscoveryRequests(), p.JWKSRequests())
	}
}

func TestClientSecretPost(t *testing.T) {
	t.Parallel()
	p, err := oidctest.New("https://issuer.example")
	if err != nil {
		t.Fatal(err)
	}
	if p.Certificate() != nil {
		t.Fatal("in-process provider has a certificate")
	}
	p.RequireClientSecretPost(clientID, "secret")
	post := func(form string) int {
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://issuer.example/token", nil)
		r.PostForm = map[string][]string{"code": {p.Code()}}
		if form != "" {
			r.PostForm["client_id"], r.PostForm["client_secret"] = []string{clientID}, []string{form}
		}
		r.Form = r.PostForm
		resp, err := p.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := post(""); got != http.StatusUnauthorized {
		t.Fatalf("missing credentials: %d", got)
	}
	if got := post("secret"); got != http.StatusOK {
		t.Fatalf("credentials in body: %d", got)
	}
}

const (
	clientID = "web"
)
