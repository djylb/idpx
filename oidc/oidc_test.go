package oidc_test

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/djylb/idpx/oidc"
	"github.com/djylb/idpx/oidc/oidctest"
)

type clock struct {
	t  time.Time
	mu sync.Mutex
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// testIssuerURL is the issuer identifier of the in-process provider.
const testIssuerURL = "https://issuer.example"

type issuer struct{ *oidctest.Provider }

func (is *issuer) sign(t *testing.T) string {
	t.Helper()
	s, err := is.Sign()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func setup(t *testing.T) (*issuer, *oidc.Client, *clock, oidc.Config) {
	t.Helper()
	x, err := oidctest.New(testIssuerURL)
	if err != nil {
		t.Fatal(err)
	}
	is := &issuer{Provider: x}
	ck := &clock{t: time.Unix(1_800_000_000, 0)}
	c := oidc.New(oidc.Options{Transport: is, Now: ck.now})
	cfg := oidc.Config{Issuer: testIssuerURL, ClientID: testClient, Scopes: []string{"openid"}, ClockSkew: 60 * time.Second, RedirectURL: "https://client.example/callback"}
	return is, c, ck, cfg
}

func (is *issuer) base(now time.Time) map[string]any {
	return map[string]any{claimIssuer: testIssuerURL, claimAudience: testClient, claimSubject: "u1", claimNonce: "n1",
		claimIssuedAt: now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "groups": []string{"g"}}
}

const testVerifier = "verifier-0123456789-0123456789-0123456789-abcd"

func testAuthRequest() oidc.AuthRequest {
	return oidc.AuthRequest{State: "st", Nonce: "n1", Verifier: testVerifier}
}

func TestExchangeAndVerify(t *testing.T) {
	t.Parallel()
	is, c, ck, cfg := setup(t)
	ctx := t.Context()
	assertAuthorizationURL(t, c, cfg)
	is.SetClaims(is.base(ck.now()))
	tok, err := c.Exchange(ctx, cfg, "good-code", testAuthRequest())
	if err != nil {
		t.Fatal(err)
	}
	if tok.Claims[claimSubject] != "u1" || !tok.Expiry.Equal(ck.now().Add(10*time.Minute)) || is.Verifier() != testVerifier {
		t.Fatalf("claims %v expiry %v verifier %q", tok.Claims, tok.Expiry, is.Verifier())
	}
	if _, err := c.Exchange(ctx, cfg, "bad-code", testAuthRequest()); err == nil || strings.Contains(err.Error(), oidc.ErrUnavailable.Error()) {
		t.Fatalf("refused code is not unavailability: %v", err)
	}
	if _, err := c.Exchange(ctx, cfg, "good-code", oidc.AuthRequest{State: "st", Nonce: otherValue, Verifier: testVerifier}); err == nil {
		t.Fatal("nonce mismatch accepted")
	}
}

func TestVerifyFailures(t *testing.T) {
	t.Parallel()
	is, c, ck, cfg := setup(t)
	ctx := t.Context()
	now := ck.now()
	cases := map[string]func(m map[string]any){
		claimIssuer:     func(m map[string]any) { m[claimIssuer] = "https://evil" },
		claimAudience:   func(m map[string]any) { m[claimAudience] = otherValue },
		"multi aud":     func(m map[string]any) { m[claimAudience] = []string{testClient, otherValue} },
		"multi aud azp": func(m map[string]any) { m[claimAudience] = []string{testClient, otherValue}; m["azp"] = otherValue },
		"expired":       func(m map[string]any) { m["exp"] = now.Add(-2 * time.Minute).Unix() },
		"future iat":    func(m map[string]any) { m[claimIssuedAt] = now.Add(5 * time.Minute).Unix() },
	}
	for name, mut := range cases {
		m := is.base(now)
		mut(m)
		is.SetClaims(m)
		if _, err := c.VerifyIDToken(ctx, cfg, is.sign(t), "n1"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// within the skew: accepted
	m := is.base(now)
	m["exp"] = now.Add(-30 * time.Second).Unix()
	is.SetClaims(m)
	if _, err := c.VerifyIDToken(ctx, cfg, is.sign(t), "n1"); err != nil {
		t.Fatalf("within skew: %v", err)
	}
	// several audiences with azp = client: accepted
	m = is.base(now)
	m[claimAudience], m["azp"] = []string{testClient, otherValue}, testClient
	is.SetClaims(m)
	if _, err := c.VerifyIDToken(ctx, cfg, is.sign(t), "n1"); err != nil {
		t.Fatalf("azp: %v", err)
	}
	// acr
	cfg.ACR = []string{"mfa"}
	is.SetClaims(is.base(now))
	if _, err := c.VerifyIDToken(ctx, cfg, is.sign(t), "n1"); err == nil {
		t.Fatal("acr missing accepted")
	}
	cfg.ACR = nil
	// HS256 and none are refused
	is.SetAlg("HS256")
	is.SetClaims(is.base(now))
	if _, err := c.VerifyIDToken(ctx, cfg, is.sign(t), "n1"); err == nil {
		t.Fatal("HS256 accepted")
	}
	is.SetAlg("RS256")
	hdr := `{"alg":"none"}`
	parts := strings.Split(is.sign(t), ".")
	none := b64(hdr) + "." + parts[1] + "."
	if _, err := c.VerifyIDToken(ctx, cfg, none, "n1"); err == nil {
		t.Fatal("alg none accepted")
	}
}

func b64(s string) string {
	return strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(stdB64(s)), "=")
}

// An unknown kid refetches the JWKS at most once per RefreshGap.
func TestUnknownKidRateLimited(t *testing.T) {
	t.Parallel()
	is, c, ck, cfg := setup(t)
	ctx := t.Context()
	is.SetClaims(is.base(ck.now()))
	if _, err := c.VerifyIDToken(ctx, cfg, is.sign(t), "n1"); err != nil {
		t.Fatal(err)
	}
	n := is.JWKSRequests()
	is.SetKid("k2") // the IdP rotated: tokens carry k2, the cache holds k1
	tok := is.sign(t)
	if _, err := c.VerifyIDToken(ctx, cfg, tok, "n1"); err == nil {
		t.Fatal("a fetch within the gap: the cache is still k1") // forced refresh refused within the gap
	}
	if is.JWKSRequests() != n {
		t.Fatalf("refetched within the gap: %d → %d", n, is.JWKSRequests())
	}
	ck.add(oidc.DefaultRefreshGap)
	if _, err := c.VerifyIDToken(ctx, cfg, tok, "n1"); err != nil {
		t.Fatalf("after the gap the rotated key is fetched: %v", err)
	}
	if is.JWKSRequests() != n+1 {
		t.Fatalf("fetches %d", is.JWKSRequests()-n)
	}
	for range 5 { // forged kids: no more fetches within the gap
		is.SetKid("forged")
		_, _ = c.VerifyIDToken(ctx, cfg, is.sign(t), "n1")
	}
	if is.JWKSRequests() != n+1 {
		t.Fatal("forged kids hammer the JWKS")
	}
}

func TestIssuerScheme(t *testing.T) {
	t.Parallel()
	const secure, plain = "https://idp.example", "http://idp.example"
	for _, row := range []struct {
		issuer, endpoint string
		want             error
	}{
		{secure, secure, nil},
		{plain, plain, nil},
		{plain, secure, nil},
		{secure, plain, oidc.ErrProviderResponse},
		{"ftp://idp.example", secure, oidc.ErrConfig},
	} {
		c := oidc.New(oidc.Options{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			body := fmt.Sprintf(`{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q}`,
				row.issuer, secure+"/auth", row.endpoint+"/token", secure+"/jwks")
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
		if _, err := c.Discover(t.Context(), oidc.Config{Issuer: row.issuer, ClientID: testClient}); !errors.Is(err, row.want) {
			t.Errorf("issuer %s, endpoint %s: %v", row.issuer, row.endpoint, err)
		}
	}
}

func stdB64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestGenerateAuthorizationValues(t *testing.T) {
	t.Parallel()
	values := make(map[string]bool)
	for _, generate := range []func() string{oidc.GenerateState, oidc.GenerateNonce, oidc.GenerateVerifier} {
		for range 2 {
			value := generate()
			raw, err := base64.RawURLEncoding.DecodeString(value)
			if err != nil || len(raw) < 32 || values[value] {
				t.Fatalf("invalid or repeated authorization value, length %d, error %v", len(raw), err)
			}
			values[value] = true
		}
	}
}

const (
	claimSubject  = "sub"
	claimAudience = "aud"
	otherValue    = "other"
	pkceS256      = "S256"
	tokenPath     = "/token"
	testClient    = "test-client"
)

const (
	claimEmail    = "email"
	claimNonce    = "nonce"
	claimIssuedAt = "iat"
	claimIssuer   = "iss"
)

func assertAuthorizationURL(t *testing.T, c *oidc.Client, cfg oidc.Config) {
	t.Helper()
	ctx := t.Context()
	u, err := c.AuthURL(ctx, cfg, testAuthRequest())
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.Parse(u)
	if q.Query().Get("code_challenge_method") != pkceS256 || q.Query().Get(claimNonce) != "n1" || q.Query().Get("state") != "st" {
		t.Fatalf("auth url %s", u)
	}
}
