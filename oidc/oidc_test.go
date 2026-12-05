package oidc

import (
	"encoding/base64"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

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

func setup(t *testing.T) (*issuer, *Client, *clock, Config) {
	t.Helper()
	x, err := oidctest.New(testIssuerURL)
	if err != nil {
		t.Fatal(err)
	}
	is := &issuer{Provider: x}
	ck := &clock{t: time.Unix(1_800_000_000, 0)}
	c := New(Options{Transport: is, Now: ck.now})
	cfg := Config{Issuer: testIssuerURL, ClientID: "test-client", Scopes: []string{"openid"}, ClockSkew: 60 * time.Second, RedirectURL: "https://client.example/callback"}
	return is, c, ck, cfg
}

func (is *issuer) base(now time.Time) map[string]any {
	return map[string]any{"iss": testIssuerURL, "aud": "test-client", "sub": "u1", "nonce": "n1",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "groups": []string{"g"}}
}

const testVerifier = "verifier-0123456789-0123456789-0123456789-abcd"

var testAuthRequest = AuthRequest{State: "st", Nonce: "n1", Verifier: testVerifier}

func TestExchangeAndVerify(t *testing.T) {
	is, c, ck, cfg := setup(t)
	ctx := t.Context()
	u, err := c.AuthURL(ctx, cfg, testAuthRequest)
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.Parse(u)
	if q.Query().Get("code_challenge_method") != "S256" || q.Query().Get("nonce") != "n1" || q.Query().Get("state") != "st" {
		t.Fatalf("auth url %s", u)
	}
	is.SetClaims(is.base(ck.now()))
	tok, err := c.Exchange(ctx, cfg, "good-code", testAuthRequest)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Claims["sub"] != "u1" || !tok.Expiry.Equal(ck.now().Add(10*time.Minute)) || is.Verifier() != testVerifier {
		t.Fatalf("claims %v expiry %v verifier %q", tok.Claims, tok.Expiry, is.Verifier())
	}
	if _, err := c.Exchange(ctx, cfg, "bad-code", testAuthRequest); err == nil || strings.Contains(err.Error(), ErrUnavailable.Error()) {
		t.Fatalf("refused code is not unavailability: %v", err)
	}
	if _, err := c.Exchange(ctx, cfg, "good-code", AuthRequest{State: "st", Nonce: "other", Verifier: testVerifier}); err == nil {
		t.Fatal("nonce mismatch accepted")
	}
}

func TestVerifyFailures(t *testing.T) {
	is, c, ck, cfg := setup(t)
	ctx := t.Context()
	now := ck.now()
	cases := map[string]func(m map[string]any){
		"iss":           func(m map[string]any) { m["iss"] = "https://evil" },
		"aud":           func(m map[string]any) { m["aud"] = "other" },
		"multi aud":     func(m map[string]any) { m["aud"] = []string{"test-client", "other"} },
		"multi aud azp": func(m map[string]any) { m["aud"] = []string{"test-client", "other"}; m["azp"] = "other" },
		"expired":       func(m map[string]any) { m["exp"] = now.Add(-2 * time.Minute).Unix() },
		"future iat":    func(m map[string]any) { m["iat"] = now.Add(5 * time.Minute).Unix() },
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
	m["aud"], m["azp"] = []string{"test-client", "other"}, "test-client"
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
	ck.add(DefaultRefreshGap)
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

func TestHTTPSOnly(t *testing.T) {
	_, c, _, cfg := setup(t)
	cfg.Issuer = "http://idp.example"
	if _, err := c.Discover(t.Context(), cfg); err == nil {
		t.Fatal("http issuer fetched")
	}
}

func stdB64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestGenerateAuthorizationValues(t *testing.T) {
	values := make(map[string]bool)
	for _, generate := range []func() string{GenerateState, GenerateNonce, GenerateVerifier} {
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
