package oidc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLogoutAndUserInfo(t *testing.T) {
	is, c, ck, cfg := setup(t)
	ctx := t.Context()
	is.SetClaims(is.base(ck.now()))
	token, err := c.Exchange(ctx, cfg, "good-code", testAuthRequest)
	if err != nil {
		t.Fatal(err)
	}
	token.Claims["sub"] = "wrong"
	is.SetUserinfo(map[string]any{"sub": "u1", "email": "user@example.test"})
	info, err := c.UserInfo(ctx, token)
	if err != nil || info["email"] != "user@example.test" {
		t.Fatalf("UserInfo = %v, %v", info, err)
	}
	is.SetUserinfo(map[string]any{"sub": "wrong"})
	if _, err := c.UserInfo(ctx, token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("UserInfo with wrong subject = %v", err)
	}
	var other Client
	if _, err := other.UserInfo(ctx, token); !errors.Is(err, ErrConfig) {
		t.Fatalf("foreign token = %v", err)
	}

	m := is.base(ck.now())
	delete(m, "nonce")
	delete(m, "sub")
	m["events"] = map[string]any{eventLogout: map[string]any{}}
	m["sid"], m["jti"] = "session", "logout"
	is.SetClaims(m)
	logout, err := c.VerifyLogout(ctx, cfg, is.sign(t))
	if err != nil || logout.SessionID != "session" || logout.TokenID != "logout" || logout.Expiry.IsZero() {
		t.Fatalf("VerifyLogout = %+v, %v", logout, err)
	}
	m["nonce"] = nil
	is.SetClaims(m)
	if _, err := c.VerifyLogout(ctx, cfg, is.sign(t)); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("logout with nonce = %v", err)
	}
	delete(m, "nonce")
	m["iat"] = nil
	is.SetClaims(m)
	if _, err := c.VerifyLogout(ctx, cfg, is.sign(t)); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("logout with invalid iat = %v", err)
	}
}

func TestTypedFailuresAndClaims(t *testing.T) {
	is, c, ck, cfg := setup(t)
	ctx := t.Context()
	now := ck.now()
	is.SetClaims(is.base(now))
	is.jwksStatus.Store(http.StatusServiceUnavailable)
	if _, err := c.VerifyIDToken(ctx, cfg, is.sign(t), "n1"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("JWKS outage = %v", err)
	}
	is.jwksStatus.Store(0)
	if _, err := c.Exchange(ctx, cfg, "refused", testAuthRequest); !errors.Is(err, ErrAuthorization) {
		t.Fatalf("code rejected = %v", err)
	}
	if _, err := c.AuthURL(ctx, cfg, AuthRequest{State: "state", Nonce: "nonce", Verifier: "short"}); !errors.Is(err, ErrConfig) {
		t.Fatalf("short verifier = %v", err)
	}
	cases := map[string]any{
		"azp": "other",
		"nbf": now.Add(cfg.ClockSkew + time.Second).Unix(),
		"iat": nil,
		"sub": "",
	}
	for key, value := range cases {
		m := is.base(now)
		m[key] = value
		is.SetClaims(m)
		if _, err := c.VerifyIDToken(ctx, cfg, is.sign(t), "n1"); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: %v", key, err)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type observedContext struct {
	context.Context
	waiting chan<- struct{}
}

func (ctx observedContext) Done() <-chan struct{} {
	close(ctx.waiting)
	return ctx.Context.Done()
}

func TestDiscoveryWaitCanBeCanceled(t *testing.T) {
	is, _, ck, cfg := setup(t)
	started, unblock := make(chan struct{}), make(chan struct{})
	c := New(Options{Now: ck.now, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		close(started)
		select {
		case <-unblock:
			return is.RoundTrip(r)
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})})
	result := make(chan error, 1)
	go func() {
		_, err := c.Discover(t.Context(), cfg)
		result <- err
	}()
	<-started
	waiter, cancel := context.WithCancel(t.Context())
	defer cancel()
	waiting := make(chan struct{})
	waitResult := make(chan error, 1)
	go func() {
		_, err := c.Discover(observedContext{Context: waiter, waiting: waiting}, cfg)
		waitResult <- err
	}()
	<-waiting
	cancel()
	err := <-waitResult
	close(unblock)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("waiter = %v", err)
	}
	if _, err := c.Discover(t.Context(), cfg); err != nil || is.discoveryCount.Load() != 1 {
		t.Fatalf("cached discovery = %v, requests %d", err, is.discoveryCount.Load())
	}
}

func TestDiscoveryLimits(t *testing.T) {
	is, _, ck, cfg := setup(t)
	ctx := t.Context()
	c := New(Options{Now: ck.now, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{testIssuerURL + "/other"}},
				Body:       http.NoBody,
			}, nil
		}
		t.Error("followed discovery redirect")
		return is.RoundTrip(r)
	})})
	if _, err := c.Discover(ctx, cfg); !errors.Is(err, ErrProviderResponse) {
		t.Fatalf("redirect = %v", err)
	}

	for _, size := range []int{DefaultMaxBody, DefaultMaxBody + 1} {
		reader := &boundedBody{rc: io.NopCloser(strings.NewReader(strings.Repeat(" ", size))), remaining: DefaultMaxBody}
		if _, err := io.ReadAll(reader); errors.Is(err, ErrProviderResponse) != (size > DefaultMaxBody) {
			t.Fatalf("reading %d bytes = %v", size, err)
		}
	}
	if got := cacheTTL("public, MAX-AGE=18446744073709551615", DefaultJWKSMinTTL, DefaultJWKSMaxTTL); got != DefaultJWKSMaxTTL {
		t.Fatalf("max-age = %v", got)
	}
}

func TestSignedUserInfo(t *testing.T) {
	is, _, ck, cfg := setup(t)
	var payload string
	c := New(Options{Now: ck.now, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/userinfo" {
			return is.RoundTrip(r)
		}
		if r.Header.Get("Authorization") != "Bearer at" {
			t.Error("missing access token")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/jwt"}},
			Body:       io.NopCloser(strings.NewReader(payload)),
		}, nil
	})})
	ctx := t.Context()
	is.SetClaims(is.base(ck.now()))
	tok, err := c.Exchange(ctx, cfg, "good-code", testAuthRequest)
	if err != nil {
		t.Fatal(err)
	}
	response := map[string]any{"sub": "u1", "iss": cfg.Issuer, "aud": []string{cfg.ClientID}, "uid": "directory-user"}
	is.SetClaims(response)
	payload = is.sign(t)
	if cl, err := c.UserInfo(ctx, tok); err != nil || cl["uid"] != "directory-user" {
		t.Fatalf("signed UserInfo = %v, %v", cl, err)
	}
	response["aud"] = "other"
	is.SetClaims(response)
	payload = is.sign(t)
	if _, err := c.UserInfo(ctx, tok); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("wrong signed audience = %v", err)
	}
	if is.JWKS.Load() != 1 {
		t.Fatalf("JWKS fetches = %d, want shared cached keys", is.JWKS.Load())
	}
}

func TestOptionalDiscoveryMetadata(t *testing.T) {
	_, _, ck, cfg := setup(t)
	revocationURL := testIssuerURL + "/revoke"
	c := New(Options{Now: ck.now, Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		body := fmt.Sprintf(`{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,
			"end_session_endpoint":%q,"revocation_endpoint":%q,"device_authorization_endpoint":%q,
			"code_challenge_methods_supported":["S256","plain"]}`,
			testIssuerURL, testIssuerURL+"/auth", testIssuerURL+"/token", testIssuerURL+"/jwks",
			testIssuerURL+"/endsession", revocationURL, testIssuerURL+"/device")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	got, err := c.Discover(t.Context(), cfg)
	if err != nil || got.EndSessionURL != testIssuerURL+"/endsession" ||
		got.RevocationURL != revocationURL || got.DeviceAuthorizationURL != testIssuerURL+"/device" ||
		!slices.Equal(got.CodeChallengeMethods, []string{"S256", "plain"}) {
		t.Fatalf("discovery = %+v, %v", got, err)
	}
	got.CodeChallengeMethods[0] = "changed"
	got, err = c.Discover(t.Context(), cfg)
	if err != nil || !slices.Equal(got.CodeChallengeMethods, []string{"S256", "plain"}) {
		t.Fatalf("cached discovery = %+v, %v", got, err)
	}
	revocationURL = "http://issuer.example/revoke"
	ck.add(DefaultDiscoveryTTL)
	ck.add(DefaultStaleGrace)
	if _, err := c.Discover(t.Context(), cfg); !errors.Is(err, ErrProviderResponse) {
		t.Fatalf("invalid optional endpoint = %v", err)
	}
}

func TestDiscoveryStaleGrace(t *testing.T) {
	is, _, ck, cfg := setup(t)
	const ttl, grace, gap = time.Minute, 5 * time.Minute, 2 * time.Minute
	var attempts int
	var fail bool
	c := New(Options{Now: ck.now, DiscoveryTTL: ttl, StaleGrace: grace, RefreshGap: gap,
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			attempts++
			if fail {
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
			}
			return is.RoundTrip(r)
		})})
	discover := func() error {
		_, err := c.Discover(t.Context(), cfg)
		return err
	}
	if err := discover(); err != nil {
		t.Fatal(err)
	}
	fail = true
	ck.add(ttl)
	if err := discover(); err != nil || attempts != 2 {
		t.Fatalf("first expired discovery = %v, attempts %d", err, attempts)
	}
	if err := discover(); err != nil || attempts != 2 {
		t.Fatalf("stale discovery during refresh gap = %v, attempts %d", err, attempts)
	}
	ck.add(grace - time.Nanosecond)
	if err := discover(); err != nil || attempts != 3 {
		t.Fatalf("end of stale discovery grace = %v, attempts %d", err, attempts)
	}
	ck.add(time.Nanosecond)
	if err := discover(); !errors.Is(err, ErrUnavailable) || attempts != 4 {
		t.Fatalf("discovery at stale cutoff = %v, attempts %d", err, attempts)
	}
	fail = false
	if err := discover(); err != nil || attempts != 5 {
		t.Fatalf("discovery recovery = %v, attempts %d", err, attempts)
	}
}

func TestJWKSStaleGrace(t *testing.T) {
	is, _, ck, cfg := setup(t)
	const ttl, grace, gap = time.Minute, 5 * time.Minute, 2 * time.Minute
	c := New(Options{Transport: is, Now: ck.now, JWKSMinTTL: ttl, StaleGrace: grace, RefreshGap: gap})
	ctx := t.Context()
	want := KeyStatus{Count: 1, Expires: ck.now().Add(ttl)}
	if got, err := c.Check(ctx, cfg); err != nil || got != want {
		t.Fatalf("initial key status = %+v, %v", got, err)
	}
	is.SetClaims(is.base(ck.now()))
	raw := is.sign(t)
	is.jwksStatus.Store(http.StatusServiceUnavailable)
	ck.add(ttl)
	if _, err := c.VerifyIDToken(ctx, cfg, raw, "n1"); err != nil {
		t.Fatalf("signature with stale keys = %v", err)
	}
	if got, err := c.Check(ctx, cfg); err != nil || got != want || is.JWKS.Load() != 2 {
		t.Fatalf("stale key status = %+v, %v, attempts %d", got, err, is.JWKS.Load())
	}
	ck.add(grace - time.Nanosecond)
	if got, err := c.Check(ctx, cfg); err != nil || got != want {
		t.Fatalf("end of stale key grace = %+v, %v", got, err)
	}
	ck.add(time.Nanosecond)
	if got, err := c.Check(ctx, cfg); !errors.Is(err, ErrUnavailable) || got != (KeyStatus{}) {
		t.Fatalf("key status at stale cutoff = %+v, %v", got, err)
	}
	is.jwksStatus.Store(0)
	want.Expires = ck.now().Add(ttl)
	if got, err := c.Check(ctx, cfg); err != nil || got != want {
		t.Fatalf("key status after recovery = %+v, %v", got, err)
	}
}

func TestExchangePreservesContextFailures(t *testing.T) {
	is, _, ck, cfg := setup(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	c := New(Options{Now: ck.now, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/token" {
			cancel()
			return &http.Response{StatusCode: http.StatusOK, Body: errorBody{r.Context().Err()}}, nil
		}
		return is.RoundTrip(r)
	})})
	if _, err := c.Exchange(ctx, cfg, "good-code", testAuthRequest); !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled exchange = %v", err)
	}
}

func TestExchangeHonorsMaxBody(t *testing.T) {
	is, _, ck, cfg := setup(t)
	is.SetClaims(is.base(ck.now()))
	body := fmt.Sprintf(`{"access_token":"at","token_type":"Bearer","id_token":%q,"padding":%q}`,
		is.sign(t), strings.Repeat("a", DefaultMaxBody))
	tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/token" {
			_ = r.Body.Close()
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
		return is.RoundTrip(r)
	})
	limited := New(Options{Now: ck.now, Transport: tr})
	if _, err := limited.Exchange(t.Context(), cfg, "good-code", testAuthRequest); !errors.Is(err, ErrProviderResponse) {
		t.Fatalf("exchange above default limit = %v", err)
	}
	c := New(Options{Now: ck.now, Transport: tr, MaxBody: int64(len(body))})
	if tok, err := c.Exchange(t.Context(), cfg, "good-code", testAuthRequest); err != nil || !tok.Expiry.IsZero() {
		t.Fatalf("exchange within configured limit = %+v, %v", tok, err)
	}
}

func TestExchangeClientAuthentication(t *testing.T) {
	is, _, ck, cfg := setup(t)
	is.SetClaims(is.base(ck.now()))
	for _, style := range []string{"public", "basic", "post"} {
		t.Run(style, func(t *testing.T) {
			cfg := cfg
			if style != "public" {
				cfg.ClientSecret = "secret +&"
			}
			cfg.ClientSecretPost = style == "post"
			body := url.Values{"access_token": {"at"}, "id_token": {is.sign(t)}, "expires_in": {"0"}}.Encode()
			c := New(Options{Now: ck.now, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/token" {
					return is.RoundTrip(r)
				}
				defer func() { _ = r.Body.Close() }()
				if err := r.ParseForm(); err != nil {
					return nil, err
				}
				if r.Method != http.MethodPost || r.PostForm.Get("grant_type") != "authorization_code" ||
					r.PostForm.Get("code") != "good-code" || r.PostForm.Get("redirect_uri") != cfg.RedirectURL ||
					r.PostForm.Get("code_verifier") != testVerifier {
					t.Errorf("wrong token request: %s %v", r.Method, r.PostForm)
				}
				user, pass, basic := r.BasicAuth()
				if style == "basic" {
					if !basic || user != url.QueryEscape(cfg.ClientID) || pass != url.QueryEscape(cfg.ClientSecret) ||
						r.PostForm.Has("client_id") || r.PostForm.Has("client_secret") {
						t.Error("wrong Basic authentication for confidential client")
					}
				} else if basic || r.PostForm.Get("client_id") != cfg.ClientID ||
					r.PostForm.Get("client_secret") != cfg.ClientSecret {
					t.Errorf("wrong form authentication for %s client", style)
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			})})
			if tok, err := c.Exchange(t.Context(), cfg, "good-code", testAuthRequest); err != nil || !tok.Expiry.Equal(ck.now()) {
				t.Fatalf("exchange = %+v, %v", tok, err)
			}
		})
	}
}

type errorBody struct{ err error }

func (b errorBody) Read(_ []byte) (int, error) { return 0, b.err }
func (errorBody) Close() error                 { return nil }
