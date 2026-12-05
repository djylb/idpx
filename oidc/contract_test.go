package oidc_test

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
	"testing/synctest"
	"time"

	"github.com/djylb/idpx/oidc"
)

func TestLogoutAndUserInfo(t *testing.T) {
	t.Parallel()
	is, c, ck, cfg := setup(t)
	ctx := t.Context()
	is.SetClaims(is.base(ck.now()))
	token, err := c.Exchange(ctx, cfg, "good-code", testAuthRequest())
	if err != nil {
		t.Fatal(err)
	}
	token.Claims[claimSubject] = "wrong"
	is.SetUserinfo(map[string]any{claimSubject: "u1", claimEmail: "user@example.test"})
	info, err := c.UserInfo(ctx, token)
	if err != nil || info[claimEmail] != "user@example.test" {
		t.Fatalf("UserInfo = %v, %v", info, err)
	}
	is.SetUserinfo(map[string]any{claimSubject: "wrong"})
	if _, err := c.UserInfo(ctx, token); !errors.Is(err, oidc.ErrInvalidToken) {
		t.Fatalf("UserInfo with wrong subject = %v", err)
	}
	var other oidc.Client
	if _, err := other.UserInfo(ctx, token); !errors.Is(err, oidc.ErrConfig) {
		t.Fatalf("foreign token = %v", err)
	}
}

func TestLogout(t *testing.T) {
	t.Parallel()
	is, c, ck, cfg := setup(t)
	ctx := t.Context()

	m := is.base(ck.now())
	delete(m, claimNonce)
	delete(m, claimSubject)
	m["events"] = map[string]any{oidc.TestEventLogout: map[string]any{}}
	m["sid"], m["jti"] = "session", "logout"
	is.SetClaims(m)
	logout, err := c.VerifyLogout(ctx, cfg, is.sign(t))
	if err != nil || logout.SessionID != "session" || logout.TokenID != "logout" || logout.Expiry.IsZero() {
		t.Fatalf("VerifyLogout = %+v, %v", logout, err)
	}
	m[claimNonce] = nil
	is.SetClaims(m)
	if _, err := c.VerifyLogout(ctx, cfg, is.sign(t)); !errors.Is(err, oidc.ErrInvalidToken) {
		t.Fatalf("logout with nonce = %v", err)
	}
	delete(m, claimNonce)
	m[claimIssuedAt] = nil
	is.SetClaims(m)
	if _, err := c.VerifyLogout(ctx, cfg, is.sign(t)); !errors.Is(err, oidc.ErrInvalidToken) {
		t.Fatalf("logout with invalid iat = %v", err)
	}
}

func TestTypedFailuresAndClaims(t *testing.T) {
	t.Parallel()
	is, c, ck, cfg := setup(t)
	ctx := t.Context()
	now := ck.now()
	is.SetClaims(is.base(now))
	is.SetJWKSStatus(http.StatusServiceUnavailable)
	if _, err := c.VerifyIDToken(ctx, cfg, is.sign(t), "n1"); !errors.Is(err, oidc.ErrUnavailable) {
		t.Fatalf("JWKS outage = %v", err)
	}
	is.SetJWKSStatus(0)
	if _, err := c.Exchange(ctx, cfg, "refused", testAuthRequest()); !errors.Is(err, oidc.ErrAuthorization) {
		t.Fatalf("code rejected = %v", err)
	}
	if _, err := c.AuthURL(ctx, cfg, oidc.AuthRequest{State: "state", Nonce: claimNonce, Verifier: "short"}); !errors.Is(err, oidc.ErrConfig) {
		t.Fatalf("short verifier = %v", err)
	}
	cases := map[string]any{
		"azp":         otherValue,
		"nbf":         now.Add(cfg.ClockSkew + time.Second).Unix(),
		claimIssuedAt: nil,
		claimSubject:  "",
	}
	for key, value := range cases {
		m := is.base(now)
		m[key] = value
		is.SetClaims(m)
		if _, err := c.VerifyIDToken(ctx, cfg, is.sign(t), "n1"); !errors.Is(err, oidc.ErrInvalidToken) {
			t.Errorf("%s: %v", key, err)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestDiscoveryWaitCanBeCanceled(t *testing.T) {
	t.Parallel()
	is, _, ck, cfg := setup(t)
	synctest.Test(t, func(t *testing.T) {
		started, unblock := make(chan struct{}), make(chan struct{})
		c := oidc.New(oidc.Options{Now: ck.now, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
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
		waitResult := make(chan error, 1)
		go func() {
			_, err := c.Discover(waiter, cfg)
			waitResult <- err
		}()
		synctest.Wait()
		cancel()
		err := <-waitResult
		close(unblock)
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		if !errors.Is(err, context.Canceled) || !errors.Is(err, oidc.ErrUnavailable) {
			t.Fatalf("waiter = %v", err)
		}
		if _, err := c.Discover(t.Context(), cfg); err != nil || is.DiscoveryRequests() != 1 {
			t.Fatalf("cached discovery = %v, requests %d", err, is.DiscoveryRequests())
		}
	})
}

func TestDiscoveryLimits(t *testing.T) {
	t.Parallel()
	is, _, ck, cfg := setup(t)
	ctx := t.Context()
	c := oidc.New(oidc.Options{Now: ck.now, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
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
	if _, err := c.Discover(ctx, cfg); !errors.Is(err, oidc.ErrProviderResponse) {
		t.Fatalf("redirect = %v", err)
	}

	for _, size := range []int{oidc.DefaultMaxBody, oidc.DefaultMaxBody + 1} {
		reader := oidc.NewTestBoundedBody(io.NopCloser(strings.NewReader(strings.Repeat(" ", size))), oidc.DefaultMaxBody)
		if _, err := io.ReadAll(reader); errors.Is(err, oidc.ErrProviderResponse) != (size > oidc.DefaultMaxBody) {
			t.Fatalf("reading %d bytes = %v", size, err)
		}
	}
	if got := oidc.CacheTTLForTest("public, MAX-AGE=18446744073709551615", oidc.DefaultJWKSMinTTL, oidc.DefaultJWKSMaxTTL); got != oidc.DefaultJWKSMaxTTL {
		t.Fatalf("max-age = %v", got)
	}
}

func TestSignedUserInfo(t *testing.T) {
	t.Parallel()
	is, _, ck, cfg := setup(t)
	var payload string
	c := oidc.New(oidc.Options{Now: ck.now, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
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
	tok, err := c.Exchange(ctx, cfg, "good-code", testAuthRequest())
	if err != nil {
		t.Fatal(err)
	}
	response := map[string]any{claimSubject: "u1", claimIssuer: cfg.Issuer, claimAudience: []string{cfg.ClientID}, "uid": "directory-user"}
	is.SetClaims(response)
	payload = is.sign(t)
	if cl, err := c.UserInfo(ctx, tok); err != nil || cl["uid"] != "directory-user" {
		t.Fatalf("signed UserInfo = %v, %v", cl, err)
	}
	response[claimAudience] = otherValue
	is.SetClaims(response)
	payload = is.sign(t)
	if _, err := c.UserInfo(ctx, tok); !errors.Is(err, oidc.ErrInvalidToken) {
		t.Fatalf("wrong signed audience = %v", err)
	}
	if is.JWKSRequests() != 1 {
		t.Fatalf("JWKS fetches = %d, want shared cached keys", is.JWKSRequests())
	}
}

func TestOptionalDiscoveryMetadata(t *testing.T) {
	t.Parallel()
	_, _, ck, cfg := setup(t)
	revocationURL := testIssuerURL + "/revoke"
	c := oidc.New(oidc.Options{Now: ck.now, Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		body := fmt.Sprintf(`{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,
			"end_session_endpoint":%q,"revocation_endpoint":%q,"device_authorization_endpoint":%q,
			"code_challenge_methods_supported":["S256","plain"]}`,
			testIssuerURL, testIssuerURL+"/auth", testIssuerURL+tokenPath, testIssuerURL+"/jwks",
			testIssuerURL+"/endsession", revocationURL, testIssuerURL+"/device")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	got, err := c.Discover(t.Context(), cfg)
	if err != nil || got.EndSessionURL != testIssuerURL+"/endsession" ||
		got.RevocationURL != revocationURL || got.DeviceAuthorizationURL != testIssuerURL+"/device" ||
		!slices.Equal(got.CodeChallengeMethods, []string{pkceS256, "plain"}) {
		t.Fatalf("discovery = %+v, %v", got, err)
	}
	got.CodeChallengeMethods[0] = "changed"
	got, err = c.Discover(t.Context(), cfg)
	if err != nil || !slices.Equal(got.CodeChallengeMethods, []string{pkceS256, "plain"}) {
		t.Fatalf("cached discovery = %+v, %v", got, err)
	}
	revocationURL = "http://issuer.example/revoke"
	ck.add(oidc.DefaultDiscoveryTTL)
	ck.add(oidc.DefaultStaleGrace)
	if _, err := c.Discover(t.Context(), cfg); !errors.Is(err, oidc.ErrProviderResponse) {
		t.Fatalf("invalid optional endpoint = %v", err)
	}
}

func TestDiscoveryStaleGrace(t *testing.T) {
	t.Parallel()
	is, _, ck, cfg := setup(t)
	const ttl, grace, gap = time.Minute, 5 * time.Minute, 2 * time.Minute
	var attempts int
	var fail bool
	c := oidc.New(oidc.Options{Now: ck.now, DiscoveryTTL: ttl, StaleGrace: grace, RefreshGap: gap,
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			attempts++
			if fail {
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
			}
			return is.RoundTrip(r)
		})})
	discover := func() error {
		_, err := c.Discover(t.Context(), cfg)
		if err != nil {
			return fmt.Errorf("discover: %w", err)
		}
		return nil
	}
	if err := discover(); err != nil {
		t.Fatal(err)
	}
	fail = true
	ck.add(ttl)
	assertDiscoveryAttempt(t, "first expired discovery", discover(), attempts, 2, nil)
	assertDiscoveryAttempt(t, "stale discovery during refresh gap", discover(), attempts, 2, nil)
	ck.add(grace - time.Nanosecond)
	assertDiscoveryAttempt(t, "end of stale discovery grace", discover(), attempts, 3, nil)
	ck.add(time.Nanosecond)
	assertDiscoveryAttempt(t, "discovery at stale cutoff", discover(), attempts, 4, oidc.ErrUnavailable)
	fail = false
	assertDiscoveryAttempt(t, "discovery recovery", discover(), attempts, 5, nil)
}

func TestJWKSStaleGrace(t *testing.T) {
	t.Parallel()
	is, _, ck, cfg := setup(t)
	const ttl, grace, gap = time.Minute, 5 * time.Minute, 2 * time.Minute
	c := oidc.New(oidc.Options{Transport: is, Now: ck.now, JWKSMinTTL: ttl, StaleGrace: grace, RefreshGap: gap})
	ctx := t.Context()
	want := oidc.KeyStatus{Count: 1, Expires: ck.now().Add(ttl)}
	assertKeyStatus(t, c, cfg, want, nil)
	is.SetClaims(is.base(ck.now()))
	raw := is.sign(t)
	is.SetJWKSStatus(http.StatusServiceUnavailable)
	ck.add(ttl)
	if _, err := c.VerifyIDToken(ctx, cfg, raw, "n1"); err != nil {
		t.Fatalf("signature with stale keys = %v", err)
	}
	if got, err := c.Check(ctx, cfg); err != nil || got != want || is.JWKSRequests() != 2 {
		t.Fatalf("stale key status = %+v, %v, attempts %d", got, err, is.JWKSRequests())
	}
	ck.add(grace - time.Nanosecond)
	assertKeyStatus(t, c, cfg, want, nil)
	ck.add(time.Nanosecond)
	assertKeyStatus(t, c, cfg, oidc.KeyStatus{}, oidc.ErrUnavailable)
	is.SetJWKSStatus(0)
	want.Expires = ck.now().Add(ttl)
	assertKeyStatus(t, c, cfg, want, nil)
}

func TestExchangePreservesContextFailures(t *testing.T) {
	t.Parallel()
	is, _, ck, cfg := setup(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	c := oidc.New(oidc.Options{Now: ck.now, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == tokenPath {
			cancel()
			return &http.Response{StatusCode: http.StatusOK, Body: errorBody{r.Context().Err()}}, nil
		}
		return is.RoundTrip(r)
	})})
	if _, err := c.Exchange(ctx, cfg, "good-code", testAuthRequest()); !errors.Is(err, oidc.ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled exchange = %v", err)
	}
}

func TestExchangeHonorsMaxBody(t *testing.T) {
	t.Parallel()
	is, _, ck, cfg := setup(t)
	is.SetClaims(is.base(ck.now()))
	body := fmt.Sprintf(`{"access_token":"at","token_type":"Bearer","id_token":%q,"padding":%q}`,
		is.sign(t), strings.Repeat("a", oidc.DefaultMaxBody))
	tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == tokenPath {
			_ = r.Body.Close()
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
		return is.RoundTrip(r)
	})
	limited := oidc.New(oidc.Options{Now: ck.now, Transport: tr})
	if _, err := limited.Exchange(t.Context(), cfg, "good-code", testAuthRequest()); !errors.Is(err, oidc.ErrProviderResponse) {
		t.Fatalf("exchange above default limit = %v", err)
	}
	c := oidc.New(oidc.Options{Now: ck.now, Transport: tr, MaxBody: int64(len(body))})
	if tok, err := c.Exchange(t.Context(), cfg, "good-code", testAuthRequest()); err != nil || !tok.Expiry.IsZero() {
		t.Fatalf("exchange within configured limit = %+v, %v", tok, err)
	}
}

func TestExchangeClientAuthentication(t *testing.T) {
	t.Parallel()
	is, _, ck, cfg := setup(t)
	is.SetClaims(is.base(ck.now()))
	for _, style := range []string{"public", "basic", "post"} {
		t.Run(style, func(t *testing.T) {
			t.Parallel()
			cfg := cfg
			if style != "public" {
				cfg.ClientSecret = "secret +&"
			}
			cfg.ClientSecretPost = style == "post"
			body := url.Values{"access_token": {"at"}, "id_token": {is.sign(t)}, "expires_in": {"0"}}.Encode()
			c := oidc.New(oidc.Options{Now: ck.now, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != tokenPath {
					return is.RoundTrip(r)
				}
				defer func() { _ = r.Body.Close() }()
				if err := r.ParseForm(); err != nil {
					return nil, fmt.Errorf("parse token request: %w", err)
				}
				assertTokenRequest(t, r, cfg, style)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			})})
			if tok, err := c.Exchange(t.Context(), cfg, "good-code", testAuthRequest()); err != nil || !tok.Expiry.Equal(ck.now()) {
				t.Fatalf("exchange = %+v, %v", tok, err)
			}
		})
	}
}

type errorBody struct{ err error }

func (b errorBody) Read(_ []byte) (int, error) { return 0, b.err }
func (errorBody) Close() error                 { return nil }

func assertDiscoveryAttempt(t *testing.T, stage string, err error, attempts, want int, wantErr error) {
	t.Helper()
	if !errors.Is(err, wantErr) || attempts != want {
		t.Fatalf("%s = %v, attempts %d", stage, err, attempts)
	}
}

func assertKeyStatus(t *testing.T, c *oidc.Client, cfg oidc.Config, want oidc.KeyStatus, wantErr error) {
	t.Helper()
	got, err := c.Check(t.Context(), cfg)
	if !errors.Is(err, wantErr) || got != want {
		t.Fatalf("key status = %+v, %v; want %+v, %v", got, err, want, wantErr)
	}
}

func assertTokenRequest(t *testing.T, r *http.Request, cfg oidc.Config, style string) {
	t.Helper()
	if r.Method != http.MethodPost || r.PostForm.Get("grant_type") != "authorization_code" ||
		r.PostForm.Get("code") != "good-code" || r.PostForm.Get("redirect_uri") != cfg.RedirectURL ||
		r.PostForm.Get("code_verifier") != testVerifier {
		t.Errorf("wrong token request: %s %v", r.Method, r.PostForm)
	}
	assertClientAuthentication(t, r, cfg, style)
}

func assertClientAuthentication(t *testing.T, r *http.Request, cfg oidc.Config, style string) {
	t.Helper()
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
}
