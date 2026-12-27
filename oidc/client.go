// Package oidc implements OpenID Connect discovery, authorization code flow
// with PKCE, token verification, UserInfo and back-channel logout.
//
// The issuer and every endpoint must use HTTPS, and redirects are not followed.
// Tokens may be signed with RS256, RS384, RS512, PS256, ES256, ES384 or EdDSA.
// Numbers in claims are json.Number values.
//
// Discovery documents and keys are cached for each issuer. When a refresh fails,
// the last good copy stays in use for Options.StaleGrace after its expiry, so a
// short outage of the provider does not stop logins.
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Defaults for one client. A zero Options field selects its default.
const (
	DefaultTimeout      = 10 * time.Second
	DefaultMaxBody      = 1 << 20
	DefaultDiscoveryTTL = time.Hour
	DefaultJWKSMinTTL   = 10 * time.Minute
	DefaultJWKSMaxTTL   = 24 * time.Hour
	DefaultRefreshGap   = time.Minute
	DefaultStaleGrace   = 15 * time.Minute
)

var (
	// ErrConfig indicates missing or invalid inputs.
	ErrConfig = errors.New("oidc: invalid configuration or arguments")
	// ErrUnavailable indicates a network or temporary HTTP failure.
	ErrUnavailable = errors.New("oidc: identity provider unavailable")
	// ErrProviderResponse indicates an invalid discovery, key set or endpoint response.
	ErrProviderResponse = errors.New("oidc: invalid provider response")
	// ErrAuthorization indicates that the provider rejected the OAuth request.
	ErrAuthorization = errors.New("oidc: authorization rejected")
	// ErrInvalidToken indicates invalid token claims or a failed signature check.
	ErrInvalidToken = errors.New("oidc: invalid token")
)

// Config describes an issuer and one registered relying party. Issuer and
// ClientID are required for token operations. Discover and Check only need
// Issuer. Authorization code flow also requires the registered RedirectURL.
// An http Issuer permits http endpoints; an https Issuer requires https ones.
// Do not mutate Scopes or ACR while requests using them are in progress.
type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	// ClientSecretPost uses client_secret_post instead of the default
	// client_secret_basic when a client secret is configured.
	ClientSecretPost bool
	RedirectURL      string
	// Scopes supplements the always-requested openid scope.
	Scopes []string
	// ACR restricts accepted authentication context class references when set.
	ACR []string
	// ClockSkew permits symmetric leeway for exp, iat and nbf. Zero means no leeway.
	ClockSkew time.Duration
}

// Options customizes a Client. The transport and clock must support concurrent
// calls; the caller owns the transport and any cleanup it needs.
type Options struct {
	// Transport defaults to http.DefaultTransport. An injected transport can
	// enforce connection policies and select roots, proxies and dialers.
	Transport http.RoundTripper
	// Now controls cache freshness, claim validation and access-token expiry.
	// Nil uses the system clock.
	Now func() time.Time

	Timeout      time.Duration // Bounds each HTTP request, including its body.
	MaxBody      int64         // Maximum response bytes.
	DiscoveryTTL time.Duration // Fresh lifetime of discovery metadata.
	JWKSMinTTL   time.Duration // Minimum key-set lifetime.
	JWKSMaxTTL   time.Duration // Maximum key-set lifetime.
	RefreshGap   time.Duration // Minimum gap between early or repeated failed refresh attempts.
	StaleGrace   time.Duration // Maximum additional lifetime after a failed refresh.
}

// Client caches discovery and signing keys per issuer. Its zero value
// is ready to use. It is safe for concurrent use and must not be copied
// after first use. It starts no background workers.
type Client struct {
	init    sync.Once
	mu      sync.Mutex
	options Options
	hc      *http.Client
	cache   map[string]*discoveryCache
	initErr error
}

// New returns a client with the given options. Operations return ErrConfig
// if a limit is negative or the effective JWKS minimum exceeds its maximum.
func New(options Options) *Client {
	return &Client{options: options}
}

func (c *Client) initialize() error {
	c.init.Do(func() {
		o := &c.options
		if o.Transport == nil {
			o.Transport = http.DefaultTransport
		}
		if o.Now == nil {
			o.Now = time.Now
		}
		for _, d := range []struct {
			value *time.Duration
			def   time.Duration
		}{
			{value: &o.Timeout, def: DefaultTimeout},
			{value: &o.DiscoveryTTL, def: DefaultDiscoveryTTL},
			{value: &o.JWKSMinTTL, def: DefaultJWKSMinTTL},
			{value: &o.JWKSMaxTTL, def: DefaultJWKSMaxTTL},
			{value: &o.RefreshGap, def: DefaultRefreshGap},
			{value: &o.StaleGrace, def: DefaultStaleGrace},
		} {
			if *d.value < 0 {
				c.initErr = fmt.Errorf("%w: durations must be nonnegative", ErrConfig)
				return
			}
			if *d.value == 0 {
				*d.value = d.def
			}
		}
		if o.MaxBody < 0 || o.JWKSMinTTL > o.JWKSMaxTTL {
			c.initErr = fmt.Errorf("%w: invalid body or JWKS lifetime limits", ErrConfig)
			return
		}
		if o.MaxBody == 0 {
			o.MaxBody = DefaultMaxBody
		}
		c.hc = &http.Client{
			Transport: boundedTransport{base: o.Transport, maxBody: o.MaxBody},
			Timeout:   o.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		c.cache = make(map[string]*discoveryCache)
	})
	return c.initErr
}

type boundedTransport struct {
	base    http.RoundTripper
	maxBody int64
}

func unavailable(err error) error {
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

func isContextError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func (t boundedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !validWeb(r.URL) {
		return nil, ErrProviderResponse
	}
	res, err := t.base.RoundTrip(r)
	if err != nil {
		return nil, unavailable(err)
	}
	if res == nil {
		return nil, fmt.Errorf("%w: transport returned no response", ErrUnavailable)
	}
	// The RoundTripper contract allows a nil body for an empty response.
	if res.Body == nil && res.ContentLength <= 0 {
		res.Body = http.NoBody
	}
	if res.ContentLength > t.maxBody || res.Body == nil {
		if res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, fmt.Errorf("%w: invalid response body or byte limit exceeded", ErrProviderResponse)
	}
	res.Body = &boundedBody{rc: res.Body, remaining: t.maxBody}
	return res, nil
}

type boundedBody struct {
	rc        io.ReadCloser
	remaining int64
}

func (b *boundedBody) Read(p []byte) (int, error) {
	if b.remaining < 0 {
		return 0, fmt.Errorf("%w: response exceeds byte limit", ErrProviderResponse)
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining+1]
	}
	n, err := b.rc.Read(p)
	b.remaining -= int64(n)
	if b.remaining < 0 {
		return n, fmt.Errorf("%w: response exceeds byte limit", ErrProviderResponse)
	}
	if err == io.EOF {
		return n, io.EOF
	}
	if errors.Is(err, io.EOF) {
		return n, fmt.Errorf("%w", err)
	}
	if err != nil {
		return n, unavailable(err)
	}
	return n, nil
}

func (b *boundedBody) Close() error {
	if err := b.rc.Close(); err != nil {
		return fmt.Errorf("close provider response: %w", err)
	}
	return nil
}

// HTTP client deadlines can arise outside the RoundTripper and body reader.
func httpError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return unavailable(ctxErr)
	}
	if isContextError(err) && !errors.Is(err, ErrUnavailable) {
		return unavailable(err)
	}
	return err
}

const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

func validWeb(u *url.URL) bool {
	return (u.Scheme == schemeHTTPS || u.Scheme == schemeHTTP) && u.Hostname() != "" && u.User == nil &&
		u.Fragment == "" && u.Opaque == ""
}

// parseWeb parses an endpoint of issuer: https, or http too when the
// configured issuer is an http URL itself.
func parseWeb(raw, issuer string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || strings.Contains(raw, "#") || !validWeb(u) ||
		u.Scheme == schemeHTTP && !strings.HasPrefix(strings.ToLower(issuer), "http:") {
		return nil
	}
	return u
}

func unavailableHTTP(status int) bool {
	return status >= http.StatusInternalServerError || status == http.StatusTooManyRequests ||
		status == http.StatusRequestTimeout
}

func classifyHTTP(status int) error {
	if unavailableHTTP(status) {
		return fmt.Errorf("%w: HTTP status %d", ErrUnavailable, status)
	}
	return fmt.Errorf("%w: HTTP status %d", ErrProviderResponse, status)
}

func readOKResponse(hc *http.Client, req *http.Request) ([]byte, http.Header, error) {
	res, err := hc.Do(req)
	if err != nil {
		return nil, nil, httpError(req.Context(), err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, nil, classifyHTTP(res.StatusCode)
	}
	body, err := io.ReadAll(res.Body)
	return body, res.Header, httpError(req.Context(), err)
}

func checkIssuer(issuer string) error {
	u := parseWeb(issuer, issuer)
	if u == nil || u.RawQuery != "" || u.ForceQuery {
		return fmt.Errorf("%w: issuer must be an HTTP or HTTPS URL without credentials, query or fragment", ErrConfig)
	}
	return nil
}

// Discovery holds provider metadata. AuthURL, TokenURL and JWKSURL are
// required endpoints. The remaining fields are optional.
type Discovery struct {
	AuthURL                string   `json:"authorization_endpoint"`
	TokenURL               string   `json:"token_endpoint"`
	JWKSURL                string   `json:"jwks_uri"`
	UserInfoURL            string   `json:"userinfo_endpoint"`
	EndSessionURL          string   `json:"end_session_endpoint"`
	RevocationURL          string   `json:"revocation_endpoint"`
	DeviceAuthorizationURL string   `json:"device_authorization_endpoint"`
	CodeChallengeMethods   []string `json:"code_challenge_methods_supported"`
}

type provider struct {
	keys    *keySet
	expires time.Time
	meta    Discovery
}

type discoveryCache struct {
	value   *provider
	busy    chan struct{}
	retryAt time.Time
}

func (c *Client) provider(ctx context.Context, issuer string) (*provider, error) {
	if err := ctx.Err(); err != nil {
		return nil, unavailable(err)
	}
	if err := checkIssuer(issuer); err != nil {
		return nil, err
	}
	if err := c.initialize(); err != nil {
		return nil, err
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, unavailable(err)
		}
		now := c.options.Now()
		c.mu.Lock()
		slot := c.cache[issuer]
		if slot == nil {
			slot = new(discoveryCache)
			c.cache[issuer] = slot
		}
		cached := slot.value
		if slot.usable(now, c.options.StaleGrace) {
			c.mu.Unlock()
			return cached, nil
		}
		if inFlight := slot.busy; inFlight != nil {
			c.mu.Unlock()
			if err := waitForDiscovery(ctx, inFlight); err != nil {
				return nil, err
			}
			continue
		}
		slot.busy = make(chan struct{})
		c.mu.Unlock()

		return c.refreshProvider(ctx, issuer, slot, cached)
	}
}

func (slot *discoveryCache) usable(now time.Time, grace time.Duration) bool {
	return slot.value != nil && (now.Before(slot.value.expires) ||
		(now.Before(slot.retryAt) && now.Before(slot.value.expires.Add(grace))))
}

func waitForDiscovery(ctx context.Context, inFlight <-chan struct{}) error {
	select {
	case <-inFlight:
		return nil
	case <-ctx.Done():
		return unavailable(ctx.Err())
	}
}

func (c *Client) refreshProvider(ctx context.Context, issuer string, slot *discoveryCache, cached *provider) (*provider, error) {
	next, err := c.loadProvider(ctx, issuer, cached)
	now := c.options.Now()
	ctxErr := ctx.Err()
	c.mu.Lock()
	switch {
	case ctxErr != nil:
		next, err = nil, unavailable(ctxErr)
	case err == nil:
		slot.value, slot.retryAt = next, time.Time{}
	case cached != nil && now.Before(cached.expires.Add(c.options.StaleGrace)):
		slot.retryAt = now.Add(c.options.RefreshGap)
		next, err = cached, nil
	}
	if slot.value == nil {
		delete(c.cache, issuer)
	}
	close(slot.busy)
	slot.busy = nil
	c.mu.Unlock()
	return next, err
}

func (c *Client) loadProvider(ctx context.Context, issuer string, previous *provider) (*provider, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, fmt.Errorf("%w: discovery request: %w", ErrConfig, err)
	}
	body, _, err := readOKResponse(c.hc, req)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Issuer string `json:"issuer"`
		Discovery
	}
	if parseErr := json.Unmarshal(body, &doc); parseErr != nil {
		return nil, fmt.Errorf("%w: discovery document: %w", ErrProviderResponse, parseErr)
	}
	if doc.Issuer != issuer {
		return nil, fmt.Errorf("%w: discovery issuer mismatch", ErrProviderResponse)
	}
	if err := validateDiscovery(doc.Discovery, issuer); err != nil {
		return nil, err
	}
	next := &provider{meta: doc.Discovery, expires: c.options.Now().Add(c.options.DiscoveryTTL)}
	if previous != nil && previous.meta.JWKSURL == doc.JWKSURL {
		next.keys = previous.keys
	} else {
		next.keys = newKeySet(doc.JWKSURL, c.hc, &c.options)
	}
	return next, nil
}

func validateDiscovery(doc Discovery, issuer string) error {
	auth := parseWeb(doc.AuthURL, issuer)
	if auth == nil || parseWeb(doc.TokenURL, issuer) == nil || parseWeb(doc.JWKSURL, issuer) == nil {
		return fmt.Errorf("%w: missing or insecure discovery endpoint", ErrProviderResponse)
	}
	query, err := url.ParseQuery(auth.RawQuery)
	if err != nil {
		return fmt.Errorf("%w: malformed authorization endpoint query", ErrProviderResponse)
	}
	reserved := []string{"client_id", "redirect_uri", "response_type", "scope", "state", "nonce", "code_challenge", "code_challenge_method", "acr_values"}
	if slices.ContainsFunc(reserved, query.Has) {
		return fmt.Errorf("%w: authorization endpoint includes a reserved request parameter", ErrProviderResponse)
	}
	for _, endpoint := range []string{doc.UserInfoURL, doc.EndSessionURL, doc.RevocationURL, doc.DeviceAuthorizationURL} {
		if endpoint != "" && parseWeb(endpoint, issuer) == nil {
			return fmt.Errorf("%w: invalid optional discovery endpoint", ErrProviderResponse)
		}
	}
	return nil
}

// Discover retrieves the issuer's validated discovery metadata.
func (c *Client) Discover(ctx context.Context, cfg Config) (Discovery, error) {
	p, err := c.provider(ctx, cfg.Issuer)
	if err != nil {
		return Discovery{}, err
	}
	meta := p.meta
	meta.CodeChallengeMethods = slices.Clone(meta.CodeChallengeMethods)
	return meta, nil
}

// KeyStatus describes the available public signing keys and their freshness
// deadline. Expires can be in the past when a refresh failed within StaleGrace.
type KeyStatus struct {
	Count   int
	Expires time.Time
}

// Check checks discovery and available signing keys. It requests an early
// key refresh if no attempt has occurred within Options.RefreshGap.
func (c *Client) Check(ctx context.Context, cfg Config) (KeyStatus, error) {
	p, err := c.provider(ctx, cfg.Issuer)
	if err != nil {
		return KeyStatus{}, err
	}
	set, err := p.keys.fetch(ctx, true)
	if err != nil {
		return KeyStatus{}, err
	}
	return KeyStatus{Count: len(set.keys), Expires: set.expires}, nil
}
