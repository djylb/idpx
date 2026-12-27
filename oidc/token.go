package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// GenerateVerifier generates a fresh cryptographically random PKCE S256 verifier.
func GenerateVerifier() string { return oauth2.GenerateVerifier() }

// GenerateState generates a fresh cryptographically random OAuth state.
func GenerateState() string { return oauth2.GenerateVerifier() }

// GenerateNonce generates a fresh cryptographically random OIDC nonce.
func GenerateNonce() string { return oauth2.GenerateVerifier() }

// AuthRequest holds the values saved for one authorization attempt.
type AuthRequest struct {
	State    string
	Nonce    string
	Verifier string
}

func checkClient(ctx context.Context, cfg Config) error {
	if err := ctx.Err(); err != nil {
		return unavailable(err)
	}
	if cfg.ClientID == "" || cfg.ClockSkew < 0 {
		return fmt.Errorf("%w: a client ID and non-negative clock skew are required", ErrConfig)
	}
	return nil
}

func checkCodeFlow(ctx context.Context, cfg Config, request AuthRequest) error {
	if err := checkClient(ctx, cfg); err != nil {
		return err
	}
	if err := checkRedirectURL(cfg.RedirectURL); err != nil {
		return err
	}
	verifier := request.Verifier
	if len(verifier) < 43 || len(verifier) > 128 || strings.ContainsFunc(verifier, invalidVerifierRune) {
		return fmt.Errorf("%w: invalid PKCE verifier", ErrConfig)
	}
	if request.State == "" || request.Nonce == "" {
		return fmt.Errorf("%w: state and nonce are required", ErrConfig)
	}
	return nil
}

func checkRedirectURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") ||
		((u.Scheme == schemeHTTP || u.Scheme == schemeHTTPS) && u.Hostname() == "") {
		return fmt.Errorf("%w: an absolute redirect URL without credentials or fragment is required", ErrConfig)
	}
	return nil
}

func invalidVerifierRune(r rune) bool {
	return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("-._~", r)
}

// AuthURL builds the authorization code request with PKCE S256. The caller
// generates unpredictable state and nonce and checks returned state before Exchange.
func (c *Client) AuthURL(ctx context.Context, cfg Config, request AuthRequest) (string, error) {
	if err := checkCodeFlow(ctx, cfg, request); err != nil {
		return "", err
	}
	p, err := c.provider(ctx, cfg.Issuer)
	if err != nil {
		return "", err
	}
	opts := []oauth2.AuthCodeOption{gooidc.Nonce(request.Nonce), oauth2.S256ChallengeOption(request.Verifier)}
	if len(cfg.ACR) > 0 {
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", strings.Join(cfg.ACR, " ")))
	}
	scopes := cfg.Scopes
	if !slices.Contains(scopes, gooidc.ScopeOpenID) {
		scopes = append([]string{gooidc.ScopeOpenID}, scopes...)
	}
	auth := oauth2.Config{
		ClientID: cfg.ClientID, RedirectURL: cfg.RedirectURL, Scopes: scopes,
		Endpoint: oauth2.Endpoint{AuthURL: p.meta.AuthURL},
	}
	return auth.AuthCodeURL(request.State, opts...), nil
}

// Token holds the verified claims and the credential for UserInfo. The caller
// owns Claims. Synchronize any concurrent mutation of this map. The access and
// refresh tokens are not exposed.
type Token struct {
	Claims map[string]any
	Expiry time.Time // Access-token expiry. Zero if the provider omitted its lifetime.

	client   *Client
	issuer   string
	subject  string
	audience string
	access   string
}

// Exchange trades a code for tokens, verifies the ID token and checks nonce
// against the saved request. The caller checks callback state before Exchange.
func (c *Client) Exchange(ctx context.Context, cfg Config, code string, request AuthRequest) (*Token, error) {
	if err := checkCodeFlow(ctx, cfg, request); err != nil {
		return nil, err
	}
	if code == "" {
		return nil, fmt.Errorf("%w: code is required", ErrConfig)
	}
	p, err := c.provider(ctx, cfg.Issuer)
	if err != nil {
		return nil, err
	}
	t, expiry, err := c.exchangeCode(ctx, p.meta.TokenURL, cfg, code, request.Verifier)
	if err != nil {
		return nil, err
	}
	if t.IDToken == "" {
		return nil, fmt.Errorf("%w: token response is missing an ID token", ErrProviderResponse)
	}
	cl, id, err := c.verifyIDToken(ctx, p, cfg, t.IDToken, request.Nonce)
	if err != nil {
		return nil, err
	}
	if id.AccessTokenHash != "" && id.VerifyAccessToken(t.AccessToken) != nil {
		return nil, fmt.Errorf("%w: access token hash mismatch", ErrInvalidToken)
	}
	if !t.validBearer() {
		return nil, fmt.Errorf("%w: invalid bearer token", ErrProviderResponse)
	}
	return &Token{Claims: cl, Expiry: expiry, client: c, issuer: cfg.Issuer, audience: cfg.ClientID, subject: id.Subject, access: t.AccessToken}, nil
}

// validBearer applies the OAuth bearer credential syntax before it can
// become an Authorization header.
func validBearer(token string) bool {
	value := strings.TrimRight(token, "=")
	return value != "" && !strings.ContainsFunc(value, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("-._~+/", r)
	})
}

func (t tokenResponse) validBearer() bool {
	return (t.TokenType == "" || strings.EqualFold(t.TokenType, "Bearer")) && validBearer(t.AccessToken)
}

type tokenResponse struct {
	AccessToken string       `json:"access_token"`
	TokenType   string       `json:"token_type"`
	IDToken     string       `json:"id_token"`
	ExpiresIn   *json.Number `json:"expires_in"`
	ErrorCode   string       `json:"error"`
}

func (c *Client) exchangeCode(ctx context.Context, endpoint string, cfg Config, code, verifier string) (tokenResponse, time.Time, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {cfg.RedirectURL},
		"code_verifier": {verifier},
	}
	useBasic := cfg.ClientSecret != "" && !cfg.ClientSecretPost
	if !useBasic {
		form.Set("client_id", cfg.ClientID)
		if cfg.ClientSecret != "" {
			form.Set("client_secret", cfg.ClientSecret)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenResponse{}, time.Time{}, fmt.Errorf("%w: token request: %w", ErrProviderResponse, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if useBasic {
		req.SetBasicAuth(url.QueryEscape(cfg.ClientID), url.QueryEscape(cfg.ClientSecret))
	}
	res, err := c.hc.Do(req)
	if err != nil {
		return tokenResponse{}, time.Time{}, httpError(ctx, err)
	}
	defer func() { _ = res.Body.Close() }()
	body, readErr := io.ReadAll(res.Body)
	if reqErr := httpError(ctx, readErr); reqErr != nil {
		return tokenResponse{}, time.Time{}, reqErr
	}

	return c.decodeTokenResponse(res, body)
}

func (c *Client) decodeTokenResponse(res *http.Response, body []byte) (tokenResponse, time.Time, error) {
	t, wellFormed := parseTokenResponse(res.Header.Get("Content-Type"), body)
	if err := tokenResponseError(res.StatusCode, t.ErrorCode, wellFormed); err != nil {
		return tokenResponse{}, time.Time{}, err
	}
	var expiry time.Time
	if t.ExpiresIn != nil {
		seconds, err := t.ExpiresIn.Int64()
		if err != nil || seconds < 0 || seconds > int64(math.MaxInt64/time.Second) {
			return tokenResponse{}, time.Time{}, fmt.Errorf("%w: invalid access-token lifetime", ErrProviderResponse)
		}
		expiry = c.options.Now().Add(time.Duration(seconds) * time.Second)
	}
	return t, expiry, nil
}

func tokenResponseError(status int, code string, wellFormed bool) error {
	switch {
	case unavailableHTTP(status) || code == "server_error" || code == "temporarily_unavailable":
		return fmt.Errorf("%w: HTTP status %d", ErrUnavailable, status)
	case code != "" || status == http.StatusUnauthorized || status == http.StatusForbidden:
		return fmt.Errorf("%w: HTTP status %d", ErrAuthorization, status)
	case status < 200 || status >= 300:
		return classifyHTTP(status)
	case !wellFormed:
		// The parse error itself is dropped: it can quote untrusted response fields.
		return fmt.Errorf("%w: malformed token response", ErrProviderResponse)
	}
	return nil
}

// parseTokenResponse decodes a token endpoint response. A malformed JSON
// body still yields the fields decoded before the error, so an error code
// keeps its classification; ok reports whether the whole body was valid.
func parseTokenResponse(contentType string, body []byte) (tokenResponse, bool) {
	var t tokenResponse
	mediaType, _, _ := mime.ParseMediaType(contentType)
	switch mediaType {
	case "application/x-www-form-urlencoded", "text/plain":
		fields, err := url.ParseQuery(string(body))
		if err != nil {
			return tokenResponse{}, false
		}
		t = tokenResponse{
			AccessToken: fields.Get("access_token"),
			TokenType:   fields.Get("token_type"),
			IDToken:     fields.Get("id_token"),
			ErrorCode:   fields.Get("error"),
		}
		if fields.Has("expires_in") {
			n := json.Number(fields.Get("expires_in"))
			t.ExpiresIn = &n
		}
		return t, true
	default:
		err := json.Unmarshal(body, &t)
		return t, err == nil
	}
}

type keySetFunc func(context.Context, string) ([]byte, error)

func (fn keySetFunc) VerifySignature(ctx context.Context, raw string) ([]byte, error) {
	return fn(ctx, raw)
}

// verifier records errors the upstream verifier turns into plain text. Its
// expiry checking is replaced by validateClaims so all time claims use one
// clock, one reading and the configured leeway.
func verifier(p *provider, cfg Config, keyError *error) *gooidc.IDTokenVerifier {
	return gooidc.NewVerifier(cfg.Issuer, keySetFunc(func(ctx context.Context, raw string) ([]byte, error) {
		payload, err := p.keys.verifySignature(ctx, raw)
		*keyError = err
		return payload, err
	}), &gooidc.Config{
		ClientID: cfg.ClientID, SupportedSigningAlgs: signingAlgs(),
		SkipExpiryCheck: true,
	})
}

func verifyError(err, keyError error) error {
	if keyError != nil {
		return keyError
	}
	return fmt.Errorf("%w: %w", ErrInvalidToken, err)
}

// VerifyIDToken verifies an ID token for the given issuer, relying party and
// expected nonce. When consuming an authorization code, prefer Exchange.
func (c *Client) VerifyIDToken(ctx context.Context, cfg Config, raw, nonce string) (map[string]any, error) {
	if err := checkClient(ctx, cfg); err != nil {
		return nil, err
	}
	if nonce == "" {
		return nil, fmt.Errorf("%w: nonce is required", ErrConfig)
	}
	p, err := c.provider(ctx, cfg.Issuer)
	if err != nil {
		return nil, err
	}
	cl, _, err := c.verifyIDToken(ctx, p, cfg, raw, nonce)
	return cl, err
}

func (c *Client) verifyIDToken(ctx context.Context, p *provider, cfg Config, raw, nonce string) (map[string]any, *gooidc.IDToken, error) {
	var keyError error
	id, err := verifier(p, cfg, &keyError).Verify(ctx, raw)
	if err != nil {
		return nil, nil, verifyError(err, keyError)
	}
	cl, err := claims(id.Claims)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	if err := c.validateClaims(cfg, cl, id.Issuer, id.Audience, id.Expiry, id.IssuedAt); err != nil {
		return nil, nil, err
	}
	if id.Subject == "" || id.Nonce != nonce {
		return nil, nil, fmt.Errorf("%w: missing subject or nonce mismatch", ErrInvalidToken)
	}
	if acr, _ := cl["acr"].(string); len(cfg.ACR) != 0 && !slices.Contains(cfg.ACR, acr) {
		return nil, nil, fmt.Errorf("%w: authentication context not allowed", ErrInvalidToken)
	}
	return cl, id, nil
}

func (c *Client) validateClaims(cfg Config, cl map[string]any, issuer string, audience []string, expiry, issued time.Time) error {
	if issuer != cfg.Issuer {
		return fmt.Errorf("%w: issuer mismatch", ErrInvalidToken)
	}
	if value, present := cl["azp"]; present || len(audience) > 1 {
		if azp, ok := value.(string); !ok || azp != cfg.ClientID {
			return fmt.Errorf("%w: authorized party mismatch", ErrInvalidToken)
		}
	}
	now := c.options.Now()
	latest := now.Add(cfg.ClockSkew)
	if expiry.IsZero() || !now.Add(-cfg.ClockSkew).Before(expiry) || issued.IsZero() || issued.After(latest) {
		return fmt.Errorf("%w: missing or invalid expiration or issued-at claim", ErrInvalidToken)
	}
	return validateNotBefore(cl, latest)
}

func validateNotBefore(cl map[string]any, latest time.Time) error {
	if value, present := cl["nbf"]; present {
		n, ok := value.(json.Number)
		if !ok {
			return fmt.Errorf("%w: malformed not-before claim", ErrInvalidToken)
		}
		seconds, err := strconv.ParseFloat(n.String(), 64)
		whole, fraction := math.Modf(seconds)
		if err != nil || seconds >= 0x1p62 || seconds <= -0x1p62 ||
			time.Unix(int64(whole), int64(fraction*float64(time.Second))).After(latest) {
			return fmt.Errorf("%w: invalid not-before claim", ErrInvalidToken)
		}
	}
	return nil
}

// Logout holds verified back-channel logout claims.
type Logout struct {
	Subject   string
	SessionID string
	TokenID   string
	Expiry    time.Time
}

// OpenID Connect Back-Channel Logout 1.0 §2.4 defines this exact events claim key;
// it is an identifier, not a fetched URL.
//
//goland:noinspection HttpUrlsUsage
const eventLogout = "http://schemas.openid.net/event/backchannel-logout"

// VerifyLogout verifies a back-channel logout token. The caller checks replay
// of TokenID within its validity window and selects the affected sessions.
func (c *Client) VerifyLogout(ctx context.Context, cfg Config, raw string) (Logout, error) {
	if err := checkClient(ctx, cfg); err != nil {
		return Logout{}, err
	}
	p, err := c.provider(ctx, cfg.Issuer)
	if err != nil {
		return Logout{}, err
	}
	var keyError error
	t, err := verifier(p, cfg, &keyError).VerifyLogout(ctx, raw)
	if err != nil {
		return Logout{}, verifyError(err, keyError)
	}
	cl, err := claims(t.Claims)
	if err != nil {
		return Logout{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	if err := c.validateClaims(cfg, cl, t.Issuer, t.Audience, t.Expiry, t.IssuedAt); err != nil {
		return Logout{}, err
	}
	events, _ := cl["events"].(map[string]any)
	if _, ok := events[eventLogout].(map[string]any); !ok {
		return Logout{}, fmt.Errorf("%w: invalid logout event", ErrInvalidToken)
	}
	return Logout{Subject: t.Subject, SessionID: t.SessionID, TokenID: t.TokenID, Expiry: t.Expiry}, nil
}

// UserInfo retrieves JSON or a signed response for a token returned by this
// client. It checks the subject against the verified ID token.
func (c *Client) UserInfo(ctx context.Context, token *Token) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, unavailable(err)
	}
	if token == nil || token.client != c {
		return nil, fmt.Errorf("%w: token issued by this client is required", ErrConfig)
	}
	p, err := c.provider(ctx, token.issuer)
	if err != nil {
		return nil, err
	}
	res, err := c.requestUserInfo(ctx, p.meta.UserInfoURL, token.access)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	return decodeUserInfo(ctx, p, token, res)
}

func (c *Client) requestUserInfo(ctx context.Context, endpoint, access string) (*http.Response, error) {
	if endpoint == "" {
		return nil, fmt.Errorf("%w: UserInfo endpoint: %w", ErrProviderResponse, errors.ErrUnsupported)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: UserInfo request: %w", ErrProviderResponse, err)
	}
	req.Header.Set("Authorization", "Bearer "+access)
	res, err := c.hc.Do(req)
	if err != nil {
		return nil, httpError(ctx, err)
	}
	return res, nil
}

func decodeUserInfo(ctx context.Context, p *provider, token *Token, res *http.Response) (map[string]any, error) {
	if err := checkUserInfoStatus(ctx, res.StatusCode); err != nil {
		return nil, err
	}
	body, readErr := io.ReadAll(res.Body)
	if reqErr := httpError(ctx, readErr); reqErr != nil {
		return nil, reqErr
	}
	mediaType, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	signed := mediaType == "application/jwt"
	if signed {
		verified, err := p.keys.verifySignature(ctx, string(body))
		if err != nil {
			return nil, err
		}
		body = verified
	}
	cl, err := decodeClaims(body)
	if err != nil {
		return nil, fmt.Errorf("%w: UserInfo: %w", ErrProviderResponse, err)
	}
	if err := validateUserInfo(cl, token, signed); err != nil {
		return nil, err
	}
	return cl, nil
}

func checkUserInfoStatus(ctx context.Context, status int) error {
	if err := ctx.Err(); err != nil {
		return unavailable(err)
	}
	switch status {
	case http.StatusOK:
		return nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return ErrAuthorization
	default:
		return classifyHTTP(status)
	}
}

func validateUserInfo(cl map[string]any, token *Token, signed bool) error {
	issuer, _ := cl["iss"].(string)
	if signed && (issuer != token.issuer || !hasAudience(cl["aud"], token.audience)) {
		return fmt.Errorf("%w: signed UserInfo issuer or audience mismatch", ErrInvalidToken)
	}
	if sub, _ := cl["sub"].(string); sub != token.subject {
		return fmt.Errorf("%w: UserInfo subject mismatch", ErrInvalidToken)
	}
	return nil
}

func hasAudience(value any, clientID string) bool {
	switch v := value.(type) {
	case string:
		return v == clientID
	case []any:
		haveClient := false
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return false
			}
			haveClient = haveClient || s == clientID
		}
		return haveClient
	default:
		return false
	}
}

func claims(get func(any) error) (map[string]any, error) {
	var raw json.RawMessage
	if err := get(&raw); err != nil {
		return nil, err
	}
	return decodeClaims(raw)
}

func decodeClaims(raw []byte) (map[string]any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var cl map[string]any
	if err := d.Decode(&cl); err != nil {
		return nil, fmt.Errorf("decode claims: %w", err)
	}
	if cl == nil || !errors.Is(d.Decode(new(any)), io.EOF) {
		return nil, errClaimsObject
	}
	return cl, nil
}

var errClaimsObject = errors.New("expected a single claims object")
