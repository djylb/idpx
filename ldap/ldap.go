// Package ldap provides LDAPv3 directory connections, binds, user and
// group lookups, and paged directory reads.
//
// A login takes these steps on one connection: Dir.Connect, Conn.BindService,
// Conn.FindLogin, Conn.Complete, a check of Entry.Active, and Conn.BindUser
// with the password of the user.
//
// The zero Config fits Active Directory. For groups of the class posixGroup set
// GroupFilter to (objectClass=posixGroup), MemberAttr to memberUid and
// MemberValueAttr to uid. Nested groups need the matching rule of Active
// Directory.
//
// A change of a group can leave the change time of its members as it was. If you
// read only changed users with PullOptions.Since, also read all of them from time
// to time.
package ldap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

// Defaults for one directory.
const (
	DefaultDialTimeout    = 5 * time.Second
	DefaultRequestTimeout = 10 * time.Second
	DefaultMaxConns       = 4
)

// Dir holds the configuration and connection limit for a directory.
// It is safe for concurrent use. Its zero value reports ErrConfig on Connect.
type Dir struct {
	cfg       Config
	options   Options
	endpoints []Endpoint
	tls       *tls.Config
	slots     chan struct{}
	password  string
}

// New validates a directory configuration. Use an empty bind DN and
// password to search anonymously. The dialer and policy may be called
// concurrently and must honor their contexts. An injected clock must
// also be safe to call concurrently.
func New(cfg Config, bindPassword string, options Options) (*Dir, error) {
	cfg = cfg.Effective()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if err := validateGroupBase(cfg); err != nil {
		return nil, err
	}
	return newDirectory(cfg, bindPassword, options)
}

func newDirectory(cfg Config, bindPassword string, options Options) (*Dir, error) {
	if (cfg.BindDN == "") != (bindPassword == "") {
		return nil, fmt.Errorf("%w: bind DN and password must both be set for a service bind", ErrConfig)
	}
	options, err := options.effective()
	if err != nil {
		return nil, err
	}
	endpoints, err := directoryEndpoints(cfg, options)
	if err != nil {
		return nil, err
	}
	tc, err := directoryTLS(cfg, options)
	if err != nil {
		return nil, err
	}
	return &Dir{cfg: cfg, options: options, endpoints: endpoints, tls: tc,
		slots: make(chan struct{}, options.MaxConns), password: bindPassword}, nil
}

func directoryEndpoints(cfg Config, options Options) ([]Endpoint, error) {
	if len(cfg.URLs) == 0 {
		return nil, fmt.Errorf("%w: at least one URL is required", ErrConfig)
	}
	hasPolicy := options.ValidateEndpoint != nil || options.DialEndpoint != nil
	endpoints := make([]Endpoint, len(cfg.URLs))
	for i, url := range cfg.URLs {
		ep, err := ParseEndpoint(url, cfg.Plaintext)
		if err != nil {
			return nil, err
		}
		if ep.Transport == TransportPlaintext && !hasPolicy {
			return nil, fmt.Errorf("%w: plaintext requires an endpoint policy", ErrConfig)
		}
		ep.Index = i
		endpoints[i] = ep
	}
	return endpoints, nil
}

// Config returns a copy of the effective directory configuration.
func (d *Dir) Config() Config { return d.cfg.Effective() }

// Connect tries endpoints in order. Only a dial failure permits failover.
// Each dial and its TLS setup has its own DialTimeout, within ctx.
func (d *Dir) Connect(ctx context.Context) (*Conn, error) {
	return d.connectAny(ctx, d.endpoints)
}

// ConnectPrimary connects exclusively to the first configured endpoint.
func (d *Dir) ConnectPrimary(ctx context.Context) (*Conn, error) {
	if len(d.endpoints) == 0 {
		return nil, ErrConfig
	}
	return d.connectAny(ctx, d.endpoints[:1])
}

// ConnectService connects and binds the configured service account. Set
// primaryOnly for reads that must come from the authoritative endpoint.
func (d *Dir) ConnectService(ctx context.Context, primaryOnly bool) (*Conn, error) {
	connect := d.Connect
	if primaryOnly {
		connect = d.ConnectPrimary
	}
	c, err := connect(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.BindService(ctx); err != nil {
		_ = c.Close()
		if detail, ok := errors.AsType[*Error](err); ok {
			detail.Endpoint = c.Endpoint()
		}
		return nil, err
	}
	return c, nil
}

func (d *Dir) connectAny(ctx context.Context, endpoints []Endpoint) (*Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, dialFailure(err)
	}
	if len(endpoints) == 0 {
		return nil, ErrConfig
	}
	slotCtx, cancel := context.WithTimeout(ctx, d.options.DialTimeout)
	defer cancel()
	select {
	case d.slots <- struct{}{}:
	case <-slotCtx.Done():
		return nil, failure(ErrDialTimeout, ErrUnavailable, slotCtx.Err())
	}
	var err error
	for _, ep := range endpoints {
		attempt, cancel := context.WithTimeout(ctx, d.options.DialTimeout)
		var conn *Conn
		conn, err = d.connect(attempt, ep)
		cancel()
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil || !errors.Is(err, ErrDialFailed) && !errors.Is(err, ErrDialTimeout) {
			break
		}
	}
	<-d.slots
	return nil, err
}

func (d *Dir) connect(ctx context.Context, ep Endpoint) (*Conn, error) {
	if err := d.validateEndpoint(ctx, ep); err != nil {
		err.Endpoint = ep
		return nil, err
	}
	raw, err := d.dial(ctx, ep)
	if err != nil {
		detail := dialFailure(err)
		detail.Endpoint = ep
		return nil, detail
	}
	c, setupErr := d.startSession(ctx, ep, raw)
	if setupErr != nil {
		setupErr.Endpoint = ep
		return nil, setupErr
	}
	return c, nil
}

func (d *Dir) validateEndpoint(ctx context.Context, ep Endpoint) *Error {
	validate := d.options.ValidateEndpoint
	if validate == nil {
		return nil
	}
	err := validate(ctx, ep)
	if err == nil {
		return nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return failure(ErrDialTimeout, ErrUnavailable, errors.Join(ctxErr, err))
	}
	if isContextError(err) {
		return failure(ErrDialTimeout, ErrUnavailable, err)
	}
	return failure(ErrEndpointPolicy, ErrConfig, err)
}

func dialFailure(err error) *Error {
	switch {
	case errors.Is(err, ErrConfig):
		return failure(ErrEndpointPolicy, ErrConfig, err)
	case isContextError(err):
		return failure(ErrDialTimeout, ErrUnavailable, err)
	default:
		return failure(ErrDialFailed, ErrUnavailable, err)
	}
}

func (d *Dir) startSession(ctx context.Context, ep Endpoint, raw net.Conn) (*Conn, *Error) {
	tc := d.tls.Clone()
	if tc.ServerName == "" {
		tc.ServerName = ep.Host
	}
	var state tls.ConnectionState
	stream := raw
	if ep.Transport == TransportLDAPS {
		conn := tls.Client(stream, tc)
		if err := conn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, failure(ErrTLSFailed, ErrUnavailable, err)
		}
		state = conn.ConnectionState()
		stream = conn
	}
	lc := goldap.NewConn(stream, ep.Transport == TransportLDAPS)
	lc.SetTimeout(d.options.RequestTimeout)
	lc.Start()
	if ep.Transport == TransportStartTLS {
		finish := interrupt(ctx, raw)
		err := lc.StartTLS(tc)
		if ctxErr := finish(); ctxErr != nil {
			err = ctxErr
		}
		if err != nil {
			_ = raw.Close()
			_ = lc.Close()
			return nil, failure(ErrStartTLSFailed, ErrUnavailable, err)
		}
		state, _ = lc.TLSConnectionState()
	}
	if err := ctx.Err(); err != nil {
		_ = raw.Close()
		_ = lc.Close()
		return nil, failure(ErrRequestTimeout, ErrUnavailable, err)
	}
	return &Conn{session: &session{dir: d, client: lc, raw: raw, tls: state, endpoint: ep}}, nil
}

var errNilConnection = errors.New("ldap: dialer returned a nil connection")

// Conn represents one LDAP bind session. Run bind, lookup and pull
// operations serially on a given Conn. Close may run concurrently with
// any operation. Cancellation or timeout during a request closes the
// connection, including when a bind's outcome is unknown. A zero Conn
// is closed.
type Conn struct {
	session *session
}

type session struct {
	endpoint     Endpoint
	capabilities *capabilities
	dir          *Dir
	client       *goldap.Conn
	raw          net.Conn
	closeErr     error
	tls          tls.ConnectionState
	once         sync.Once
	closed       atomic.Bool
}

// Close ends the LDAP session and releases its connection slot. Repeated
// calls return the same result. Closing a zero Conn succeeds.
func (c *Conn) Close() error {
	s := c.session
	if s == nil {
		return nil
	}
	s.once.Do(func() {
		s.closed.Store(true)
		// Close the raw socket first to unblock reads and writes.
		if err := s.raw.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			s.closeErr = unavailable(err)
		}
		_ = s.client.Close()
		<-s.dir.slots
	})
	return s.closeErr
}

// Endpoint returns the connected endpoint, or the zero value on a zero Conn.
func (c *Conn) Endpoint() Endpoint {
	if c.session == nil {
		return Endpoint{}
	}
	return c.session.endpoint
}

// TLSState returns the peer's TLS state if the connection negotiated TLS.
// Treat the certificates and other data referenced by the returned state
// as read-only.
func (c *Conn) TLSState() (tls.ConnectionState, bool) {
	if c.session == nil {
		return tls.ConnectionState{}, false
	}
	state := c.session.tls
	return state, state.HandshakeComplete
}

func (c *Conn) open(ctx context.Context) (*session, error) {
	if err := ctx.Err(); err != nil {
		return nil, unavailable(err)
	}
	if c.session == nil || c.session.closed.Load() {
		return nil, unavailable(errClosed)
	}
	return c.session, nil
}

var errClosed = errors.New("connection closed")

func isContextError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func unavailable(err error) error {
	code := ErrDirectoryUnavailable
	if isContextError(err) {
		code = ErrRequestTimeout
	}
	return failure(code, ErrUnavailable, err)
}

// interrupt lets cancellation unblock the synchronous LDAP request and all
// socket I/O it triggered. The returned function joins an active callback.
func interrupt(ctx context.Context, raw net.Conn) func() error {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = raw.Close()
		close(done)
	})
	return func() error {
		if !stop() {
			<-done
		}
		return ctx.Err()
	}
}

func (c *Conn) request(ctx context.Context, operation func(*goldap.Conn) error) error {
	s, err := c.open(ctx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, s.dir.options.RequestTimeout)
	defer cancel()
	finish := interrupt(ctx, s.raw)
	err = operation(s.client)
	if ctxErr := finish(); ctxErr != nil {
		_ = c.Close()
		return unavailable(ctxErr)
	}
	if s.closed.Load() {
		return unavailable(errClosed)
	}
	return err
}

// BindService binds the configured service account. With no service
// credentials, call it on a fresh connection to search anonymously.
func (c *Conn) BindService(ctx context.Context) error {
	s, err := c.open(ctx)
	if err != nil {
		return err
	}
	if s.dir.cfg.BindDN == "" {
		return nil
	}
	s.capabilities = nil
	err = c.request(ctx, func(lc *goldap.Conn) error {
		return lc.Bind(s.dir.cfg.BindDN, s.dir.password)
	})
	if goldap.IsErrorWithCode(err, goldap.LDAPResultInvalidCredentials) {
		return failure(ErrServiceCredentials, ErrUnavailable, nil)
	}
	return classifyRequest(err)
}

// BindUser binds as the user identified by dn. Empty credentials and
// invalid passwords return an error matching ErrCredentials; the code
// tells them apart (ErrEmptyBind, ErrUserCredentials). The bind changes the session
// identity, so use a fresh session for another user's credentials.
func (c *Conn) BindUser(ctx context.Context, dn, password string) error {
	if err := ctx.Err(); err != nil {
		return unavailable(err)
	}
	// An empty password would be an unauthenticated bind, which many
	// directories accept; refuse it before asking the directory.
	if strings.TrimSpace(dn) == "" || password == "" {
		return failure(ErrEmptyBind, ErrCredentials, nil)
	}
	err := c.request(ctx, func(lc *goldap.Conn) error {
		c.session.capabilities = nil
		return lc.Bind(dn, password)
	})
	if goldap.IsErrorWithCode(err, goldap.LDAPResultInvalidCredentials) {
		return failure(ErrUserCredentials, ErrCredentials, nil)
	}
	return classifyRequest(err)
}

func classifyRequest(err error) error {
	if err == nil || errors.Is(err, ErrUnavailable) {
		return err
	}
	if isContextError(err) {
		return unavailable(err)
	}
	if errors.Is(err, goldap.ErrSizeLimitExceeded) {
		return failure(ErrSearchLimit, ErrProviderResponse, err)
	}
	if ldapErr, ok := errors.AsType[*goldap.Error](err); ok {
		return classifyResult(ldapErr.ResultCode, err)
	}
	return failure(ErrDirectoryResponse, ErrProviderResponse, err)
}

func classifyResult(code uint16, err error) error {
	switch code {
	case goldap.LDAPResultNoSuchObject:
		return failure(ErrBaseNotFound, ErrProviderResponse, err)
	case goldap.LDAPResultInsufficientAccessRights:
		return failure(ErrInsufficientAccess, ErrProviderResponse, err)
	case goldap.LDAPResultReferral:
		return failure(ErrReferral, ErrProviderResponse, err)
	case goldap.LDAPResultSizeLimitExceeded, goldap.LDAPResultAdminLimitExceeded:
		return failure(ErrSearchLimit, ErrProviderResponse, err)
	case goldap.LDAPResultTimeLimitExceeded, goldap.LDAPResultTimeout:
		return failure(ErrRequestTimeout, ErrUnavailable, err)
	case goldap.ErrorNetwork, goldap.LDAPResultBusy, goldap.LDAPResultUnavailable,
		goldap.LDAPResultServerDown, goldap.LDAPResultConnectError:
		return unavailable(err)
	default:
		return failure(ErrDirectoryResponse, ErrProviderResponse, err)
	}
}

func (c *Conn) searchRaw(ctx context.Context, base string, scope, limit int, filter string, attrs []string, controls []goldap.Control) (*goldap.SearchResult, error) {
	var res *goldap.SearchResult
	err := c.request(ctx, func(lc *goldap.Conn) error {
		timeout := c.session.dir.options.RequestTimeout
		timeLimit := timeout / time.Second
		if timeout%time.Second != 0 {
			timeLimit++
		}
		req := goldap.NewSearchRequest(base, scope, goldap.NeverDerefAliases, limit,
			int(min(timeLimit, math.MaxInt32)), false, filter, attrs, controls)
		req.EnforceSizeLimit = true
		out, searchErr := lc.Search(req)
		res = out
		if searchErr != nil {
			return fmt.Errorf("LDAP search: %w", searchErr)
		}
		return nil
	})
	return res, classifyRequest(err)
}

func validateGroupBase(cfg Config) error {
	if cfg.Groups != GroupsMemberOf && cfg.GroupBase != "" {
		base, err := goldap.ParseDN(cfg.GroupBase)
		if err != nil {
			return fmt.Errorf("%w: invalid group base: %w", ErrConfig, err)
		}
		if len(base.RDNs) == 0 {
			return fmt.Errorf("%w: empty group base", ErrConfig)
		}
	}
	return nil
}

func directoryTLS(cfg Config, options Options) (*tls.Config, error) {
	tc := &tls.Config{ServerName: cfg.ServerName, RootCAs: options.RootCAs, MinVersion: tls.VersionTLS12, Time: options.Now}
	if cfg.CAPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(cfg.CAPEM)) {
			return nil, failure(ErrInvalidCA, ErrConfig, nil)
		}
		tc.RootCAs = pool
	}
	return tc, nil
}

func (d *Dir) dial(ctx context.Context, ep Endpoint) (net.Conn, error) {
	var raw net.Conn
	var err error
	if d.options.DialEndpoint != nil {
		raw, err = d.options.DialEndpoint(ctx, ep)
	} else {
		raw, err = d.options.DialContext(ctx, "tcp", ep.Address)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		err = ctxErr
	}
	if err != nil {
		if raw != nil {
			_ = raw.Close()
		}
		return nil, err
	}
	if raw == nil {
		return nil, errNilConnection
	}
	return raw, nil
}
