// Package ldap provides LDAPv3 directory connections, binds, user and
// group lookups, and paged directory reads.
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
	cfg      Config
	options  Options
	endpoint Endpoint
	tls      *tls.Config
	slots    chan struct{}
	password string
}

// New validates a directory configuration. Use an empty bind DN and
// password to search anonymously. The dialer and policy may be called
// concurrently and must honor their contexts. An injected clock must
// also be safe to call concurrently.
func New(cfg Config, bindPassword string, options Options) (*Dir, error) {
	cfg = cfg.Effective()
	endpoint, err := cfg.endpoint()
	if err != nil {
		return nil, err
	}
	if validationErr := cfg.validate(); validationErr != nil {
		return nil, validationErr
	}
	if (cfg.BindDN == "") != (bindPassword == "") {
		return nil, fmt.Errorf("%w: bind DN and password must both be set for a service bind", ErrConfig)
	}
	options, err = options.effective()
	if err != nil {
		return nil, err
	}
	if endpoint.Transport == TransportPlaintext && options.ValidateEndpoint == nil {
		return nil, fmt.Errorf("%w: plaintext requires an endpoint policy", ErrConfig)
	}

	if groupErr := validateGroupBase(cfg); groupErr != nil {
		return nil, groupErr
	}
	tc, err := endpointTLS(cfg, endpoint, options)
	if err != nil {
		return nil, err
	}
	return &Dir{cfg: cfg, options: options, endpoint: endpoint, tls: tc,
		slots: make(chan struct{}, options.MaxConns), password: bindPassword}, nil
}

// Config returns a copy of the effective directory configuration.
func (d *Dir) Config() Config { return d.cfg }

// Connect waits for a connection slot, applies the endpoint policy and
// opens a connection. DialTimeout bounds the whole operation. The caller
// owns the returned connection and must close it.
func (d *Dir) Connect(ctx context.Context) (*Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, unavailable(err)
	}
	if d.slots == nil {
		return nil, ErrConfig
	}
	ctx, cancel := context.WithTimeout(ctx, d.options.DialTimeout)
	defer cancel()
	select {
	case d.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, unavailable(ctx.Err())
	}
	c, err := d.connect(ctx)
	if err != nil {
		<-d.slots
		return nil, err
	}
	return c, nil
}

func (d *Dir) connect(ctx context.Context) (*Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, unavailable(err)
	}
	if err := d.checkEndpointPolicy(ctx); err != nil {
		return nil, err
	}
	raw, err := d.dial(ctx)
	if err != nil {
		return nil, err
	}
	var state tls.ConnectionState
	stream := raw
	if d.endpoint.Transport == TransportLDAPS {
		conn := tls.Client(stream, d.tls)
		if err := conn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, unavailable(err)
		}
		state = conn.ConnectionState()
		stream = conn
	}
	lc := goldap.NewConn(stream, d.endpoint.Transport == TransportLDAPS)
	lc.SetTimeout(d.options.RequestTimeout)
	lc.Start()
	if d.endpoint.Transport == TransportStartTLS {
		finish := interrupt(ctx, raw)
		err := lc.StartTLS(d.tls)
		if ctxErr := finish(); ctxErr != nil {
			err = ctxErr
		}
		if err != nil {
			_ = raw.Close()
			_ = lc.Close()
			return nil, classifyRequest(err)
		}
		state, _ = lc.TLSConnectionState()
	}
	if err := ctx.Err(); err != nil {
		_ = raw.Close()
		_ = lc.Close()
		return nil, unavailable(err)
	}
	return &Conn{session: &session{dir: d, client: lc, raw: raw, tls: state}}, nil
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
	dir      *Dir
	client   *goldap.Conn
	raw      net.Conn
	closeErr error
	tls      tls.ConnectionState
	once     sync.Once
	closed   atomic.Bool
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
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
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
	return classifyRequest(c.request(ctx, func(lc *goldap.Conn) error {
		return lc.Bind(s.dir.cfg.BindDN, s.dir.password)
	}))
}

// BindUser binds as the user identified by dn. Empty credentials and
// invalid passwords return ErrCredentials. The bind changes the session
// identity, so use a fresh session for another user's credentials.
func (c *Conn) BindUser(ctx context.Context, dn, password string) error {
	if err := ctx.Err(); err != nil {
		return unavailable(err)
	}
	if strings.TrimSpace(dn) == "" || password == "" {
		return ErrCredentials
	}
	err := c.request(ctx, func(lc *goldap.Conn) error {
		return lc.Bind(dn, password)
	})
	return classifyRequest(err)
}

func classifyRequest(err error) error {
	if err == nil || errors.Is(err, ErrUnavailable) {
		return err
	}
	if isContextError(err) {
		return unavailable(err)
	}
	if ldapErr, ok := errors.AsType[*goldap.Error](err); ok {
		switch ldapErr.ResultCode {
		case goldap.LDAPResultInvalidCredentials:
			return ErrCredentials
		case goldap.ErrorNetwork, goldap.LDAPResultBusy, goldap.LDAPResultUnavailable,
			goldap.LDAPResultServerDown, goldap.LDAPResultTimeout, goldap.LDAPResultConnectError,
			goldap.LDAPResultTimeLimitExceeded:
			return unavailable(err)
		}
	}
	return fmt.Errorf("%w: %w", ErrProviderResponse, err)
}

func (c *Conn) search(ctx context.Context, base string, scope, limit int, filter string, attrs []string, controls []goldap.Control) (*goldap.SearchResult, error) {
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
	// Search returns continuation references separately from local entries.
	// Only the final LDAP result controls whether the search succeeded.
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

func endpointTLS(cfg Config, endpoint Endpoint, options Options) (*tls.Config, error) {
	serverName := cfg.ServerName
	if serverName == "" {
		serverName = endpoint.Host
	}
	tc := &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12, Time: options.Now}
	if cfg.CAPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(cfg.CAPEM)) {
			return nil, fmt.Errorf("%w: CA PEM has no certificate", ErrConfig)
		}
		tc.RootCAs = pool
	}
	return tc, nil
}

func (d *Dir) checkEndpointPolicy(ctx context.Context) error {
	if validate := d.options.ValidateEndpoint; validate != nil {
		policyErr := validate(ctx, d.endpoint)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return unavailable(ctxErr)
		}
		if policyErr != nil {
			if isContextError(policyErr) {
				return unavailable(policyErr)
			}
			return fmt.Errorf("%w: endpoint policy: %w", ErrConfig, policyErr)
		}
	}
	return nil
}

func (d *Dir) dial(ctx context.Context) (net.Conn, error) {
	raw, err := d.options.DialContext(ctx, "tcp", d.endpoint.Address)
	if ctxErr := ctx.Err(); ctxErr != nil {
		err = ctxErr
	}
	if err != nil {
		if raw != nil {
			_ = raw.Close()
		}
		return nil, unavailable(err)
	}
	if raw == nil {
		return nil, unavailable(errNilConnection)
	}
	return raw, nil
}
