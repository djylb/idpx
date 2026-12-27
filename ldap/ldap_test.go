package ldap_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/djylb/idpx/ldap"
	"github.com/djylb/idpx/ldap/ldaptest"
)

const (
	aliceLogin = "alice"
	uidAttr    = "uid"
	usersBase  = "ou=people,dc=example"
	groupBase  = "ou=groups,dc=example"
	teamDN     = "cn=engineering," + groupBase
	serviceDN  = "cn=reader,dc=example"
)

func user(login, stamp string, groups ...string) ldaptest.Entry {
	attrs := map[string][]string{
		objectClassAttr: {"inetOrgPerson"}, uidAttr: {login}, "entryUUID": {"uuid-" + login},
		"mail": {login + "@example.invalid"}, "modifyTimestamp": {stamp},
	}
	if len(groups) != 0 {
		attrs["memberOf"] = groups
	}
	return ldaptest.Entry{DN: "uid=" + login + "," + usersBase, Attrs: attrs, Password: userSecret}
}

func group(dn string, members ...string) ldaptest.Entry {
	return ldaptest.Entry{DN: dn, Attrs: map[string][]string{
		objectClassAttr: {"groupOfNames"},
		"member":        members,
	}}
}

func allowEndpoint(context.Context, ldap.Endpoint) error { return nil }

func fixtureConfig() ldap.Config {
	return ldap.Config{
		URLs: []string{"ldap://directory.example.invalid"}, Plaintext: true, Schema: ldap.SchemaOpenLDAP,
		BindDN: serviceDN, UserBase: usersBase, ActiveFilter: "(!(employeeType=disabled))", PageSize: 2,
	}
}

func TestDiscover(t *testing.T) {
	t.Parallel()
	const (
		domain = "dc=example"
		other  = "ou=other," + domain
	)
	for _, tc := range []struct {
		name        string
		attrs       map[string][]string
		bind        bool
		searchFails bool
		want        []string
		schema      ldap.Schema
	}{
		{
			name: "service bind with default first",
			attrs: map[string][]string{
				"DEFAULTNAMINGCONTEXT":  {domain},
				"namingContexts":        {other, "", domain, other},
				"supportedCapabilities": {"1.2.840.113556.1.4.1670", "1.2.840.113556.1.4.800"},
			},
			bind:   true,
			want:   []string{domain, other},
			schema: ldap.SchemaAD,
		},
		{
			name:  "anonymous without a default",
			attrs: map[string][]string{"namingContexts": {other}},
			want:  []string{other},
		},
		{name: "no naming contexts"},
		{name: "unreadable root DSE", searchFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: serviceSecret}, user(aliceLogin, ""))
			dir.SetRootDSE(tc.attrs, false)
			dir.FailSearch(tc.searchFails)
			t.Cleanup(dir.Wait)
			cfg := fixtureConfig()
			cfg.UserBase, cfg.GroupBase, cfg.Groups = "", "", ldap.GroupsSearch
			password, wantBinds := serviceSecret, 1
			if !tc.bind {
				cfg.BindDN, password, wantBinds = "", "", 0
			}
			got, err := ldap.Discover(t.Context(), cfg, password, ldap.Options{
				DialContext: dir.Dial, ValidateEndpoint: allowEndpoint,
			})
			if err != nil || got.Bases == nil || !slices.Equal(got.Bases, tc.want) || got.Schema != tc.schema {
				t.Fatalf("Discover = %v, %v, want %v %q", got, err, tc.want, tc.schema)
			}
			if dir.Binds(serviceDN) != wantBinds || dir.Binds("") != 0 {
				t.Fatal("unexpected binds")
			}
		})
	}
}

func TestDiscoverConnectionErrors(t *testing.T) {
	t.Parallel()
	cfg := fixtureConfig()
	cfg.UserBase = ""
	dir := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: serviceSecret})
	t.Cleanup(dir.Wait)
	options := ldap.Options{DialContext: dir.Dial, ValidateEndpoint: allowEndpoint}
	if _, err := ldap.Discover(t.Context(), cfg, "wrong", options); !errors.Is(err, ldap.ErrServiceCredentials) {
		t.Fatalf("service bind error = %v", err)
	}
	options.DialContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, errDialRefused
	}
	if _, err := ldap.Discover(t.Context(), cfg, serviceSecret, options); !errors.Is(err, ldap.ErrDialFailed) {
		t.Fatalf("dial error = %v", err)
	}
}

func adFixtureConfig(cfg ldap.Config) ldap.Config {
	cfg = cfg.Effective()
	cfg.Schema = ldap.SchemaAD
	cfg.GroupFilter = ""
	return cfg
}

func openFixture(t *testing.T, cfg ldap.Config, directory *ldaptest.Server) *ldap.Conn {
	t.Helper()
	t.Cleanup(directory.Wait)
	d, err := ldap.New(cfg, serviceSecret, ldap.Options{DialContext: directory.Dial, ValidateEndpoint: allowEndpoint})
	if err != nil {
		t.Fatal(err)
	}
	return connectService(t, d)
}

// connectService opens a session on d and binds the service account; the
// session is closed when the test ends.
func connectService(t *testing.T, d *ldap.Dir) *ldap.Conn {
	t.Helper()
	c, err := d.Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.BindService(t.Context()); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestBindAndLookup(t *testing.T) {
	t.Parallel()
	for _, mode := range []ldap.GroupMode{ldap.GroupsMemberOf, ldap.GroupsNested, ldap.GroupsSearch} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			alice := user(aliceLogin, "20261101000000Z", "CN=ENGINEERING,OU=GROUPS,DC=EXAMPLE")
			bob := user("bob", "20261101000000Z")
			bob.Attrs["employeeType"] = []string{"disabled"}
			f := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: serviceSecret}, alice, bob, group(teamDN, alice.DN))
			cfg := fixtureConfig()
			cfg.Groups, cfg.GroupBase = mode, groupBase
			if mode == ldap.GroupsNested {
				cfg = adFixtureConfig(cfg)
			}
			c := openFixture(t, cfg, f)
			if f.Binds(serviceDN) != 1 {
				t.Fatal("service bind did not reach the directory")
			}
			assertUserLookups(t, c, alice.DN)
			assertUserBinds(t, c, f, alice.DN)
		})
	}
}

func TestLookupEscapingAndUniqueness(t *testing.T) {
	t.Parallel()
	base := user("normal", "")
	other := user("other", "")
	third := user("third", "")
	for _, other := range []ldaptest.Entry{other, third} {
		other.Attrs[uidAttr] = []string{"normal"}
	}
	literal := user("literal", "")
	literal.Attrs[uidAttr] = []string{"*)(uid=*)"}
	c := openFixture(t, fixtureConfig(), ldaptest.New(
		ldaptest.Entry{DN: serviceDN, Password: serviceSecret}, base, other, third, literal,
	))
	for _, query := range []string{"normal", "*)(uid=*"} {
		if e, ok, err := lookupLogin(t.Context(), c, query, nil); e != nil || ok || err != nil {
			t.Fatalf("lookup %q got %v, %v, %v", query, e, ok, err)
		}
	}
	if e, ok, err := lookupLogin(t.Context(), c, "*)(uid=*)", nil); e == nil || !ok || err != nil || e.DN != literal.DN {
		t.Fatalf("literal lookup got %v, %v, %v", e, ok, err)
	}
}

func TestBinarySubject(t *testing.T) {
	t.Parallel()
	alice := user(aliceLogin, "")
	alice.Attrs["objectGUID"] = []string{"\x00\xff\x2a\x3f"}
	f := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: serviceSecret}, alice)
	cfg := fixtureConfig()
	cfg.IDAttr = "OBJECTGUID"
	c := openFixture(t, cfg, f)
	e, ok, err := lookupLogin(t.Context(), c, aliceLogin, nil)
	if err != nil || !ok || e.Subject != "00ff2a3f" {
		t.Fatalf("lookup got %v, %v, %v", e, ok, err)
	}
	got, ok, err := lookupSubject(t.Context(), c, "00FF2A3F", nil)
	if err != nil || !ok || got.DN != e.DN {
		t.Fatalf("binary lookup got %v, %v, %v", got, ok, err)
	}
	if got, err := c.FindSubject(t.Context(), "not-hex"); got != nil || !errors.Is(err, ldap.ErrInvalidSubject) {
		t.Fatalf("invalid binary lookup got %v, %v, %v", got, ok, err)
	}
}

func TestConfigDefaults(t *testing.T) {
	t.Parallel()
	effective := (ldap.Config{}).Effective()
	if effective.Schema != ldap.SchemaAD || effective.Groups != ldap.GroupsMemberOf || !effective.BinaryID ||
		effective.IDAttr != "objectGUID" || effective.GroupFilter != "(objectClass=group)" || effective.ChangeAttr != "whenChanged" || effective.PageSize != 500 {
		t.Fatalf("defaults: %+v", effective)
	}
	if got := (ldap.Config{Schema: ldap.SchemaOpenLDAP}).Effective().GroupFilter; got != "(objectClass=groupOfNames)" {
		t.Fatalf("OpenLDAP group filter: %q", got)
	}
}

func TestZeroDirectoryAndConnection(t *testing.T) {
	t.Parallel()
	var d ldap.Dir
	if _, err := d.Connect(t.Context()); !errors.Is(err, ldap.ErrConfig) {
		t.Fatalf("zero directory: %v", err)
	}
	var c ldap.Conn
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.TLSState(); ok {
		t.Fatal("zero connection reports TLS")
	}
	if err := c.BindService(t.Context()); !errors.Is(err, ldap.ErrUnavailable) {
		t.Fatalf("zero connection: %v", err)
	}
}

func TestEndpointPolicy(t *testing.T) {
	t.Parallel()
	cfg := fixtureConfig()
	if _, err := ldap.New(cfg, serviceSecret, ldap.Options{}); !errors.Is(err, ldap.ErrConfig) {
		t.Fatalf("plaintext without policy: %v", err)
	}
	refused := errEndpointRefused
	directory, err := ldap.New(cfg, serviceSecret, ldap.Options{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			t.Error("denied endpoint reached the dialer")
			return nil, refused
		},
		ValidateEndpoint: func(_ context.Context, ep ldap.Endpoint) error {
			if ep.Host != "directory.example.invalid" || ep.Address != "directory.example.invalid:389" ||
				ep.Transport != ldap.TransportPlaintext {
				t.Errorf("endpoint %+v", ep)
			}
			return refused
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := directory.Connect(t.Context()); !errors.Is(err, ldap.ErrConfig) || !errors.Is(err, refused) {
		t.Fatalf("policy denial: %v", err)
	}
}

func TestInvalidConfig(t *testing.T) {
	t.Parallel()
	cfg := fixtureConfig()
	for _, url := range []string{"ldap://", "ldap://directory.example.invalid#x", "ldap://user:secret@directory.example.invalid", "ldap://directory.example.invalid/dc=example"} {
		cfg.URLs = []string{url}
		if _, err := ldap.New(cfg, serviceSecret, ldap.Options{ValidateEndpoint: allowEndpoint}); !errors.Is(err, ldap.ErrConfig) {
			t.Errorf("URL %q: %v", url, err)
		}
	}
	cfg = fixtureConfig()
	cfg.LoginAttr = "uid)(uid=*"
	if _, err := ldap.New(cfg, serviceSecret, ldap.Options{ValidateEndpoint: allowEndpoint}); !errors.Is(err, ldap.ErrConfig) {
		t.Fatalf("attribute injection: %v", err)
	}
}

func TestSecureTransports(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)
	serverCert, ca := certificate(t, now)
	for _, mode := range []ldap.Transport{ldap.TransportLDAPS, ldap.TransportStartTLS} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			for _, expired := range []bool{false, true} {
				assertSecureTransport(t, mode, expired, now, serverCert, ca)
			}
		})
	}
}

func certificate(t *testing.T, now time.Time) (tls.Certificate, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"certificate.example.invalid"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv},
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestInterruptedRequestReleasesSlot(t *testing.T) {
	t.Parallel()
	for _, step := range []string{"cancel", "close"} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			pipes := make(chan net.Conn, 2)
			dir, err := ldap.New(fixtureConfig(), serviceSecret, ldap.Options{
				MaxConns: 1, ValidateEndpoint: allowEndpoint, DialContext: func(context.Context, string, string) (net.Conn, error) {
					client, server := net.Pipe()
					pipes <- server
					t.Cleanup(func() { _ = server.Close() })
					return client, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			c, err := dir.Connect(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			server := <-pipes
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan error, 1)
			go func() { result <- c.BindService(ctx) }()
			if _, err := ber.ReadPacket(server); err != nil {
				t.Fatal(err)
			}
			interruptRequest(t, c, cancel, result, step)
			if err := c.BindService(t.Context()); !errors.Is(err, ldap.ErrUnavailable) {
				t.Fatalf("interrupted connection remains open: %v", err)
			}
			c2, err := dir.Connect(t.Context())
			if err != nil {
				t.Fatalf("slot not released: %v", err)
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			if err := c2.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestEndpointValidationCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dir, err := ldap.New(fixtureConfig(), serviceSecret, ldap.Options{
		ValidateEndpoint: func(context.Context, ldap.Endpoint) error {
			cancel()
			return errDialRefused
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = dir.Connect(ctx)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, ldap.ErrDialTimeout) || !errors.Is(err, errDialRefused) {
		t.Fatalf("validation cancellation: %v", err)
	}
}

func TestDialFailureReleasesSlot(t *testing.T) {
	t.Parallel()
	refused := errDialRefused
	attempts := 0
	f := ldaptest.New()
	t.Cleanup(f.Wait)
	dir, err := ldap.New(fixtureConfig(), serviceSecret, ldap.Options{
		MaxConns: 1, ValidateEndpoint: allowEndpoint,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			attempts++
			if attempts == 1 {
				return nil, refused
			}
			return f.Dial(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.Connect(t.Context()); !errors.Is(err, ldap.ErrUnavailable) || !errors.Is(err, refused) {
		t.Fatalf("dial failure: %v", err)
	}
	conn, err := dir.Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := dir.Connect(ctx); !errors.Is(err, context.Canceled) || !errors.Is(err, ldap.ErrDialTimeout) || !errors.Is(err, ldap.ErrUnavailable) {
		t.Fatalf("pending connect cancellation: %v", err)
	}
	if attempts != 2 {
		t.Fatal("dialer ran without a connection slot")
	}
}

type closeErrorConn struct {
	net.Conn
	err error
}

func (c closeErrorConn) Close() error {
	_ = c.Conn.Close()
	return c.err
}

func TestCloseReturnsSocketErrorAndReleasesSlot(t *testing.T) {
	t.Parallel()
	f := ldaptest.New()
	t.Cleanup(f.Wait)
	closeErr := errSocketClose
	dir, err := ldap.New(fixtureConfig(), serviceSecret, ldap.Options{
		MaxConns: 1, ValidateEndpoint: allowEndpoint,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			raw, err := f.Dial(ctx, network, address)
			if err != nil {
				return nil, fmt.Errorf("dial fixture: %w", err)
			}
			return closeErrorConn{Conn: raw, err: closeErr}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		conn, err := dir.Connect(t.Context())
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		first := conn.Close()
		if !errors.Is(first, ldap.ErrUnavailable) || !errors.Is(first, closeErr) || !errors.Is(conn.Close(), first) {
			t.Fatalf("close = %v", first)
		}
	}
}

func TestSearchRejectsContinuationReferences(t *testing.T) {
	t.Parallel()
	alice := user(aliceLogin, "")
	f := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: serviceSecret}, alice)
	f.SetReference("ldap://other.example.invalid/ou=people,dc=example")
	t.Cleanup(f.Wait)
	var destinations []string
	dir, err := ldap.New(fixtureConfig(), serviceSecret, ldap.Options{
		ValidateEndpoint: func(_ context.Context, e ldap.Endpoint) error {
			destinations = append(destinations, e.Host)
			return nil
		},
		DialContext: f.Dial,
	})
	if err != nil {
		t.Fatal(err)
	}
	c := connectService(t, dir)
	assertReferenceLookups(t, c)
	pulled, err := c.Pull(t.Context(), ldap.PullOptions{})
	if !errors.Is(err, ldap.ErrReferral) || len(pulled.Entries) != 0 {
		t.Fatalf("paged entries alongside reference = %+v, %v", pulled, err)
	}
	if !slices.Equal(destinations, []string{"directory.example.invalid"}) {
		t.Fatalf("destinations = %v", destinations)
	}
}

func TestEndpointPolicyCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d, err := ldap.New(fixtureConfig(), serviceSecret, ldap.Options{
		ValidateEndpoint: func(ctx context.Context, _ ldap.Endpoint) error {
			cancel()
			return ctx.Err()
		},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			t.Error("dial ran after cancellation")
			return nil, context.Canceled
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Connect(ctx); !errors.Is(err, ldap.ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("endpoint policy cancellation = %v", err)
	}
}

const (
	userSecret    = "user-secret"
	serviceSecret = "service-secret"
)

var errEndpointRefused = errors.New("directory is outside the allowed destinations")

var errDialRefused = errors.New("dial refused")

var errSocketClose = errors.New("injected close error")

const (
	objectClassAttr = "objectClass"
)

func assertUserBinds(t *testing.T, c *ldap.Conn, f *ldaptest.Server, dn string) {
	t.Helper()
	ctx := t.Context()
	if err := c.BindUser(ctx, dn, userSecret); err != nil {
		t.Fatal(err)
	}
	if err := c.BindUser(ctx, dn, "bad"); !errors.Is(err, ldap.ErrCredentials) || !errors.Is(err, ldap.ErrUserCredentials) {
		t.Fatalf("bad password: %v", err)
	}
	binds := f.Binds(dn)
	for _, pair := range [][2]string{{dn, ""}, {"", userSecret}, {" ", userSecret}} {
		if err := c.BindUser(ctx, pair[0], pair[1]); !errors.Is(err, ldap.ErrCredentials) || !errors.Is(err, ldap.ErrEmptyBind) {
			t.Fatalf("empty credentials: %v", err)
		}
	}
	if f.Binds(dn) != binds || f.Binds("") != 0 || f.Binds(" ") != 0 {
		t.Fatal("empty credentials reached a bind")
	}
}

func assertSecureTransport(t *testing.T, mode ldap.Transport, expired bool, now time.Time, serverCert tls.Certificate, ca string) {
	t.Helper()
	f := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: serviceSecret})
	t.Cleanup(f.Wait)
	serverTLS := &tls.Config{Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS12}
	cfg := fixtureConfig()
	cfg.Plaintext, cfg.CAPEM, cfg.ServerName = false, ca, "certificate.example.invalid"
	dial := f.Dial
	if mode == ldap.TransportLDAPS {
		cfg.URLs = []string{"ldaps://directory.example.invalid"}
		dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr != "directory.example.invalid:636" {
				t.Errorf("LDAPS address %q", addr)
			}
			return f.DialTLS(ctx, serverTLS)
		}
	} else {
		f.SetStartTLS(serverTLS)
	}
	clock := now
	if expired {
		clock = now.Add(2 * time.Hour)
	}
	dir, err := ldap.New(cfg, serviceSecret, ldap.Options{DialContext: dial,
		Now: func() time.Time { return clock }, ValidateEndpoint: func(_ context.Context, e ldap.Endpoint) error {
			if e.Transport != mode {
				t.Errorf("transport %q, want %q", e.Transport, mode)
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	assertTLSConnection(t, dir, expired)
}

func assertTLSConnection(t *testing.T, dir *ldap.Dir, expired bool) {
	t.Helper()
	conn, err := dir.Connect(t.Context())
	if expired {
		if !errors.Is(err, ldap.ErrUnavailable) {
			if conn != nil {
				_ = conn.Close()
			}
			t.Fatalf("expired certificate: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	state, ok := conn.TLSState()
	if !ok || len(state.VerifiedChains) == 0 {
		t.Fatal("no authenticated TLS peer state")
	}
	if err := conn.BindService(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func interruptRequest(t *testing.T, c *ldap.Conn, cancel context.CancelFunc, result <-chan error, step string) {
	t.Helper()
	if step == "cancel" {
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) || !errors.Is(err, ldap.ErrUnavailable) {
			t.Fatalf("request cancellation: %v", err)
		}
	} else {
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-result; !errors.Is(err, ldap.ErrUnavailable) {
			t.Fatalf("concurrent close: %v", err)
		}
	}
}

func assertReferenceLookups(t *testing.T, c *ldap.Conn) {
	t.Helper()
	entry, found, err := lookupLogin(t.Context(), c, aliceLogin, nil)
	if !errors.Is(err, ldap.ErrReferral) || found || entry != nil {
		t.Fatalf("entry alongside reference = %+v, %t, %v", entry, found, err)
	}
	entry, found, err = lookupLogin(t.Context(), c, "absent", nil)
	if !errors.Is(err, ldap.ErrReferral) || found || entry != nil {
		t.Fatalf("reference only = %+v, %t, %v", entry, found, err)
	}
}

func assertUserLookups(t *testing.T, c *ldap.Conn, dn string) {
	t.Helper()
	ctx := t.Context()
	got, ok, err := lookupLogin(ctx, c, aliceLogin, []string{teamDN})
	if err != nil || !ok {
		t.Fatalf("lookup got %v, %v, %v", got, ok, err)
	}
	if got.DN != dn || got.Subject != "uuid-alice" || got.Login != aliceLogin ||
		got.Email != "alice@example.invalid" || !got.Active || !slices.Equal(got.Groups, []string{teamDN}) {
		t.Fatalf("user %+v", got)
	}
	assertInactiveUserLookup(t, c)
}

func assertInactiveUserLookup(t *testing.T, c *ldap.Conn) {
	t.Helper()
	ctx := t.Context()
	got, ok, err := lookupSubject(ctx, c, "uuid-bob", []string{teamDN})
	if err != nil || !ok || got.Active || len(got.Groups) != 0 {
		t.Fatalf("inactive user got %v, %v, %v", got, ok, err)
	}
}

func lookupLogin(ctx context.Context, c *ldap.Conn, key string, groups []string) (*ldap.Entry, bool, error) {
	entry, err := c.FindLogin(ctx, key)
	return completeLookup(ctx, c, entry, groups, err)
}

func lookupSubject(ctx context.Context, c *ldap.Conn, key string, groups []string) (*ldap.Entry, bool, error) {
	entry, err := c.FindSubject(ctx, key)
	return completeLookup(ctx, c, entry, groups, err)
}

func completeLookup(ctx context.Context, c *ldap.Conn, entry *ldap.Entry, groups []string, err error) (*ldap.Entry, bool, error) {
	if errors.Is(err, ldap.ErrCredentials) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if err := c.Complete(ctx, entry, groups); err != nil {
		return nil, false, fmt.Errorf("complete lookup: %w", err)
	}
	return entry, true, nil
}

func TestOrderedDirectoryEndpoints(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		reachable   bool
		startTLS    bool
		primaryOnly bool
		want        ldap.CodeError
		attempts    []int
	}{
		{name: "fallback on dial", attempts: []int{0, 1}},
		{name: "primary only", primaryOnly: true, want: ldap.ErrDialFailed, attempts: []int{0}},
		{name: "wrong service credentials", reachable: true, want: ldap.ErrServiceCredentials, attempts: []int{0}},
		{name: "StartTLS rejected", reachable: true, startTLS: true, want: ldap.ErrStartTLSFailed, attempts: []int{0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := fixtureConfig()
			cfg.URLs = []string{"ldap://primary.example.invalid", "ldap://replica.example.invalid"}
			cfg.Plaintext = !tc.startTLS
			primary := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: "different"})
			replica := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: serviceSecret})
			t.Cleanup(primary.Wait)
			t.Cleanup(replica.Wait)
			var attempts []int
			d, err := ldap.New(cfg, serviceSecret, ldap.Options{DialEndpoint: func(ctx context.Context, ep ldap.Endpoint) (net.Conn, error) {
				attempts = append(attempts, ep.Index)
				if ep.Index == 1 {
					return replica.Dial(ctx, "tcp", ep.Address)
				}
				if tc.reachable {
					return primary.Dial(ctx, "tcp", ep.Address)
				}
				return nil, errEndpointRefused
			}})
			if err != nil {
				t.Fatal(err)
			}
			c, err := d.ConnectService(t.Context(), tc.primaryOnly)
			if c != nil {
				t.Cleanup(func() { _ = c.Close() })
			}
			if !slices.Equal(attempts, tc.attempts) {
				t.Fatalf("attempts = %v, want %v", attempts, tc.attempts)
			}
			assertEndpoint(t, c, err, cfg.URLs, tc.want)
		})
	}
}

func assertEndpoint(t *testing.T, c *ldap.Conn, err error, urls []string, want ldap.CodeError) {
	t.Helper()
	if want == "" {
		if err != nil || c == nil || c.Endpoint().URL != urls[1] || c.Endpoint().Index != 1 {
			t.Fatalf("replica connection = %+v, %v", c, err)
		}
		return
	}
	detail, ok := errors.AsType[*ldap.Error](err)
	if c != nil || !errors.Is(err, want) || !ok || detail.Endpoint.URL != urls[0] {
		t.Fatalf("primary connection = %+v, %v", c, err)
	}
}
