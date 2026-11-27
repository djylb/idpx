package ldap

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

const (
	usersBase = "ou=people,dc=example"
	groupBase = "ou=groups,dc=example"
	teamDN    = "cn=engineering," + groupBase
	serviceDN = "cn=reader,dc=example"
)

func user(login, stamp string, groups ...string) fakeEntry {
	attrs := map[string][]string{
		"objectClass": {"inetOrgPerson"}, "uid": {login}, "entryUUID": {"uuid-" + login},
		"mail": {login + "@example.invalid"}, "modifyTimestamp": {stamp},
	}
	if len(groups) != 0 {
		attrs["memberOf"] = groups
	}
	return fakeEntry{DN: "uid=" + login + "," + usersBase, Attrs: attrs, Password: "user-secret"}
}

func group(dn string, members ...string) fakeEntry {
	return fakeEntry{DN: dn, Attrs: map[string][]string{
		"objectClass": {"groupOfNames"},
		"member":      members,
	}}
}

func allowEndpoint(context.Context, Endpoint) error { return nil }

func fixtureConfig() Config {
	return Config{
		URL: "ldap://directory.example.invalid", Plaintext: true, Schema: SchemaOpenLDAP,
		BindDN: serviceDN, UserBase: usersBase, ActiveFilter: "(!(employeeType=disabled))", PageSize: 2,
	}
}

func adFixtureConfig(cfg Config) Config {
	cfg = cfg.Effective()
	cfg.Schema = SchemaAD
	cfg.GroupFilter = ""
	return cfg
}

func openFixture(t *testing.T, cfg Config, directory *fakeDirectory) *Conn {
	t.Helper()
	t.Cleanup(directory.wg.Wait)
	d, err := New(cfg, "service-secret", Options{DialContext: directory.dial, ValidateEndpoint: allowEndpoint})
	if err != nil {
		t.Fatal(err)
	}
	return connectService(t, d)
}

// connectService opens a session on d and binds the service account; the
// session is closed when the test ends.
func connectService(t *testing.T, d *Dir) *Conn {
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
	for _, mode := range []GroupMode{GroupsMemberOf, GroupsNested, GroupsSearch} {
		t.Run(string(mode), func(t *testing.T) {
			ctx := t.Context()
			alice := user("alice", "20261101000000Z", "CN=ENGINEERING,OU=GROUPS,DC=EXAMPLE")
			bob := user("bob", "20261101000000Z")
			bob.Attrs["employeeType"] = []string{"disabled"}
			f := newFakeDirectory(fakeEntry{DN: serviceDN, Password: "service-secret"}, alice, bob, group(teamDN, alice.DN))
			cfg := fixtureConfig()
			cfg.Groups, cfg.GroupBase = mode, groupBase
			if mode == GroupsNested {
				cfg = adFixtureConfig(cfg)
			}
			c := openFixture(t, cfg, f)
			if f.bindCount(serviceDN) != 1 {
				t.Fatal("service bind did not reach the directory")
			}
			got, ok, err := c.FindLogin(ctx, "alice", []string{teamDN})
			if err != nil || !ok {
				t.Fatalf("lookup got %v, %v, %v", got, ok, err)
			}
			if got.DN != alice.DN || got.Subject != "uuid-alice" || got.Login != "alice" ||
				got.Email != "alice@example.invalid" || !got.Active || !slices.Equal(got.Groups, []string{teamDN}) {
				t.Fatalf("user %+v", got)
			}
			got, ok, err = c.FindSubject(ctx, "uuid-bob", []string{teamDN})
			if err != nil || !ok || got.Active || len(got.Groups) != 0 {
				t.Fatalf("inactive user got %v, %v, %v", got, ok, err)
			}
			if err := c.BindUser(ctx, alice.DN, "user-secret"); err != nil {
				t.Fatal(err)
			}
			if err := c.BindUser(ctx, alice.DN, "bad"); !errors.Is(err, ErrCredentials) {
				t.Fatalf("bad password: %v", err)
			}
			binds := f.bindCount(alice.DN)
			for _, pair := range [][2]string{{alice.DN, ""}, {"", "user-secret"}, {" ", "user-secret"}} {
				if err := c.BindUser(ctx, pair[0], pair[1]); !errors.Is(err, ErrCredentials) {
					t.Fatalf("empty credentials: %v", err)
				}
			}
			if f.bindCount(alice.DN) != binds || f.bindCount("") != 0 || f.bindCount(" ") != 0 {
				t.Fatal("empty credentials reached a bind")
			}
		})
	}
}

func TestLookupEscapingAndUniqueness(t *testing.T) {
	base := user("normal", "")
	other := user("other", "")
	third := user("third", "")
	for _, other := range []fakeEntry{other, third} {
		other.Attrs["uid"] = []string{"normal"}
	}
	literal := user("literal", "")
	literal.Attrs["uid"] = []string{"*)(uid=*)"}
	c := openFixture(t, fixtureConfig(), newFakeDirectory(
		fakeEntry{DN: serviceDN, Password: "service-secret"}, base, other, third, literal,
	))
	for _, query := range []string{"normal", "*)(uid=*"} {
		if e, ok, err := c.FindLogin(t.Context(), query, nil); e != nil || ok || err != nil {
			t.Fatalf("lookup %q got %v, %v, %v", query, e, ok, err)
		}
	}
	if e, ok, err := c.FindLogin(t.Context(), "*)(uid=*)", nil); e == nil || !ok || err != nil || e.DN != literal.DN {
		t.Fatalf("literal lookup got %v, %v, %v", e, ok, err)
	}
}

func TestBinarySubject(t *testing.T) {
	alice := user("alice", "")
	alice.Attrs["objectGUID"] = []string{"\x00\xff\x2a\x3f"}
	f := newFakeDirectory(fakeEntry{DN: serviceDN, Password: "service-secret"}, alice)
	cfg := fixtureConfig()
	cfg.IDAttr = "OBJECTGUID"
	c := openFixture(t, cfg, f)
	e, ok, err := c.FindLogin(t.Context(), "alice", nil)
	if err != nil || !ok || e.Subject != "00ff2a3f" {
		t.Fatalf("lookup got %v, %v, %v", e, ok, err)
	}
	got, ok, err := c.FindSubject(t.Context(), "00FF2A3F", nil)
	if err != nil || !ok || got.DN != e.DN {
		t.Fatalf("binary lookup got %v, %v, %v", got, ok, err)
	}
	if got, ok, err := c.FindSubject(t.Context(), "not-hex", nil); got != nil || ok || err != nil {
		t.Fatalf("invalid binary lookup got %v, %v, %v", got, ok, err)
	}
}

func TestConfigAndPolicy(t *testing.T) {
	effective := (Config{}).Effective()
	if effective.Schema != SchemaAD || effective.Groups != GroupsMemberOf || !effective.BinaryID ||
		effective.IDAttr != "objectGUID" || effective.GroupFilter != "(objectClass=group)" || effective.ChangeAttr != "whenChanged" || effective.PageSize != 500 {
		t.Fatalf("defaults: %+v", effective)
	}
	if got := (Config{Schema: SchemaOpenLDAP}).Effective().GroupFilter; got != "(objectClass=groupOfNames)" {
		t.Fatalf("OpenLDAP group filter: %q", got)
	}
	var d Dir
	if _, err := d.Connect(t.Context()); !errors.Is(err, ErrConfig) {
		t.Fatalf("zero directory: %v", err)
	}
	var c Conn
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.TLSState(); ok {
		t.Fatal("zero connection reports TLS")
	}
	if err := c.BindService(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("zero connection: %v", err)
	}
	cfg := fixtureConfig()
	if _, err := New(cfg, "service-secret", Options{}); !errors.Is(err, ErrConfig) {
		t.Fatalf("plaintext without policy: %v", err)
	}
	refused := errors.New("directory is outside the allowed destinations")
	directory, err := New(cfg, "service-secret", Options{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			t.Error("denied endpoint reached the dialer")
			return nil, refused
		},
		ValidateEndpoint: func(_ context.Context, ep Endpoint) error {
			if ep.Host != "directory.example.invalid" || ep.Address != "directory.example.invalid:389" ||
				ep.Transport != TransportPlaintext {
				t.Errorf("endpoint %+v", ep)
			}
			return refused
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := directory.Connect(t.Context()); !errors.Is(err, ErrConfig) || !errors.Is(err, refused) {
		t.Fatalf("policy denial: %v", err)
	}

	for _, url := range []string{"ldap://", "ldap://directory.example.invalid#x", "ldaps://directory.example.invalid", "ldap://user:secret@directory.example.invalid", "ldap://directory.example.invalid/dc=example"} {
		cfg.URL = url
		if _, err := New(cfg, "service-secret", Options{ValidateEndpoint: allowEndpoint}); !errors.Is(err, ErrConfig) {
			t.Errorf("URL %q: %v", url, err)
		}
	}
	cfg = fixtureConfig()
	cfg.Groups = GroupsNested
	if _, err := New(cfg, "service-secret", Options{ValidateEndpoint: allowEndpoint}); !errors.Is(err, ErrConfig) {
		t.Fatalf("OpenLDAP nested groups: %v", err)
	}
	cfg = fixtureConfig()
	cfg.LoginAttr = "uid)(uid=*"
	if _, err := New(cfg, "service-secret", Options{ValidateEndpoint: allowEndpoint}); !errors.Is(err, ErrConfig) {
		t.Fatalf("attribute injection: %v", err)
	}
}

func TestSecureTransports(t *testing.T) {
	now := time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)
	serverCert, ca := certificate(t, now)
	for _, mode := range []Transport{TransportLDAPS, TransportStartTLS} {
		t.Run(string(mode), func(t *testing.T) {
			for _, expired := range []bool{false, true} {
				f := newFakeDirectory(fakeEntry{DN: serviceDN, Password: "service-secret"})
				t.Cleanup(f.wg.Wait)
				serverTLS := &tls.Config{Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS12}
				cfg := fixtureConfig()
				cfg.Plaintext, cfg.CAPEM, cfg.ServerName = false, ca, "certificate.example.invalid"
				dial := f.dial
				if mode == TransportLDAPS {
					cfg.URL = "ldaps://directory.example.invalid"
					dial = func(_ context.Context, _, addr string) (net.Conn, error) {
						if addr != "directory.example.invalid:636" {
							t.Errorf("LDAPS address %q", addr)
						}
						client, server := net.Pipe()
						f.wg.Go(func() {
							// Close the pipe on server exit to unblock the client.
							defer func() { _ = server.Close() }()
							f.conn(tls.Server(server, serverTLS))
						})
						return client, nil
					}
				} else {
					f.tls = serverTLS
				}
				clock := now
				if expired {
					clock = now.Add(2 * time.Hour)
				}
				dir, err := New(cfg, "service-secret", Options{DialContext: dial,
					Now: func() time.Time { return clock }, ValidateEndpoint: func(_ context.Context, e Endpoint) error {
						if e.Transport != mode {
							t.Errorf("transport %q, want %q", e.Transport, mode)
						}
						return nil
					}})
				if err != nil {
					t.Fatal(err)
				}
				conn, err := dir.Connect(t.Context())
				if expired {
					if !errors.Is(err, ErrUnavailable) {
						if conn != nil {
							_ = conn.Close()
						}
						t.Fatalf("expired certificate: %v", err)
					}
					continue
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
	for _, step := range []string{"cancel", "close"} {
		t.Run(step, func(t *testing.T) {
			pipes := make(chan net.Conn, 2)
			dir, err := New(fixtureConfig(), "service-secret", Options{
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
			if step == "cancel" {
				cancel()
				if err := <-result; !errors.Is(err, context.Canceled) || !errors.Is(err, ErrUnavailable) {
					t.Fatalf("request cancellation: %v", err)
				}
			} else {
				if err := c.Close(); err != nil {
					t.Fatal(err)
				}
				if err := <-result; !errors.Is(err, ErrUnavailable) {
					t.Fatalf("concurrent close: %v", err)
				}
			}
			if err := c.BindService(t.Context()); !errors.Is(err, ErrUnavailable) {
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

func TestDialFailureReleasesSlot(t *testing.T) {
	refused := errors.New("dial refused")
	attempts := 0
	f := newFakeDirectory()
	t.Cleanup(f.wg.Wait)
	dir, err := New(fixtureConfig(), "service-secret", Options{
		MaxConns: 1, ValidateEndpoint: allowEndpoint,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			attempts++
			if attempts == 1 {
				return nil, refused
			}
			return f.dial(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.Connect(t.Context()); !errors.Is(err, ErrUnavailable) || !errors.Is(err, refused) {
		t.Fatalf("dial failure: %v", err)
	}
	conn, err := dir.Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := dir.Connect(ctx); !errors.Is(err, context.Canceled) || !errors.Is(err, ErrUnavailable) {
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
	f := newFakeDirectory()
	t.Cleanup(f.wg.Wait)
	closeErr := errors.New("injected close error")
	dir, err := New(fixtureConfig(), "service-secret", Options{
		MaxConns: 1, ValidateEndpoint: allowEndpoint,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			raw, err := f.dial(ctx, network, address)
			if err != nil {
				return nil, err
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
		if !errors.Is(first, ErrUnavailable) || !errors.Is(first, closeErr) || !errors.Is(conn.Close(), first) {
			t.Fatalf("close = %v", first)
		}
	}
}

func TestSearchIgnoresContinuationReferences(t *testing.T) {
	alice := user("alice", "")
	f := newFakeDirectory(fakeEntry{DN: serviceDN, Password: "service-secret"}, alice)
	f.reference = true
	t.Cleanup(f.wg.Wait)
	var destinations []string
	dir, err := New(fixtureConfig(), "service-secret", Options{
		ValidateEndpoint: func(_ context.Context, e Endpoint) error {
			destinations = append(destinations, e.Host)
			return nil
		},
		DialContext: f.dial,
	})
	if err != nil {
		t.Fatal(err)
	}
	c := connectService(t, dir)
	entry, found, err := c.FindLogin(t.Context(), "alice", nil)
	if err != nil || !found || entry.DN != alice.DN {
		t.Fatalf("entry alongside reference = %+v, %t, %v", entry, found, err)
	}
	entry, found, err = c.FindLogin(t.Context(), "absent", nil)
	if err != nil || found || entry != nil {
		t.Fatalf("reference only = %+v, %t, %v", entry, found, err)
	}
	pulled, err := c.Pull(t.Context(), PullOptions{})
	if err != nil || len(pulled.Entries) != 1 || pulled.Entries[0].DN != alice.DN {
		t.Fatalf("paged entries alongside reference = %+v, %v", pulled, err)
	}
	if !slices.Equal(destinations, []string{"directory.example.invalid"}) {
		t.Fatalf("destinations = %v", destinations)
	}
}

func TestEndpointPolicyCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d, err := New(fixtureConfig(), "service-secret", Options{
		ValidateEndpoint: func(ctx context.Context, _ Endpoint) error {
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
	if _, err := d.Connect(ctx); !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("endpoint policy cancellation = %v", err)
	}
}
