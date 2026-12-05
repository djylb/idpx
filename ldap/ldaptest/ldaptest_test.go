//go:build !js && !wasip1

package ldaptest_test

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/djylb/idpx/ldap"
	"github.com/djylb/idpx/ldap/ldaptest"
)

func TestServeOverTCP(t *testing.T) {
	srv := ldaptest.New(
		ldaptest.Entry{DN: "cn=svc,dc=x", Password: "svcpw"},
		ldaptest.Entry{DN: "uid=alice,ou=people,dc=x", Password: "pw", Attrs: map[string][]string{
			"objectClass": {"inetOrgPerson"}, "uid": {"alice"}, "entryUUID": {"7d1c"},
		}},
	)
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(srv.Wait)
	t.Cleanup(func() { _ = l.Close() })
	go srv.Serve(l)

	dir, err := ldap.New(ldap.Config{URL: "ldap://" + l.Addr().String(), Plaintext: true, Schema: ldap.SchemaOpenLDAP,
		BindDN: "cn=svc,dc=x", UserBase: "ou=people,dc=x"}, "svcpw", ldap.Options{
		ValidateEndpoint: func(_ context.Context, _ ldap.Endpoint) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dir.Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.BindService(t.Context()); err != nil {
		t.Fatal(err)
	}
	e, ok, err := conn.FindLogin(t.Context(), "alice", nil)
	if err != nil || !ok || e.Subject != "7d1c" {
		t.Fatalf("FindLogin = %+v, %v, %v", e, ok, err)
	}
	if err := conn.BindUser(t.Context(), e.DN, "nope"); !errors.Is(err, ldap.ErrCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	if srv.Binds(e.DN) != 1 || srv.Binds("cn=svc,dc=x") != 1 {
		t.Fatalf("binds: user %d, service %d", srv.Binds(e.DN), srv.Binds("cn=svc,dc=x"))
	}
}

func TestFailSearch(t *testing.T) {
	srv := ldaptest.New(ldaptest.Entry{DN: "cn=svc,dc=x", Password: "svcpw"})
	srv.FailSearch(true)
	dir, err := ldap.New(ldap.Config{URL: "ldap://directory.example", Plaintext: true, Schema: ldap.SchemaOpenLDAP,
		BindDN: "cn=svc,dc=x", UserBase: "ou=people,dc=x"}, "svcpw", ldap.Options{
		DialContext:      srv.Dial,
		ValidateEndpoint: func(_ context.Context, _ ldap.Endpoint) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Wait)
	conn, err := dir.Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.BindService(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := conn.FindLogin(t.Context(), "alice", nil); err == nil {
		t.Fatal("search succeeded while failing")
	}
	srv.FailSearch(false)
	if _, ok, err := conn.FindLogin(t.Context(), "alice", nil); err != nil || ok {
		t.Fatalf("after recovery: %v, %v", ok, err)
	}
}
