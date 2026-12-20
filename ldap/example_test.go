package ldap_test

import (
	"context"
	"errors"
	"fmt"

	"github.com/djylb/idpx/ldap"
	"github.com/djylb/idpx/ldap/ldaptest"
)

// Look a user up with the service account, then verify the user's password
// with a bind. The directory is an in-memory ldaptest server reached through an
// injected dialer, so the example needs no network. Real programs use
// ldaps:// or StartTLS and leave Plaintext off.
func Example() {
	const userDN = "uid=alice,ou=people,dc=example"
	fake := ldaptest.New(
		ldaptest.Entry{DN: "cn=lookup,dc=example", Password: "service-secret"},
		ldaptest.Entry{DN: userDN, Password: "alice-secret", Attrs: map[string][]string{
			objectClassAttr: {"inetOrgPerson"}, uidAttr: {aliceLogin}, "entryUUID": {"7d1c"}, "mail": {"alice@example.com"},
		}},
	)
	dir, err := ldap.New(ldap.Config{
		URLs:      []string{"ldap://directory.example"},
		Plaintext: true,
		Schema:    ldap.SchemaOpenLDAP,
		BindDN:    "cn=lookup,dc=example",
		UserBase:  "ou=people,dc=example",
	}, "service-secret", ldap.Options{
		DialContext:      fake.Dial,
		ValidateEndpoint: func(context.Context, ldap.Endpoint) error { return nil },
	})
	if err != nil {
		fmt.Println(err)
		return
	}

	ctx := context.Background()
	conn, err := dir.Connect(ctx)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = conn.Close() }()

	if err := conn.BindService(ctx); err != nil {
		fmt.Println(err)
		return
	}
	found, err := conn.FindLogin(ctx, aliceLogin)
	if err != nil {
		fmt.Println(err)
		return
	}
	if err := conn.Complete(ctx, found, nil); err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(found.DN, found.Subject, found.Email, found.Active)

	err = conn.BindUser(ctx, found.DN, "wrong")
	fmt.Println(errors.Is(err, ldap.ErrCredentials))
	fmt.Println(conn.BindUser(ctx, found.DN, "alice-secret"))
	// Output:
	// uid=alice,ou=people,dc=example 7d1c alice@example.com true
	// true
	// <nil>
}
