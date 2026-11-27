package ldap_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/djylb/idpx/ldap"
)

// fakeDirectory is a minimal in-memory LDAP server. It answers simple binds
// and subtree searches whose filter holds a uid equality, which is all the
// example needs.
type fakeDirectory struct {
	passwords map[string]string // DN to password
	attrs     map[string]map[string]string
}

func (d *fakeDirectory) dial(context.Context, string, string) (net.Conn, error) {
	client, server := net.Pipe()
	go d.serve(server)
	return client, nil
}

func (d *fakeDirectory) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	for {
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, req := p.Children[0].Value, p.Children[1]
		switch uint64(req.Tag) {
		case 0: // bind
			dn, pw := req.Children[1].Data.String(), req.Children[2].Data.String()
			code := int64(49) // invalid credentials
			if want, ok := d.passwords[dn]; ok && want == pw {
				code = 0
			}
			_, _ = c.Write(result(id, 1, code).Bytes())
		case 3: // search
			uid := uidIn(req.Children[6])
			for dn, attrs := range d.attrs {
				if attrs["uid"] == uid {
					_, _ = c.Write(entry(id, dn, attrs).Bytes())
				}
			}
			_, _ = c.Write(result(id, 5, 0).Bytes())
		default: // unbind and anything else
			return
		}
	}
}

// uidIn finds the value of the uid equality in a filter.
func uidIn(f *ber.Packet) string {
	switch uint64(f.Tag) {
	case 0: // and
		for _, c := range f.Children {
			if v := uidIn(c); v != "" {
				return v
			}
		}
	case 3: // equality
		if strings.EqualFold(f.Children[0].Data.String(), "uid") {
			return f.Children[1].Data.String()
		}
	}
	return ""
}

func message(id any) *ber.Packet {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "message")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
	return p
}

func octets(s string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s, "")
}

func result(id any, tag ber.Tag, code int64) *ber.Packet {
	p := message(id)
	r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "result")
	r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "code"))
	r.AppendChild(octets(""))
	r.AppendChild(octets(""))
	p.AppendChild(r)
	return p
}

func entry(id any, dn string, attrs map[string]string) *ber.Packet {
	p := message(id)
	r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "entry")
	r.AppendChild(octets(dn))
	list := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attrs")
	for k, v := range attrs {
		a := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attr")
		a.AppendChild(octets(k))
		vals := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "vals")
		vals.AppendChild(octets(v))
		a.AppendChild(vals)
		list.AppendChild(a)
	}
	r.AppendChild(list)
	p.AppendChild(r)
	return p
}

// Look a user up with the service account, then verify the user's password
// with a bind. The directory is an in-memory fake reached through an
// injected dialer, so the example needs no network. Real programs use
// ldaps:// or StartTLS and leave Plaintext off.
func Example() {
	const userDN = "uid=alice,ou=people,dc=example"
	fake := &fakeDirectory{
		passwords: map[string]string{
			"cn=lookup,dc=example": "service-secret",
			userDN:                 "alice-secret",
		},
		attrs: map[string]map[string]string{
			userDN: {"uid": "alice", "entryUUID": "7d1c", "mail": "alice@example.com"},
		},
	}
	dir, err := ldap.New(ldap.Config{
		URL:       "ldap://directory.example",
		Plaintext: true,
		Schema:    ldap.SchemaOpenLDAP,
		BindDN:    "cn=lookup,dc=example",
		UserBase:  "ou=people,dc=example",
	}, "service-secret", ldap.Options{
		DialContext:      fake.dial,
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
	found, ok, err := conn.FindLogin(ctx, "alice", nil)
	if err != nil || !ok {
		fmt.Println(ok, err)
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
