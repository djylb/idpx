package ldap_test

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/djylb/idpx/ldap"
	"github.com/djylb/idpx/ldap/ldaptest"
)

func TestPullFullAndIncremental(t *testing.T) {
	t.Parallel()
	alice := user(aliceLogin, "20261101000000Z", "CN=ENGINEERING,OU=GROUPS,DC=EXAMPLE")
	bob := user("bob", "20261110000000Z")
	bob.Attrs["employeeType"] = []string{"disabled"}
	carol := user("carol", "20261109000000Z")
	f := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: serviceSecret}, alice, bob, carol)
	conn := openFixture(t, fixtureConfig(), f)
	cursor := assertFullPull(t, conn, f)
	since := ldap.Since(cursor)
	if since != "20261109235500Z" {
		t.Fatalf("since %q", since)
	}
	carol.Attrs = maps.Clone(carol.Attrs)
	carol.Attrs["modifyTimestamp"] = []string{"20261110120000Z"}
	f.Set(alice, bob, carol)
	next, err := conn.Pull(t.Context(), ldap.PullOptions{Since: since})
	if err != nil || next.Cursor != "20261110120000Z" || len(next.Entries) != 2 || next.Entries[0].Login != "bob" ||
		next.Entries[1].Login != "carol" || len(next.Entries[0].Groups) != 0 {
		t.Fatalf("incremental pull %+v, %v", next, err)
	}
}

func TestPullGroupMembership(t *testing.T) {
	t.Parallel()
	for _, mode := range []ldap.GroupMode{ldap.GroupsSearch, ldap.GroupsNested} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			alice := user(aliceLogin, "")
			bob := user("bob", "")
			g := group(teamDN, alice.DN)
			if mode == ldap.GroupsNested {
				alice.Attrs["memberOf"] = []string{teamDN}
				g.Attrs["objectClass"] = []string{"group"}
			}
			outside := "cn=other,ou=elsewhere,dc=example"
			f := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: serviceSecret},
				alice, bob, g, group(outside, bob.DN))
			cfg := fixtureConfig()
			cfg.Groups, cfg.GroupBase = mode, groupBase
			if mode == ldap.GroupsNested {
				cfg = adFixtureConfig(cfg)
			}
			conn := openFixture(t, cfg, f)
			var phases []ldap.Phase
			pulled, err := conn.Pull(t.Context(), ldap.PullOptions{
				Groups: true, OnPhase: func(phase ldap.Phase) { phases = append(phases, phase) },
			})
			if err != nil || !slices.Equal(phases, []ldap.Phase{ldap.PhaseUsers, ldap.PhaseActive, ldap.PhaseGroups}) || len(pulled.Entries) != 2 ||
				!slices.Equal(pulled.Entries[0].Groups, []string{teamDN}) || len(pulled.Entries[1].Groups) != 0 {
				t.Fatalf("group pull %+v, %v, phases %v", pulled, err, phases)
			}
		})
	}
}

func TestPullGroupRanges(t *testing.T) {
	t.Parallel()
	for _, limit := range []int{1000, 1500} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {
			t.Parallel()
			alice, bob, carol := user(aliceLogin, ""), user("bob", ""), user("carol", "")
			members := make([]string, 3001)
			for i := range members {
				members[i] = fmt.Sprintf("uid=member-%d,%s", i, usersBase)
			}
			members[0], members[1500], members[3000] = alice.DN, bob.DN, carol.DN
			f := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: serviceSecret},
				alice, bob, carol, group(teamDN, members...))
			f.SetMemberRange(limit)
			cfg := fixtureConfig()
			cfg.Groups, cfg.GroupBase = ldap.GroupsSearch, groupBase
			conn := openFixture(t, cfg, f)
			pulled, err := conn.Pull(t.Context(), ldap.PullOptions{Groups: true})
			if err != nil || len(pulled.Entries) != 3 {
				t.Fatalf("group pull %+v, %v", pulled, err)
			}
			for _, e := range pulled.Entries {
				if !slices.Equal(e.Groups, []string{teamDN}) {
					t.Fatalf("ranged user %+v", e)
				}
			}
		})
	}
}

func TestPullFailureDiscardsPartialResults(t *testing.T) {
	t.Parallel()
	for _, failed := range []string{failPage, "member_range"} {
		t.Run(failed, func(t *testing.T) {
			t.Parallel()
			alice, bob, carol := user(aliceLogin, ""), user("bob", ""), user("carol", "")
			g := group(teamDN)
			g.Attrs["member;range=1-*"] = []string{alice.DN}
			f := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: serviceSecret}, alice, bob, carol, g)
			cfg := fixtureConfig()
			cfg.Groups, cfg.GroupBase = ldap.GroupsSearch, groupBase
			if failed == failPage {
				f.FailPage(2)
			}
			conn := openFixture(t, cfg, f)
			pulled, err := conn.Pull(t.Context(), ldap.PullOptions{Groups: true})
			want := ldap.ErrProviderResponse
			if failed == failPage {
				want = ldap.ErrUnavailable
			}
			if !errors.Is(err, want) || pulled.Entries != nil || pulled.Cursor != "" {
				t.Fatalf("partial pull %+v, %v", pulled, err)
			}
		})
	}
}

func TestSince(t *testing.T) {
	t.Parallel()
	for cursor, want := range map[string]string{
		"":                     "",
		"20261101000000wrong":  "",
		"20261101000000.0Z":    "20261031235500.0Z",
		"20261101000000+0300":  "20261031235500+0300",
		"20261101000000,02-03": "20261031235500,02-03",
	} {
		if got := ldap.Since(cursor); got != want {
			t.Errorf("Since(%q) = %q, want %q", cursor, got, want)
		}
	}
}

func TestPullNormalizesGroupAndMemberDNs(t *testing.T) {
	t.Parallel()
	alice := user(aliceLogin, "")
	alice.DN = `uid=alice+cn=Alice\, Smith,` + usersBase
	groupDN := `UID=42+CN=Engineering\2c Team,` + groupBase
	g := group(groupDN, `CN=ALICE\2c SMITH+UID=ALICE, OU=People, DC=Example`)
	f := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: serviceSecret}, alice, g)
	cfg := fixtureConfig()
	cfg.Groups, cfg.GroupBase = ldap.GroupsSearch, groupBase
	conn := openFixture(t, cfg, f)
	got, err := conn.Pull(t.Context(), ldap.PullOptions{Groups: true})
	wantGroups := []string{`cn=engineering\, team+uid=42,` + groupBase}
	if err != nil || len(got.Entries) != 1 || !slices.Equal(got.Entries[0].Groups, wantGroups) {
		t.Fatalf("group pull = %+v, %v", got, err)
	}
}

const (
	failPage = "page"
)

func assertFullPull(t *testing.T, conn *ldap.Conn, f *ldaptest.Server) string {
	t.Helper()
	pulled, err := conn.Pull(t.Context(), ldap.PullOptions{Groups: true})
	if err != nil || pulled.Cursor != "20261110000000Z" || len(pulled.Entries) != 3 || f.Pages() < 2 {
		t.Fatalf("full pull %+v, %v, %d pages", pulled, err, f.Pages())
	}
	if !pulled.Entries[0].Active || pulled.Entries[1].Active || !slices.Equal(pulled.Entries[0].Groups, []string{teamDN}) {
		t.Fatalf("activity or group mismatch: %+v", pulled.Entries)
	}
	return pulled.Cursor
}

func TestPullRejectsContinuationReference(t *testing.T) {
	t.Parallel()
	f := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: serviceSecret}, user(aliceLogin, "20261110000000Z"))
	f.SetReference("ldap://directory.example.invalid/ou=delegated,dc=example")
	c := openFixture(t, fixtureConfig(), f)
	got, err := c.Pull(t.Context(), ldap.PullOptions{})
	if err == nil {
		t.Fatalf("incomplete pull = %+v, want error", got)
	}
	if !reflect.DeepEqual(got, ldap.Pulled{}) {
		t.Fatalf("incomplete pull = %+v, %v", got, err)
	}
}

func TestADDomainRootContinuations(t *testing.T) {
	t.Parallel()
	const domain = "dc=example"
	controls := []string{"1.2.840.113556.1.4.319", "1.2.840.113556.1.4.1339"}
	refs := []string{
		"ldap://DomainDnsZones.example.invalid/DC=DomainDnsZones,DC=example",
		"ldap://ForestDnsZones.example.invalid/DC=ForestDnsZones,DC=example",
		"ldap://example.invalid/CN=Configuration,DC=example",
	}
	for _, tc := range []struct {
		name       string
		advertised []string
		honored    bool
	}{
		{"control", controls, true},
		{"remaining-infrastructure", controls, false},
		{"older-server", controls[:1], false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			alice := user(aliceLogin, "20261110000000Z", teamDN, "cn=another,"+groupBase)
			f := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: serviceSecret}, alice)
			f.SetRootDSE(map[string][]string{
				"supportedControl": tc.advertised, "defaultNamingContext": {domain},
				"rootDomainNamingContext": {domain}, "configurationNamingContext": {"cn=Configuration," + domain},
			}, tc.honored)
			f.SetReferences(refs...)
			f.SetMemberRange(1)
			cfg := fixtureConfig()
			cfg.UserBase = domain
			c := openFixture(t, cfg, f)
			assertDomainRootRead(t, c, f, len(tc.advertised) == 2)
			if !tc.honored {
				f.SetReferences(append(refs, "ldap://child.example.invalid/DC=child,DC=example")...)
				out, err := c.Pull(t.Context(), ldap.PullOptions{Groups: true})
				assertIncomplete(t, out, err, ldap.ErrReferral)
			}
		})
	}
}

func assertDomainRootRead(t *testing.T, c *ldap.Conn, f *ldaptest.Server, wantControl bool) {
	t.Helper()
	got, err := c.FindLogin(t.Context(), aliceLogin)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Complete(t.Context(), got, nil); err != nil || !got.Active || len(got.Groups) != 2 {
		t.Fatalf("lookup: %+v, %v", got, err)
	}
	out, err := c.Pull(t.Context(), ldap.PullOptions{Groups: true})
	if err != nil || len(out.Entries) != 1 || len(out.Entries[0].Groups) != 2 {
		t.Fatalf("pull: %+v, %v", out, err)
	}
	if (f.DomainScoped() > 0) != wantControl {
		t.Fatalf("domain-scoped searches = %d", f.DomainScoped())
	}
}

func assertIncomplete(t *testing.T, out ldap.Pulled, err, want error) {
	t.Helper()
	if !errors.Is(err, want) || out.Entries != nil || out.Cursor != "" {
		t.Fatalf("incomplete pull: %+v, %v, want %v", out, err, want)
	}
}

func TestUnpagedAndIncompleteSearches(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		paged bool
		limit int
		want  ldap.CodeError
	}{
		{name: "unpaged"},
		{name: "unpaged-size-limit", limit: 1, want: ldap.ErrSearchLimit},
		{name: "missing-page-control", paged: true, want: ldap.ErrIncompletePaging},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: serviceSecret}, user(aliceLogin, ""), user("bob", ""), user("carol", ""))
			if !tc.paged {
				f.SetRootDSE(nil, false)
			}
			f.SetSearchLimit(tc.limit)
			f.OmitPagingResponse(tc.paged)
			c := openFixture(t, fixtureConfig(), f)
			out, err := c.Pull(t.Context(), ldap.PullOptions{Groups: true})
			if tc.want == "" {
				if err != nil || len(out.Entries) != 3 {
					t.Fatalf("unpaged pull: %+v, %v", out, err)
				}
			} else {
				assertIncomplete(t, out, err, tc.want)
			}
			if !tc.paged && f.Pages() != 0 {
				t.Fatalf("paging control sent to an unpaged directory")
			}
		})
	}
}

func TestPOSIXMembershipAndDisplayName(t *testing.T) {
	t.Parallel()
	alice := user(aliceLogin, "")
	alice.DN = "cn=Alice\\, Example," + usersBase
	alice.Attrs["departmentName"] = []string{"Alice at work"}
	bob := user("bob", "")
	posix := ldaptest.Entry{DN: teamDN, Attrs: map[string][]string{"objectClass": {"posixGroup"}, "memberUid": {aliceLogin, "BOB"}}}
	f := ldaptest.New(ldaptest.Entry{DN: serviceDN, Password: serviceSecret}, alice, bob, posix)
	cfg := fixtureConfig()
	cfg.Groups, cfg.GroupBase, cfg.GroupFilter = ldap.GroupsSearch, groupBase, "(objectClass=posixGroup)"
	cfg.MemberAttr, cfg.MemberValueAttr, cfg.DisplayNameAttr = "memberUid", uidAttr, "departmentName"
	c := openFixture(t, cfg, f)
	out, err := c.Pull(t.Context(), ldap.PullOptions{Groups: true})
	if err != nil || len(out.Entries) != 2 || !slices.Equal(out.Entries[0].Groups, []string{teamDN}) ||
		len(out.Entries[1].Groups) != 0 || out.Entries[0].DisplayName != "Alice at work" {
		t.Fatalf("POSIX pull: %+v, %v", out, err)
	}
	assertPOSIXLookups(t, c, out.Entries, alice, bob)
}

func assertPOSIXLookups(t *testing.T, c *ldap.Conn, entries []ldap.Entry, users ...ldaptest.Entry) {
	t.Helper()
	for i, user := range users {
		got, err := c.FindLogin(t.Context(), entries[i].Login)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Complete(t.Context(), got, nil); err != nil || got.DN != user.DN ||
			!slices.Equal(got.Groups, entries[i].Groups) {
			t.Fatalf("POSIX lookup: %+v, %v", got, err)
		}
	}
}
