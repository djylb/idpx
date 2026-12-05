package scim_test

import (
	"testing"
	"time"

	"github.com/djylb/idpx/scim"
)

// TestFilter evaluates the RFC 7644 §3.4.2.2 grammar against one user.
func TestFilter(t *testing.T) {
	t.Parallel()
	u := scim.User{ID: "U1", Created: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Version: "7",
		UserAttrs: scim.UserAttrs{ExternalID: "Ext", UserName: "Ann.Lee", Email: "ann@example.com", Active: true}}
	for _, tc := range []struct {
		f    string
		want bool
	}{
		{`userName eq "ann.lee"`, true},
		{`USERNAME Eq "ANN.LEE"`, true},
		{`urn:ietf:params:scim:schemas:core:2.0:User:userName eq "ann.lee"`, true},
		{`id eq "u1"`, false}, // caseExact
		{`id eq "U1"`, true},
		{`externalId ne "ext"`, true},
		{`userName co "n.l"`, true},
		{`userName sw "ann"`, true},
		{`userName ew "LEE"`, true},
		{`userName gt "ann"`, true},
		{`userName ge "ann.lee"`, true},
		{`userName lt "ann"`, false},
		{`userName le "b"`, true},
		{`title pr`, false},
		{`title ne "x"`, true},
		{"userName\teq \"ann.lee\"", true},
		{`not (title pr)`, true},
		{`title eq null`, true},
		{`userName ne null`, true},
		{`emails pr`, true},
		{`emails.value ew "example.com"`, true},
		{`emails[type eq "work" and value co "ann"]`, true},
		{`emails[type eq "home"]`, false},
		{`emails[primary eq true]`, true},
		{`active eq true and userName sw "a"`, true},
		{`active eq false or userName sw "a"`, true},
		{`active eq false or userName sw "b"`, false},
		{`active eq false and userName sw "a" or id eq "U1"`, true},    // and binds tighter
		{`active eq false and (userName sw "a" or id eq "U1")`, false}, // grouping
		{`not (active eq false) and not(userName sw "b")`, true},
		{`meta.created gt "2026-01-01T00:00:00Z"`, true},
		{`meta.created lt "2026-01-01T00:00:00Z"`, false},
		{`meta.version eq "W/\"7\""`, true},
		{`displayName eq "a and b"`, false},
		{`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber pr`, false},
	} {
		n, err := scim.ParseFilterForTest(tc.f, scim.SchemaUser)
		if err != nil {
			t.Errorf("%s: %v", tc.f, err)
			continue
		}
		if got := scim.MatchUserForTest(n, &u); got != tc.want {
			t.Errorf("%s: %v", tc.f, got)
		}
	}
	for _, bad := range []string{
		`userName`, `userName eq`, `userName xx "a"`, `userName eq bare`, `userName eq "a" and`,
		`(userName eq "a"`, `userName eq "a")`, `not userName eq "a"`, `emails[type eq "work"`,
		`emails[value eq "a" and x[y eq "z"]]`, `active gt true`, `userName co null`, `userName eq "\x41"`,
		`a.b.c eq "x"`,
	} {
		if _, err := scim.ParseFilterForTest(bad, scim.SchemaUser); err == nil {
			t.Errorf("%s: parsed", bad)
		}
	}
}

func TestHint(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		f, attr, val string
		exactly      bool
	}{
		{`userName eq "a"`, "username", "a", true},
		{`userName eq "a" and active eq true`, "username", "a", false},
		{`active eq true and id eq "x"`, "id", "x", false},
		{`userName eq "a" or id eq "x"`, "", "", false},
		{`userName co "a"`, "", "", false},
		{`emails.value eq "a"`, "", "", false},
	} {
		n, err := scim.ParseFilterForTest(tc.f, scim.SchemaUser)
		if err != nil {
			t.Fatal(err)
		}
		if a, v, ex := scim.HintForTest(n, "id", "externalid", "username"); a != tc.attr || v != tc.val || ex != tc.exactly {
			t.Errorf("%s: %q %q %v", tc.f, a, v, ex)
		}
	}
}

func FuzzFilter(f *testing.F) {
	for _, s := range []string{`userName eq "a"`, `emails[type eq "work" and value co "@"]`, `not (a pr) or (b gt 1)`} {
		f.Add(s)
	}
	u := scim.User{ID: "u", UserAttrs: scim.UserAttrs{UserName: "a", Email: "e"}}
	f.Fuzz(func(_ *testing.T, s string) {
		if n, err := scim.ParseFilterForTest(s, scim.SchemaUser); err == nil && scim.FilterPresentForTest(n) {
			scim.MatchUserForTest(n, &u)
		}
	})
}
