package scim_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/djylb/idpx/scim"
	"github.com/djylb/idpx/scim/scimtest"
)

// racing writes another change to the user before the first
// conditional replace, as a concurrent PATCH would.
type racing struct {
	*scimtest.Directory
	raced int
}

func (d *racing) ReplaceUserIf(ctx context.Context, id, version string, a scim.UserAttrs) (scim.User, error) {
	if d.raced == 0 {
		d.raced++
		p, _ := d.FindUsers(ctx, scim.UserQuery{ID: id})
		other := p.Users[0].UserAttrs
		other.Email = "raced@example.com"
		if _, err := d.ReplaceUser(ctx, id, other); err != nil {
			return scim.User{}, fmt.Errorf("simulate replacement: %w", err)
		}
	}
	u, err := d.Directory.ReplaceUserIf(ctx, id, version, a)
	if err != nil {
		return u, fmt.Errorf("replace fixture user: %w", err)
	}
	return u, nil
}

func send(t *testing.T, h http.Handler, method, path, body string, header ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, "/"+path, strings.NewReader(body))
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// TestPatchUserRetry: a user PATCH without If-Match reapplies itself to
// a version written concurrently instead of losing that write; with
// If-Match it fails.
func TestPatchUserRetry(t *testing.T) {
	t.Parallel()
	d := &racing{Directory: new(scimtest.Directory)}
	u, _ := d.CreateUser(t.Context(), scim.UserAttrs{UserName: annUserName, Active: true})
	h := &scim.Server{Directory: d}
	if w := send(t, h, "PATCH", "Users/"+u.ID, `{"Operations":[{"op":"replace","path":"active","value":false}]}`); w.Code != 200 {
		t.Fatalf("patch %d %s", w.Code, w.Body)
	}
	p, _ := d.FindUsers(t.Context(), scim.UserQuery{ID: u.ID})
	if got := p.Users[0]; got.Active || got.Email != "raced@example.com" {
		t.Fatalf("lost update: %+v", got)
	}
	d.raced = 0
	tag := `W/"` + p.Users[0].Version + `"`
	if w := send(t, h, "PATCH", "Users/"+u.ID, `{"Operations":[{"op":"replace","path":"active","value":true}]}`, "If-Match", tag); w.Code != 412 {
		t.Fatalf("conditional patch %d %s", w.Code, w.Body)
	}
	if w := send(t, h, "GET", "ServiceProviderConfig", ""); !strings.Contains(w.Body.String(), `"etag":{"supported":true}`) {
		t.Fatalf("spc %s", w.Body)
	}
}

// TestRemoveMembersByFilter resolves a members filter other than value
// equality against the stored members.
func TestRemoveMembersByFilter(t *testing.T) {
	t.Parallel()
	d := new(scimtest.Directory)
	g, _ := d.CreateGroup(t.Context(), scim.GroupAttrs{DisplayName: "g", Members: []string{"a1", "a2", "b1"}})
	h := &scim.Server{Directory: d}
	if w := send(t, h, "PATCH", "Groups/"+g.ID, `{"Operations":[{"op":"remove","path":"members[value sw \"a\" and not (value eq \"a2\")]"}]}`); w.Code != 200 {
		t.Fatalf("patch %d %s", w.Code, w.Body)
	}
	p, _ := d.FindGroups(t.Context(), scim.GroupQuery{ID: g.ID})
	if got := p.Groups[0].Members; !slices.Equal(got, []string{"a2", "b1"}) {
		t.Fatalf("members %v", got)
	}
}
