package scim_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"testing"

	"github.com/djylb/idpx/scim"
	"github.com/djylb/idpx/scim/scimtest"
)

const reviewGroupName = "team"

// Normal group updates must evaluate each operation against the resource
// produced by the preceding operations in that same PATCH request.
func TestReviewFilteredMemberRemovalFollowsEarlierSteps(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		body string
		want []string
	}{
		{"add_then_remove", `{"Operations":[{"op":"add","path":"members","value":[{"value":"a2"}]},{"op":"remove","path":"members[value sw \"a\"]"}]}`, []string{"b1"}},
		{"replace_then_remove", `{"Operations":[{"op":"replace","path":"members","value":[{"value":"a2"},{"value":"b2"}]},{"op":"remove","path":"members[value sw \"a\"]"}]}`, []string{"b2"}},
		{"multiple_filtered_steps", `{"Operations":[{"op":"remove","path":"members[value sw \"a\"]"},{"op":"add","path":"members","value":[{"value":"a2"}]},{"op":"remove","path":"members[value sw \"a\"]"}]}`, []string{"b1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := new(scimtest.Directory)
			g, err := d.CreateGroup(t.Context(), scim.GroupAttrs{DisplayName: reviewGroupName, Members: []string{"a1", "b1"}})
			if err != nil {
				t.Fatal(err)
			}
			h := &scim.Server{Directory: d}
			w := send(t, h, http.MethodPatch, "Groups/"+g.ID, tc.body)
			if w.Code != http.StatusOK {
				t.Fatalf("PATCH: %d %s", w.Code, w.Body)
			}
			page, err := d.FindGroups(t.Context(), scim.GroupQuery{ID: g.ID})
			if err != nil || len(page.Groups) != 1 {
				t.Fatalf("read group: %+v, %v", page, err)
			}
			if got := page.Groups[0].Members; !slices.Equal(got, tc.want) {
				t.Fatalf("members = %v, want %v", got, tc.want)
			}
		})
	}
}

// Empty optional attributes are legal. Empty values in Directory queries mean
// no index restriction, so the server must count the filter's actual matches.
func TestReviewEmptyEqualityReportsMatchingTotal(t *testing.T) {
	t.Parallel()
	d := &scimtest.Directory{PageSize: 1}
	for _, attrs := range []scim.UserAttrs{
		{UserName: "one", ExternalID: "ext-1"},
		{UserName: "two"},
		{UserName: "three", ExternalID: "ext-3"},
	} {
		if _, err := d.CreateUser(t.Context(), attrs); err != nil {
			t.Fatal(err)
		}
	}
	for _, attrs := range []scim.GroupAttrs{
		{DisplayName: "one", ExternalID: "ext-1"},
		{DisplayName: "two"},
		{DisplayName: "three", ExternalID: "ext-3"},
	} {
		if _, err := d.CreateGroup(t.Context(), attrs); err != nil {
			t.Fatal(err)
		}
	}
	h := &scim.Server{Directory: d}
	const (
		users  = "Users"
		groups = "Groups"
	)
	for _, tc := range []struct {
		collection, filter string
		want               int
	}{
		{users, `id eq ""`, 0},
		{users, `userName eq ""`, 0},
		{users, `externalId eq ""`, 1},
		{groups, `id eq ""`, 0},
		{groups, `displayName eq ""`, 0},
		{groups, `externalId eq ""`, 1},
	} {
		t.Run(tc.collection+"/"+tc.filter, func(t *testing.T) {
			t.Parallel()
			for _, count := range []string{"0", "1", "5"} {
				checkReviewMatchingTotal(t, h, tc.collection, tc.filter, count, tc.want)
			}
		})
	}
}

func checkReviewMatchingTotal(t *testing.T, h *scim.Server, collection, filter, count string, want int) {
	t.Helper()
	query := url.Values{"filter": {filter}, "count": {count}}
	w := send(t, h, http.MethodGet, collection+"?"+query.Encode(), "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET: %d %s", w.Code, w.Body)
	}
	var out struct {
		Total     int               `json:"totalResults"`
		Resources []json.RawMessage `json:"resources"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Total != want {
		t.Errorf("count=%s: total=%d, want %d", count, out.Total, want)
	}
	wantItems := want
	if count == "0" {
		wantItems = 0
	}
	if len(out.Resources) != wantItems {
		t.Errorf("count=%s: resources=%d, want %d", count, len(out.Resources), wantItems)
	}
}

// The preview used to resolve a filter must never mutate directory-owned slices.
// A later invalid step keeps the entire PATCH from being written.
func TestReviewFilteredPatchErrorKeepsOriginalMembers(t *testing.T) {
	t.Parallel()
	d, h := newServer()
	original := []string{"a1", "b1"}
	d.groups["g"] = scim.Group{ID: "g", GroupAttrs: scim.GroupAttrs{DisplayName: reviewGroupName, Members: original}}
	code, _ := do(t, h, http.MethodPatch, "Groups/g", `{"Operations":[{"op":"remove","path":"members[value sw \"a\"]"},{"op":"replace","path":"displayName","value":""}]}`)
	if code != http.StatusBadRequest {
		t.Fatalf("status = %d", code)
	}
	if len(d.updates) != 0 || !slices.Equal(d.groups["g"].Members, []string{"a1", "b1"}) || !slices.Equal(original, []string{"a1", "b1"}) {
		t.Fatalf("failed PATCH changed original members: %v", original)
	}
}

// Generate ordinary, valid multi-step PATCH requests and check their end-to-end
// results using the independent in-memory Directory implementation.
func FuzzReviewFilteredPatchSequence(f *testing.F) {
	f.Add(uint8(1), false)
	f.Add(uint8(2), true)
	f.Fuzz(func(t *testing.T, n uint8, replace bool) {
		d := new(scimtest.Directory)
		g, err := d.CreateGroup(t.Context(), scim.GroupAttrs{DisplayName: reviewGroupName, Members: []string{"keep"}})
		if err != nil {
			t.Fatal(err)
		}
		verb := "add"
		want := []string{"keep"}
		if replace {
			verb, want = "replace", nil
		}
		body := `{"Operations":[{"op":"` + verb + `","path":"members","value":[{"value":"drop-` + strconv.Itoa(int(n)) + `"}]},{"op":"remove","path":"members[value sw \"drop-\"]"}]}`
		w := send(t, &scim.Server{Directory: d}, http.MethodPatch, "Groups/"+g.ID, body)
		if w.Code != http.StatusOK {
			t.Fatalf("PATCH: %d %s", w.Code, w.Body)
		}
		page, err := d.FindGroups(t.Context(), scim.GroupQuery{ID: g.ID})
		if err != nil || len(page.Groups) != 1 {
			t.Fatalf("read group: %+v, %v", page, err)
		}
		if got := page.Groups[0].Members; !slices.Equal(got, want) {
			t.Fatalf("members = %v, want %v", got, want)
		}
	})
}
