package scim_test

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/djylb/idpx/scim"
)

// memDir is an in-memory Directory paging by id with a small page size.
type memDir struct {
	seq     int
	updates [][]scim.GroupOp
	users   map[string]scim.User
	groups  map[string]scim.Group
}

const memPage = 2

func pageOf[T any](items map[string]T, keep func(T) bool, after string, limit int) ([]T, int, string) {
	keys := make([]string, 0, len(items))
	for k, v := range items {
		if keep(v) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	total := len(keys)
	i := sort.SearchStrings(keys, after)
	if after != "" && i < len(keys) && keys[i] == after {
		i++
	}
	keys = keys[i:]
	if limit == 0 {
		limit = memPage
	}
	n := min(limit, memPage, len(keys))
	out := make([]T, 0, n)
	for _, k := range keys[:n] {
		out = append(out, items[k])
	}
	next := ""
	if n < len(keys) {
		next = keys[n-1]
	}
	return out, total, next
}

func (d *memDir) FindUsers(_ context.Context, q scim.UserQuery) (scim.UserPage, error) {
	us, total, next := pageOf(d.users, func(u scim.User) bool {
		return (q.ID == "" || u.ID == q.ID) && (q.ExternalID == "" || u.ExternalID == q.ExternalID) &&
			(q.UserName == "" || strings.EqualFold(q.UserName, u.UserName))
	}, q.After, q.Limit)
	return scim.UserPage{Users: us, Total: total, Next: next}, nil
}

func (d *memDir) CreateUser(_ context.Context, a scim.UserAttrs) (scim.User, error) {
	for _, u := range d.users {
		if u.UserName == a.UserName || a.ExternalID != "" && u.ExternalID == a.ExternalID {
			return scim.User{}, &scim.Error{Status: http.StatusConflict, Type: scim.TypeUniqueness, Detail: errDetailInUse}
		}
	}
	d.seq++
	u := scim.User{ID: "id" + strconv.Itoa(d.seq), UserAttrs: a}
	d.users[u.ID] = u
	return u, nil
}

func (d *memDir) ReplaceUser(_ context.Context, id string, a scim.UserAttrs) (scim.User, error) {
	u, ok := d.users[id]
	if !ok {
		return scim.User{}, &scim.Error{Status: http.StatusNotFound}
	}
	if a.UserName == "taken" {
		return scim.User{}, &scim.Error{Status: http.StatusConflict, Type: scim.TypeUniqueness, Detail: errDetailInUse}
	}
	u.UserAttrs = a
	d.users[id] = u
	return u, nil
}

func (d *memDir) DeleteUser(_ context.Context, id string) error {
	if _, ok := d.users[id]; !ok {
		return &scim.Error{Status: http.StatusNotFound}
	}
	delete(d.users, id)
	return nil
}

func (d *memDir) FindGroups(_ context.Context, q scim.GroupQuery) (scim.GroupPage, error) {
	gs, total, next := pageOf(d.groups, func(g scim.Group) bool {
		return (q.ID == "" || g.ID == q.ID) && (q.ExternalID == "" || g.ExternalID == q.ExternalID) &&
			(q.DisplayName == "" || g.DisplayName == q.DisplayName)
	}, q.After, q.Limit)
	return scim.GroupPage{Groups: gs, Total: total, Next: next}, nil
}

func (d *memDir) CreateGroup(_ context.Context, a scim.GroupAttrs) (scim.Group, error) {
	d.seq++
	g := scim.Group{ID: "g" + strconv.Itoa(d.seq), GroupAttrs: a}
	d.groups[g.ID] = g
	return g, nil
}

func (d *memDir) UpdateGroup(_ context.Context, id string, ops []scim.GroupOp) (scim.Group, error) {
	g, ok := d.groups[id]
	if !ok {
		return scim.Group{}, &scim.Error{Status: http.StatusNotFound}
	}
	d.updates = append(d.updates, ops)
	for _, o := range ops {
		switch {
		case o.Path == scim.PathDisplayName:
			g.DisplayName = o.Value
		case o.Path == scim.PathExternalID:
			g.ExternalID = o.Value
		case o.Op == scim.OpReplace:
			g.Members = slices.Clone(o.Members)
		case o.Op == scim.OpAdd:
			g.Members = append(g.Members, o.Members...)
		case o.Op == scim.OpRemove:
			g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return slices.Contains(o.Members, m) })
		}
	}
	d.groups[id] = g
	return g, nil
}

func (d *memDir) DeleteGroup(_ context.Context, id string) error {
	delete(d.groups, id)
	return nil
}

func newServer() (*memDir, http.Handler) {
	d := &memDir{users: map[string]scim.User{}, groups: map[string]scim.Group{}}
	s := &scim.Server{Directory: d, Base: "https://idp.example/scim/v2"}
	return d, http.StripPrefix("/scim/v2", s)
}

func do(t *testing.T, h http.Handler, method, path, body string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, "https://idp.example/scim/v2/"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", scim.ContentType)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent && w.Header().Get("Content-Type") != scim.ContentType {
		t.Fatalf("%s %s: content type %q", method, path, w.Header().Get("Content-Type"))
	}
	var m map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	return w.Code, m
}

func TestMaxBodyInt64(t *testing.T) {
	t.Parallel()
	d, _ := newServer()
	h := http.StripPrefix("/scim/v2", &scim.Server{Directory: d, MaxBody: math.MaxInt64})
	if code, _ := do(t, h, "POST", "Users", `{"userName":"sample"}`); code != http.StatusCreated {
		t.Fatalf("create user: %d", code)
	}
}

// TestUsers follows a client's user life cycle: filter probe, create,
// conflict, PATCH with a string boolean and unmodelled attributes,
// PATCH without a path, delete.
func TestUsers(t *testing.T) {
	t.Parallel()
	d, h := newServer()
	code, m := do(t, h, "GET", `Users?filter=userName+eq+"ann@corp.example"`, "")
	if code != 200 || jsonNumber(t, m, "totalResults") != 0 {
		t.Fatalf("probe %d %v", code, m)
	}
	assertUserCreation(t, d, h)
	assertUserCreationErrors(t, h)
	assertUserPatch(t, d, h)
	assertUserReplacementAndDeletion(t, h)
	if code, _ = do(t, h, "POST", "Users", "{"); code != 400 {
		t.Fatalf("bad json %d", code)
	}
	if code, _ = do(t, h, "POST", "Users", `{"userName":"`+strings.Repeat("a", scim.DefaultMaxBody)+`"}`); code != 413 {
		t.Fatalf("too large %d", code)
	}
	if code, _ = do(t, h, "DELETE", "Users", ""); code != 405 {
		t.Fatalf("method %d", code)
	}
	if code, _ = do(t, h, "GET", "Users/a/b", ""); code != 404 {
		t.Fatalf("deep path %d", code)
	}
	d.users["a/b"] = scim.User{ID: "a/b", UserAttrs: scim.UserAttrs{UserName: "slash"}}
	if code, m = do(t, h, "GET", "Users/a%2Fb", ""); code != 200 || m["userName"] != "slash" ||
		jsonObject(t, m["meta"])["location"] != "https://idp.example/scim/v2/Users/a%2Fb" {
		t.Fatalf("escaped id %d %v", code, m)
	}
}

// TestGroups: create with members, PATCH add/remove (filter path) and
// rename, excludedAttributes, the membership filter, PUT, delete.
func TestGroups(t *testing.T) {
	t.Parallel()
	d, h := newServer()
	if code, m := do(t, h, "POST", "Groups", `{"members":[]}`); code != 400 || m["scimType"] != scim.TypeInvalidValue {
		t.Fatalf("no displayName %d %v", code, m)
	}
	code, m := do(t, h, "POST", "Groups", `{"displayName":"staff","externalId":"x-1","members":[{"value":"e-1"}]}`)
	if code != 201 || m["displayName"] != staffName || m["externalId"] != "x-1" {
		t.Fatalf("create %d %v", code, m)
	}
	id := jsonString(t, m, "id")
	code, _ = do(t, h, "PATCH", "Groups/"+id, `{"Operations":[{"op":"Add","path":"members","value":[{"value":"e-2"}]},
		{"op":"Remove","path":"members[value eq \"e-1\"]"},{"op":"Replace","path":"displayName","value":"staff2"},{"op":"replace","path":"title","value":"x"}]}`)
	if code != 200 {
		t.Fatalf("patch %d", code)
	}
	if g := d.groups[id]; g.DisplayName != "staff2" || !slices.Equal(g.Members, []string{secondExternalID}) {
		t.Fatalf("group %+v", g)
	}
	assertGroupFilters(t, h, id)
	assertGroupReplacementAndDeletion(t, d, h, id)
}

func assertGroupReplacementAndDeletion(t *testing.T, d *memDir, h http.Handler, id string) {
	t.Helper()
	if code, _ := do(t, h, "PATCH", "Groups/none", `{"Operations":[]}`); code != 404 {
		t.Fatalf("patch missing %d", code)
	}
	if code, _ := do(t, h, "PATCH", "Groups/"+id, `{"Operations":[{"op":"remove","path":"displayName"}]}`); code != 400 {
		t.Fatalf("remove displayName %d", code)
	}
	if code, _ := do(t, h, "PUT", "Groups/"+id, `{"displayName":"s3"}`); code != 200 || len(d.groups[id].Members) != 0 || d.groups[id].ExternalID != "" {
		t.Fatalf("put %d %+v", code, d.groups[id])
	}
	if code, _ := do(t, h, "DELETE", "Groups/"+id, ""); code != 204 || len(d.groups) != 0 {
		t.Fatalf("delete %d", code)
	}
}

// TestGroupPatchOrder: PATCH operations reach UpdateGroup as one call
// in their order; filter paths, composite values and a valueless
// members remove become steps in place (RFC 7644 §3.5.2).
func TestGroupPatchOrder(t *testing.T) {
	t.Parallel()
	d, h := newServer()
	d.groups["g"] = scim.Group{ID: "g", GroupAttrs: scim.GroupAttrs{DisplayName: staffName, Members: []string{firstExternalID}}}
	code, m := do(t, h, "PATCH", "Groups/g", `{"Operations":[{"op":"remove","path":"members[value eq \"e-1\"]"},
		{"op":"add","path":"members","value":[{"value":"e-1"},{"value":"e-2"}]},{"op":"Remove","path":"members","value":[{"value":"e-2"}]},
		{"op":"replace","value":{"members":[{"value":"e-9"}],"displayName":"crew"}},{"op":"remove","path":"members"},{"op":"add","path":"members","value":[{"value":"e-3"}]},
		{"op":"add","value":{"members":[{"value":"e-4"}]}},{"op":"replace","path":"externalId","value":"x"}]}`)
	if code != 200 || m["displayName"] != "crew" {
		t.Fatalf("patch %d %v", code, m)
	}
	want := []scim.GroupOp{
		{Op: scim.OpRemove, Path: scim.PathMembers, Members: []string{firstExternalID}},
		{Op: scim.OpAdd, Path: scim.PathMembers, Members: []string{firstExternalID, secondExternalID}},
		{Op: scim.OpRemove, Path: scim.PathMembers, Members: []string{secondExternalID}},
		{Op: scim.OpReplace, Path: scim.PathDisplayName, Value: "crew"},
		{Op: scim.OpReplace, Path: scim.PathMembers, Members: []string{"e-9"}},
		{Op: scim.OpReplace, Path: scim.PathMembers, Members: []string{}},
		{Op: scim.OpAdd, Path: scim.PathMembers, Members: []string{"e-3"}},
		{Op: scim.OpAdd, Path: scim.PathMembers, Members: []string{"e-4"}},
		{Op: scim.OpReplace, Path: scim.PathExternalID, Value: "x"},
	}
	if len(d.updates) != 1 || !reflect.DeepEqual(d.updates[0], want) {
		t.Fatalf("ops %+v", d.updates)
	}
	if g := d.groups["g"]; !slices.Equal(g.Members, []string{"e-3", "e-4"}) || g.ExternalID != "x" {
		t.Fatalf("group %+v", g)
	}
	assertInvalidGroupPatch(t, d, h)
}

func assertInvalidGroupPatch(t *testing.T, d *memDir, h http.Handler) {
	t.Helper()
	// a bad operation sends nothing
	if code, _ := do(t, h, "PATCH", "Groups/g", `{"Operations":[{"op":"add","path":"members","value":[{"value":"e-5"}]},{"op":"move","path":"members"}]}`); code != 400 || len(d.updates) != 1 {
		t.Fatalf("bad op %d, %d updates", code, len(d.updates))
	}
	if code, _ := do(t, h, "PATCH", "Groups/g", `{"Operations":[{"op":"remove","path":"members[value eq x]"}]}`); code != 400 || len(d.updates) != 1 {
		t.Fatalf("bad member path %d", code)
	}
}

// TestPaging walks the directory's cursor pages for an offset window
// (RFC 7644 §3.4.2.4).
func TestPaging(t *testing.T) {
	t.Parallel()
	d, h := newServer()
	for i := range 7 {
		id := "u" + strconv.Itoa(i)
		d.users[id] = scim.User{ID: id, UserAttrs: scim.UserAttrs{UserName: id}}
	}
	for _, tc := range []struct {
		query string
		ids   []string
	}{
		{"", []string{"u0", "u1"}}, // the directory's page size
		{"?startIndex=4", []string{"u3", "u4"}},
		{"?count=100", []string{"u0", "u1", "u2", "u3", "u4", "u5", "u6"}},
		{`?filter=userName+gt+"u2"+and+not(userName+eq+"u5")&count=3`, []string{"u3", "u4", "u6"}},
		{`?filter=userName+gt+"u2"&startIndex=2&count=2`, []string{"u4", "u5"}},
		{"?startIndex=3&count=3", []string{"u2", "u3", "u4"}},
		{"?startIndex=0&count=2", []string{"u0", "u1"}},
		{"?startIndex=7&count=5", []string{"u6"}},
		{"?startIndex=9", []string{}},
		{"?startIndex=" + strconv.Itoa(math.MaxInt) + "&count=3", []string{}},
		{"?count=-1", []string{}},
		{`?filter=userName+eq+"U3"`, []string{"u3"}},
		{`?filter=id+eq+"u5"`, []string{"u5"}},
	} {
		code, m := do(t, h, "GET", "Users"+tc.query, "")
		resources := jsonArray(t, m, "Resources")
		ids := make([]string, 0, len(resources))
		for _, r := range resources {
			resource := jsonObject(t, r)
			ids = append(ids, jsonString(t, resource, "id"))
		}
		if code != 200 || !slices.Equal(ids, tc.ids) || int(jsonNumber(t, m, "itemsPerPage")) != len(ids) ||
			strings.Contains(tc.query, "gt") && m["totalResults"] != map[bool]float64{true: 3, false: 4}[strings.Contains(tc.query, "not")] {
			t.Fatalf("%s: %d %v", tc.query, code, m)
		}
	}
}

func TestResponseBytes(t *testing.T) {
	t.Parallel()
	d, h := newServer()
	d.users["u"] = scim.User{ID: "u", UserAttrs: scim.UserAttrs{UserName: annUserName}}
	d.groups["g"] = scim.Group{ID: "g", GroupAttrs: scim.GroupAttrs{DisplayName: staffName, Members: []string{"u"}}}
	for _, tc := range []struct {
		path string
		code int
		want string
	}{
		{"Users?startIndex=2&count=1", 200, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":1,"startIndex":2,"itemsPerPage":0,"Resources":[]}`},
		{"Groups?count=0", 200, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":1,"startIndex":1,"itemsPerPage":0,"Resources":[]}`},
		{"Groups?filter=unknown+eq+%22x%22", 200, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":0,"startIndex":1,"itemsPerPage":0,"Resources":[]}`},
		{"Users?filter=malformed", 400, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"400","scimType":"invalidFilter","detail":"invalid filter"}`},
		{"Users?filter=userName+eq+bare", 400, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"400","scimType":"invalidFilter","detail":"invalid filter"}`},
		{"Nope", 404, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"404","detail":"unknown resource"}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://idp.example/scim/v2/"+tc.path, nil)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.code || w.Body.String() != tc.want+"\n" {
				t.Fatalf("got %d %q", w.Code, w.Body.String())
			}
		})
	}
}

func TestDiscovery(t *testing.T) {
	t.Parallel()
	_, h := newServer()
	if code, m := do(t, h, "GET", "ServiceProviderConfig", ""); code != 200 || jsonObject(t, m["patch"])["supported"] != true {
		t.Fatalf("spc %d %v", code, m)
	}
	assertDiscoveryCollections(t, h)
	if code, m := do(t, h, "GET", "Schemas/"+scim.SchemaGroup, ""); code != 200 || m["name"] != "Group" {
		t.Fatalf("schema %d %v", code, m)
	}
	if code, m := do(t, h, "GET", "ResourceTypes/User", ""); code != 200 || m["endpoint"] != "/Users" {
		t.Fatalf("resource type %d %v", code, m)
	}
	if code, _ := do(t, h, "GET", "ResourceTypes/Nope", ""); code != 404 {
		t.Fatalf("unknown resource type %d", code)
	}
}

func TestWriteError(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	scim.WriteError(w, &scim.Error{Status: http.StatusUnauthorized, Detail: "bearer token required"})
	if w.Code != 401 || w.Body.String() != `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"401","detail":"bearer token required"}`+"\n" {
		t.Fatalf("got %d %q", w.Code, w.Body.String())
	}
}

// TestReviewEdges covers member ids keeping their case, out-of-range error statuses and
// single-object emails.
func TestReviewEdges(t *testing.T) {
	t.Parallel()
	d, h := newServer()
	d.groups["g"] = scim.Group{ID: "g", GroupAttrs: scim.GroupAttrs{DisplayName: staffName, Members: []string{"00uAbC", "00uabc"}}}
	if code, _ := do(t, h, "PATCH", "Groups/g", `{"Operations":[{"op":"remove","path":"members[value eq \"00uAbC\"]"},
		{"op":"replace","path":"members[value eq \"00uabc\"].display","value":"x"}]}`); code != 200 || !slices.Equal(d.groups["g"].Members, []string{"00uabc"}) {
		t.Fatalf("member case %d %+v", code, d.groups["g"])
	}
	if code, m := do(t, h, "PATCH", "Groups/g", `{"Operations":[{"op":"replace","path":"displayName","value":7}]}`); code != 400 || m["scimType"] != scim.TypeInvalidValue {
		t.Fatalf("bad value type %d %v", code, m)
	}
	if code, _ := do(t, h, "PATCH", "Groups/g", `{"Operations":[{"op":"replace","path":"title","value":"x"}]}`); code != 200 || len(d.updates) != 1 {
		t.Fatalf("no-op patch wrote: %d %d", code, len(d.updates))
	}
}

func TestPatchEmailValues(t *testing.T) {
	t.Parallel()
	d, h := newServer()
	d.users["u"] = scim.User{ID: "u", UserAttrs: scim.UserAttrs{UserName: annUserName}}
	if code, _ := do(t, h, "PATCH", "Users/u", `{"Operations":[{"op":"add","path":"emails","value":{"value":"a@b","primary":true}}]}`); code != 200 || d.users["u"].Email != "a@b" {
		t.Fatalf("email object %d %+v", code, d.users["u"])
	}
	if code, _ := do(t, h, "PATCH", "Users/u", `{"Operations":[{"op":"replace","path":"emails[type eq \"home\"].value","value":"h@b"},
		{"op":"remove","path":"emails.display"},{"op":"replace","path":"emails[type eq \"work\"].primary","value":true}]}`); code != 200 || d.users["u"].Email != "a@b" {
		t.Fatalf("email untargeted %d %+v", code, d.users["u"])
	}
	if code, _ := do(t, h, "PATCH", "Users/u", `{"Operations":[{"op":"remove","path":"emails[primary eq true]"}]}`); code != 200 || d.users["u"].Email != "" {
		t.Fatalf("email primary remove %d %+v", code, d.users["u"])
	}
}

func TestWriteErrorDefaultStatus(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	scim.WriteError(w, &scim.Error{Detail: "x"})
	if w.Code != 500 || !strings.Contains(w.Body.String(), `"status":"500"`) {
		t.Fatalf("zero status %d %q", w.Code, w.Body.String())
	}
}

const (
	errDetailInUse   = "in use"
	firstExternalID  = "e-1"
	staffName        = "staff"
	secondExternalID = "e-2"
)

const (
	annUserName = "ann"
)

func jsonNumber(t *testing.T, object map[string]any, field string) float64 {
	t.Helper()
	v, ok := object[field].(float64)
	if !ok {
		t.Fatalf("%s: expected a number, got %#v", field, object[field])
	}
	return v
}

func jsonObject(t *testing.T, value any) map[string]any {
	t.Helper()
	v, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("expected an object, got %#v", value)
	}
	return v
}

func jsonArray(t *testing.T, object map[string]any, field string) []any {
	t.Helper()
	v, ok := object[field].([]any)
	if !ok {
		t.Fatalf("%s: expected an array, got %#v", field, object[field])
	}
	return v
}

func jsonString(t *testing.T, object map[string]any, field string) string {
	t.Helper()
	v, ok := object[field].(string)
	if !ok {
		t.Fatalf("%s: expected a string, got %#v", field, object[field])
	}
	return v
}

func assertUserCreationErrors(t *testing.T, h http.Handler) {
	t.Helper()
	if code, m := do(t, h, "POST", "Users", `{"externalId":"e-1","userName":"x"}`); code != 409 || m["scimType"] != scim.TypeUniqueness {
		t.Fatalf("duplicate %d %v", code, m)
	}
	if code, m := do(t, h, "POST", "Users", `{"externalId":"e-2"}`); code != 400 || m["scimType"] != scim.TypeInvalidValue {
		t.Fatalf("no userName %d %v", code, m)
	}
}

func assertUserPatch(t *testing.T, d *memDir, h http.Handler) {
	t.Helper()
	code, m := do(t, h, "PATCH", "Users/id1", `{"schemas":["`+scim.SchemaPatch+`"],
		"Operations":[{"op":"Replace","path":"active","value":"False"},{"op":"replace","path":"name.givenName","value":"A"},
		{"op":"add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber","value":"7"},
		{"op":"replace","path":"emails[type eq \"work\"].value","value":"ann@new.example"}]}`)
	if code != 200 || m["active"] != false || d.users["id1"].UserName != "ann@corp.example" || d.users["id1"].Email != "ann@new.example" {
		t.Fatalf("patch %d %v", code, m)
	}
	if code, m := do(t, h, "PATCH", "Users/id1", `{"Operations":[{"op":"replace","value":{"active":true,"urn:ietf:params:scim:schemas:core:2.0:User:userName":"ann2","title":"x"}},
		{"op":"remove","path":"emails[type eq \"home\"]"}]}`); code != 200 || m["userName"] != "ann2" || m["active"] != true || d.users["id1"].Email == "" {
		t.Fatalf("patch object %d %v", code, m)
	}
	assertRemoveEmail(t, d, h)
	assertInvalidUserPatches(t, h)
}

func assertRemoveEmail(t *testing.T, d *memDir, h http.Handler) {
	t.Helper()
	if code, _ := do(t, h, "PATCH", "Users/id1", `{"Operations":[{"op":"remove","path":"emails[value eq \"ANN@new.example\"]"}]}`); code != 200 || d.users["id1"].Email != "" {
		t.Fatalf("remove email %d %+v", code, d.users["id1"])
	}
}

func assertInvalidUserPatches(t *testing.T, h http.Handler) {
	t.Helper()
	if code, m := do(t, h, "PATCH", "Users/id1", `{"Operations":[{"op":"replace","path":"active","value":"maybe"}]}`); code != 400 || m["scimType"] != scim.TypeInvalidValue {
		t.Fatalf("patch bad value %d %v", code, m)
	}
	if code, m := do(t, h, "PATCH", "Users/id1", `{"Operations":[{"op":"remove","path":"userName"}]}`); code != 400 || m["scimType"] != scim.TypeInvalidValue {
		t.Fatalf("patch required %d %v", code, m)
	}
	if code, m := do(t, h, "PATCH", "Users/id1", `{"Operations":[{"op":"move","path":"userName"}]}`); code != 400 || m["scimType"] != scim.TypeInvalidSyntax {
		t.Fatalf("patch op %d %v", code, m)
	}
}

func assertUserReplacementAndDeletion(t *testing.T, h http.Handler) {
	t.Helper()
	if code, m := do(t, h, "PUT", "Users/id1", `{"userName":"taken"}`); code != 409 || m["detail"] != errDetailInUse {
		t.Fatalf("directory error %d %v", code, m)
	}
	if code, m := do(t, h, "PUT", "Users/id1", `{"userName":"ann3"}`); code != 200 || m["externalId"] != nil || m["active"] != true {
		t.Fatalf("put %d %v", code, m)
	}
	if code, m := do(t, h, "GET", `Users?filter=title+eq+"x"`, ""); code != 200 || jsonNumber(t, m, "totalResults") != 0 {
		t.Fatalf("unmodelled attribute filter %d %v", code, m)
	}
	assertUserDeletion(t, h)
}

func assertUserDeletion(t *testing.T, h http.Handler) {
	t.Helper()
	if code, _ := do(t, h, "DELETE", "Users/id1", ""); code != 204 {
		t.Fatalf("delete %d", code)
	}
	if code, m := do(t, h, "GET", "Users/id1", ""); code != 404 || m["status"] != "404" || !slices.Equal(jsonArray(t, m, "schemas"), []any{scim.SchemaError}) {
		t.Fatalf("gone %d %v", code, m)
	}
	if code, _ := do(t, h, "PUT", "Users/id1", `{"userName":"x"}`); code != 404 {
		t.Fatalf("put missing %d", code)
	}
}

func assertGroupFilters(t *testing.T, h http.Handler, id string) {
	t.Helper()
	if code, m := do(t, h, "GET", "Groups/"+id+"?excludedAttributes=members", ""); code != 200 || m["displayName"] != "staff2" || m["members"] != nil {
		t.Fatalf("get %d %v", code, m)
	}
	for member, n := range map[string]float64{secondExternalID: 1, firstExternalID: 0} {
		if code, m := do(t, h, "GET", `Groups?excludedAttributes=members&filter=id+eq+"`+id+`"+and+members[value+eq+"`+member+`"]`, ""); code != 200 || m["totalResults"] != n {
			t.Fatalf("member %s: %d %v", member, code, m)
		}
	}
	if code, m := do(t, h, "GET", `Groups?excludedAttributes=members&filter=displayName+sw+"STA"+and+members[value+eq+"e-2"]`, ""); code != 200 || m["totalResults"] != 1.0 {
		t.Fatalf("member filter without id %d %v", code, m)
	}
}

func assertDiscoveryCollections(t *testing.T, h http.Handler) {
	t.Helper()
	for _, p := range []string{"ResourceTypes", "Schemas"} {
		if code, m := do(t, h, "GET", p, ""); code != 200 || jsonNumber(t, m, "totalResults") != 2 {
			t.Fatalf("%s %d %v", p, code, m)
		}
	}
}

func assertUserCreation(t *testing.T, d *memDir, h http.Handler) {
	t.Helper()
	var m map[string]any
	r := httptest.NewRequestWithContext(t.Context(), "POST", "https://idp.example/scim/v2/Users", strings.NewReader(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"e-1",
		"userName":"ann@corp.example","active":null,"name":{"givenName":"Ann"},"emails":[{"type":"home","value":"x@y"},{"primary":true,"type":"work","value":"ann@corp.example"}]}`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	if w.Code != 201 || m["id"] != "id1" || m["externalId"] != firstExternalID || m["active"] != true || d.users["id1"].Email != "ann@corp.example" ||
		w.Header().Get("Location") != "https://idp.example/scim/v2/Users/id1" || jsonObject(t, m["meta"])["location"] != w.Header().Get("Location") {
		t.Fatalf("create %d %v %v", w.Code, m, w.Header())
	}
}
