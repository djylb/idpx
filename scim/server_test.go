package scim

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// memDir is an in-memory Directory paging by id with a small page size.
type memDir struct {
	seq     int
	updates [][]GroupOp
	users   map[string]User
	groups  map[string]Group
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

func (d *memDir) FindUsers(_ context.Context, q UserQuery) (UserPage, error) {
	us, total, next := pageOf(d.users, func(u User) bool {
		return (q.ID == "" || u.ID == q.ID) && (q.ExternalID == "" || u.ExternalID == q.ExternalID) &&
			(q.UserName == "" || strings.EqualFold(q.UserName, u.UserName))
	}, q.After, q.Limit)
	return UserPage{Users: us, Total: total, Next: next}, nil
}

func (d *memDir) CreateUser(_ context.Context, a UserAttrs) (User, error) {
	for _, u := range d.users {
		if u.UserName == a.UserName || a.ExternalID != "" && u.ExternalID == a.ExternalID {
			return User{}, &Error{Status: http.StatusConflict, Type: TypeUniqueness, Detail: "in use"}
		}
	}
	d.seq++
	u := User{ID: "id" + strconv.Itoa(d.seq), UserAttrs: a}
	d.users[u.ID] = u
	return u, nil
}

func (d *memDir) ReplaceUser(_ context.Context, id string, a UserAttrs) (User, error) {
	u, ok := d.users[id]
	if !ok {
		return User{}, &Error{Status: http.StatusNotFound}
	}
	if a.UserName == "taken" {
		return User{}, &Error{Status: http.StatusConflict, Type: TypeUniqueness, Detail: "in use"}
	}
	u.UserAttrs = a
	d.users[id] = u
	return u, nil
}

func (d *memDir) DeleteUser(_ context.Context, id string) error {
	if _, ok := d.users[id]; !ok {
		return &Error{Status: http.StatusNotFound}
	}
	delete(d.users, id)
	return nil
}

func (d *memDir) FindGroups(_ context.Context, q GroupQuery) (GroupPage, error) {
	gs, total, next := pageOf(d.groups, func(g Group) bool {
		return (q.ID == "" || g.ID == q.ID) && (q.ExternalID == "" || g.ExternalID == q.ExternalID) &&
			(q.DisplayName == "" || g.DisplayName == q.DisplayName)
	}, q.After, q.Limit)
	return GroupPage{Groups: gs, Total: total, Next: next}, nil
}

func (d *memDir) CreateGroup(_ context.Context, a GroupAttrs) (Group, error) {
	d.seq++
	g := Group{ID: "g" + strconv.Itoa(d.seq), GroupAttrs: a}
	d.groups[g.ID] = g
	return g, nil
}

func (d *memDir) UpdateGroup(_ context.Context, id string, ops []GroupOp) (Group, error) {
	g, ok := d.groups[id]
	if !ok {
		return Group{}, &Error{Status: http.StatusNotFound}
	}
	d.updates = append(d.updates, ops)
	for _, o := range ops {
		switch {
		case o.Path == PathDisplayName:
			g.DisplayName = o.Value
		case o.Path == PathExternalID:
			g.ExternalID = o.Value
		case o.Op == OpReplace:
			g.Members = slices.Clone(o.Members)
		case o.Op == OpAdd:
			g.Members = append(g.Members, o.Members...)
		case o.Op == OpRemove:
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
	d := &memDir{users: map[string]User{}, groups: map[string]Group{}}
	s := &Server{Directory: d, Base: "https://idp.example/scim/v2"}
	return d, http.StripPrefix("/scim/v2", s)
}

func do(t *testing.T, h http.Handler, method, path, body string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, "https://idp.example/scim/v2/"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", ContentType)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent && w.Header().Get("Content-Type") != ContentType {
		t.Fatalf("%s %s: content type %q", method, path, w.Header().Get("Content-Type"))
	}
	var m map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	return w.Code, m
}

// TestUsers follows a client's user life cycle: filter probe, create,
// conflict, PATCH with a string boolean and unmodelled attributes,
// PATCH without a path, delete.
func TestUsers(t *testing.T) {
	d, h := newServer()
	code, m := do(t, h, "GET", `Users?filter=userName+eq+"ann@corp.example"`, "")
	if code != 200 || m["totalResults"].(float64) != 0 {
		t.Fatalf("probe %d %v", code, m)
	}
	r := httptest.NewRequestWithContext(t.Context(), "POST", "https://idp.example/scim/v2/Users", strings.NewReader(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"e-1",
		"userName":"ann@corp.example","active":null,"name":{"givenName":"Ann"},"emails":[{"type":"home","value":"x@y"},{"primary":true,"type":"work","value":"ann@corp.example"}]}`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	if w.Code != 201 || m["id"] != "id1" || m["externalId"] != "e-1" || m["active"] != true || d.users["id1"].Email != "ann@corp.example" ||
		w.Header().Get("Location") != "https://idp.example/scim/v2/Users/id1" || m["meta"].(map[string]any)["location"] != w.Header().Get("Location") {
		t.Fatalf("create %d %v %v", w.Code, m, w.Header())
	}
	if code, m = do(t, h, "POST", "Users", `{"externalId":"e-1","userName":"x"}`); code != 409 || m["scimType"] != TypeUniqueness {
		t.Fatalf("duplicate %d %v", code, m)
	}
	if code, m = do(t, h, "POST", "Users", `{"externalId":"e-2"}`); code != 400 || m["scimType"] != TypeInvalidValue {
		t.Fatalf("no userName %d %v", code, m)
	}
	code, m = do(t, h, "PATCH", "Users/id1", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"Replace","path":"active","value":"False"},{"op":"replace","path":"name.givenName","value":"A"},
		{"op":"add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber","value":"7"},
		{"op":"replace","path":"emails[type eq \"work\"].value","value":"ann@new.example"}]}`)
	if code != 200 || m["active"] != false || d.users["id1"].UserName != "ann@corp.example" || d.users["id1"].Email != "ann@new.example" {
		t.Fatalf("patch %d %v", code, m)
	}
	if code, m = do(t, h, "PATCH", "Users/id1", `{"Operations":[{"op":"replace","value":{"active":true,"urn:ietf:params:scim:schemas:core:2.0:User:userName":"ann2","title":"x"}},
		{"op":"remove","path":"emails[type eq \"home\"]"}]}`); code != 200 || m["userName"] != "ann2" || m["active"] != true || d.users["id1"].Email == "" {
		t.Fatalf("patch object %d %v", code, m)
	}
	if code, _ = do(t, h, "PATCH", "Users/id1", `{"Operations":[{"op":"remove","path":"emails[value eq \"ANN@new.example\"]"}]}`); code != 200 || d.users["id1"].Email != "" {
		t.Fatalf("remove email %d %+v", code, d.users["id1"])
	}
	if code, m = do(t, h, "PATCH", "Users/id1", `{"Operations":[{"op":"replace","path":"active","value":"maybe"}]}`); code != 400 || m["scimType"] != TypeInvalidValue {
		t.Fatalf("patch bad value %d %v", code, m)
	}
	if code, m = do(t, h, "PATCH", "Users/id1", `{"Operations":[{"op":"remove","path":"userName"}]}`); code != 400 || m["scimType"] != TypeInvalidValue {
		t.Fatalf("patch required %d %v", code, m)
	}
	if code, m = do(t, h, "PATCH", "Users/id1", `{"Operations":[{"op":"move","path":"userName"}]}`); code != 400 || m["scimType"] != TypeInvalidSyntax {
		t.Fatalf("patch op %d %v", code, m)
	}
	if code, m = do(t, h, "PUT", "Users/id1", `{"userName":"taken"}`); code != 409 || m["detail"] != "in use" {
		t.Fatalf("directory error %d %v", code, m)
	}
	if code, m = do(t, h, "PUT", "Users/id1", `{"userName":"ann3"}`); code != 200 || m["externalId"] != nil || m["active"] != true {
		t.Fatalf("put %d %v", code, m)
	}
	if code, m = do(t, h, "GET", `Users?filter=title+eq+"x"`, ""); code != 400 || m["scimType"] != TypeInvalidFilter {
		t.Fatalf("unsupported filter %d %v", code, m)
	}
	if code, _ = do(t, h, "DELETE", "Users/id1", ""); code != 204 {
		t.Fatalf("delete %d", code)
	}
	if code, m = do(t, h, "GET", "Users/id1", ""); code != 404 || m["status"] != "404" || m["schemas"].([]any)[0] != SchemaError {
		t.Fatalf("gone %d %v", code, m)
	}
	if code, _ = do(t, h, "PUT", "Users/id1", `{"userName":"x"}`); code != 404 {
		t.Fatalf("put missing %d", code)
	}
	if code, _ = do(t, h, "POST", "Users", "{"); code != 400 {
		t.Fatalf("bad json %d", code)
	}
	if code, _ = do(t, h, "POST", "Users", `{"userName":"`+strings.Repeat("a", bodyMax)+`"}`); code != 413 {
		t.Fatalf("too large %d", code)
	}
	if code, _ = do(t, h, "DELETE", "Users", ""); code != 405 {
		t.Fatalf("method %d", code)
	}
	if code, _ = do(t, h, "GET", "Users/a/b", ""); code != 404 {
		t.Fatalf("deep path %d", code)
	}
	d.users["a/b"] = User{ID: "a/b", UserAttrs: UserAttrs{UserName: "slash"}}
	if code, m = do(t, h, "GET", "Users/a%2Fb", ""); code != 200 || m["userName"] != "slash" ||
		m["meta"].(map[string]any)["location"] != "https://idp.example/scim/v2/Users/a%2Fb" {
		t.Fatalf("escaped id %d %v", code, m)
	}
}

// TestGroups: create with members, PATCH add/remove (filter path) and
// rename, excludedAttributes, the membership filter, PUT, delete.
func TestGroups(t *testing.T) {
	d, h := newServer()
	if code, m := do(t, h, "POST", "Groups", `{"members":[]}`); code != 400 || m["scimType"] != TypeInvalidValue {
		t.Fatalf("no displayName %d %v", code, m)
	}
	code, m := do(t, h, "POST", "Groups", `{"displayName":"staff","externalId":"x-1","members":[{"value":"e-1"}]}`)
	if code != 201 || m["displayName"] != "staff" || m["externalId"] != "x-1" {
		t.Fatalf("create %d %v", code, m)
	}
	id := m["id"].(string)
	code, _ = do(t, h, "PATCH", "Groups/"+id, `{"Operations":[{"op":"Add","path":"members","value":[{"value":"e-2"}]},
		{"op":"Remove","path":"members[value eq \"e-1\"]"},{"op":"Replace","path":"displayName","value":"staff2"},{"op":"replace","path":"title","value":"x"}]}`)
	if code != 200 {
		t.Fatalf("patch %d", code)
	}
	if g := d.groups[id]; g.DisplayName != "staff2" || !slices.Equal(g.Members, []string{"e-2"}) {
		t.Fatalf("group %+v", g)
	}
	if code, m = do(t, h, "GET", "Groups/"+id+"?excludedAttributes=members", ""); code != 200 || m["displayName"] != "staff2" || m["members"] != nil {
		t.Fatalf("get %d %v", code, m)
	}
	for member, n := range map[string]float64{"e-2": 1, "e-1": 0} {
		if code, m = do(t, h, "GET", `Groups?excludedAttributes=members&filter=id+eq+"`+id+`"+and+members[value+eq+"`+member+`"]`, ""); code != 200 || m["totalResults"] != n {
			t.Fatalf("member %s: %d %v", member, code, m)
		}
	}
	if code, _ = do(t, h, "GET", `Groups?filter=displayName+eq+"x"+and+members[value+eq+"e"]`, ""); code != 400 {
		t.Fatalf("member filter without id %d", code)
	}
	if code, _ = do(t, h, "PATCH", "Groups/none", `{"Operations":[]}`); code != 404 {
		t.Fatalf("patch missing %d", code)
	}
	if code, _ = do(t, h, "PATCH", "Groups/"+id, `{"Operations":[{"op":"remove","path":"displayName"}]}`); code != 400 {
		t.Fatalf("remove displayName %d", code)
	}
	if code, _ = do(t, h, "PUT", "Groups/"+id, `{"displayName":"s3"}`); code != 200 || len(d.groups[id].Members) != 0 || d.groups[id].ExternalID != "" {
		t.Fatalf("put %d %+v", code, d.groups[id])
	}
	if code, _ = do(t, h, "DELETE", "Groups/"+id, ""); code != 204 || len(d.groups) != 0 {
		t.Fatalf("delete %d", code)
	}
}

// TestGroupPatchOrder: PATCH operations reach UpdateGroup as one call
// in their order; filter paths, composite values and a valueless
// members remove become steps in place (RFC 7644 §3.5.2).
func TestGroupPatchOrder(t *testing.T) {
	d, h := newServer()
	d.groups["g"] = Group{ID: "g", GroupAttrs: GroupAttrs{DisplayName: "staff", Members: []string{"e-1"}}}
	code, m := do(t, h, "PATCH", "Groups/g", `{"Operations":[{"op":"remove","path":"members[value eq \"e-1\"]"},
		{"op":"add","path":"members","value":[{"value":"e-1"},{"value":"e-2"}]},{"op":"Remove","path":"members","value":[{"value":"e-2"}]},
		{"op":"replace","value":{"members":[{"value":"e-9"}],"displayName":"crew"}},{"op":"remove","path":"members"},{"op":"add","path":"members","value":[{"value":"e-3"}]},
		{"op":"add","value":{"members":[{"value":"e-4"}]}},{"op":"replace","path":"externalId","value":"x"}]}`)
	if code != 200 || m["displayName"] != "crew" {
		t.Fatalf("patch %d %v", code, m)
	}
	want := []GroupOp{
		{Op: OpRemove, Path: PathMembers, Members: []string{"e-1"}},
		{Op: OpAdd, Path: PathMembers, Members: []string{"e-1", "e-2"}},
		{Op: OpRemove, Path: PathMembers, Members: []string{"e-2"}},
		{Op: OpReplace, Path: PathDisplayName, Value: "crew"},
		{Op: OpReplace, Path: PathMembers, Members: []string{"e-9"}},
		{Op: OpReplace, Path: PathMembers, Members: []string{}},
		{Op: OpAdd, Path: PathMembers, Members: []string{"e-3"}},
		{Op: OpAdd, Path: PathMembers, Members: []string{"e-4"}},
		{Op: OpReplace, Path: PathExternalID, Value: "x"},
	}
	if len(d.updates) != 1 || !reflect.DeepEqual(d.updates[0], want) {
		t.Fatalf("ops %+v", d.updates)
	}
	if g := d.groups["g"]; !slices.Equal(g.Members, []string{"e-3", "e-4"}) || g.ExternalID != "x" {
		t.Fatalf("group %+v", g)
	}
	// a bad operation sends nothing
	if code, _ = do(t, h, "PATCH", "Groups/g", `{"Operations":[{"op":"add","path":"members","value":[{"value":"e-5"}]},{"op":"move","path":"members"}]}`); code != 400 || len(d.updates) != 1 {
		t.Fatalf("bad op %d, %d updates", code, len(d.updates))
	}
	if code, _ = do(t, h, "PATCH", "Groups/g", `{"Operations":[{"op":"remove","path":"members[value eq x]"}]}`); code != 400 || len(d.updates) != 1 {
		t.Fatalf("bad member path %d", code)
	}
}

// TestPaging walks the directory's cursor pages for an offset window
// (RFC 7644 §3.4.2.4).
func TestPaging(t *testing.T) {
	d, h := newServer()
	for i := range 7 {
		id := "u" + strconv.Itoa(i)
		d.users[id] = User{ID: id, UserAttrs: UserAttrs{UserName: id}}
	}
	for _, tc := range []struct {
		query string
		ids   []string
	}{
		{"", []string{"u0", "u1", "u2", "u3", "u4", "u5", "u6"}},
		{"?startIndex=3&count=3", []string{"u2", "u3", "u4"}},
		{"?startIndex=0&count=2", []string{"u0", "u1"}},
		{"?startIndex=7&count=5", []string{"u6"}},
		{"?startIndex=9", []string{}},
		{"?count=-1", []string{}},
		{`?filter=userName+eq+"U3"`, []string{"u3"}},
		{`?filter=id+eq+"u5"`, []string{"u5"}},
	} {
		code, m := do(t, h, "GET", "Users"+tc.query, "")
		ids := []string{}
		for _, r := range m["Resources"].([]any) {
			ids = append(ids, r.(map[string]any)["id"].(string))
		}
		if code != 200 || !slices.Equal(ids, tc.ids) || int(m["itemsPerPage"].(float64)) != len(ids) {
			t.Fatalf("%s: %d %v", tc.query, code, m)
		}
	}
}

func TestResponseBytes(t *testing.T) {
	d, h := newServer()
	d.users["u"] = User{ID: "u", UserAttrs: UserAttrs{UserName: "ann"}}
	d.groups["g"] = Group{ID: "g", GroupAttrs: GroupAttrs{DisplayName: "staff", Members: []string{"u"}}}
	for _, tc := range []struct {
		path string
		code int
		want string
	}{
		{"Users?startIndex=2&count=1", 200, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":1,"startIndex":2,"itemsPerPage":0,"Resources":[]}`},
		{"Groups?count=0", 200, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":1,"startIndex":1,"itemsPerPage":0,"Resources":[]}`},
		{"Groups?filter=unsupported+eq+%22x%22", 400, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"400","scimType":"invalidFilter","detail":"unsupported filter"}`},
		{"Users?filter=malformed", 400, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"400","scimType":"invalidFilter","detail":"unsupported filter"}`},
		{"Users?filter=userName+eq+bare", 400, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"400","scimType":"invalidFilter","detail":"unsupported filter"}`},
		{"Nope", 404, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"404","detail":"unknown resource"}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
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
	_, h := newServer()
	if code, m := do(t, h, "GET", "ServiceProviderConfig", ""); code != 200 || m["patch"].(map[string]any)["supported"] != true {
		t.Fatalf("spc %d %v", code, m)
	}
	for _, p := range []string{"ResourceTypes", "Schemas"} {
		if code, m := do(t, h, "GET", p, ""); code != 200 || m["totalResults"].(float64) != 2 {
			t.Fatalf("%s %d %v", p, code, m)
		}
	}
	if code, m := do(t, h, "GET", "Schemas/"+SchemaGroup, ""); code != 200 || m["name"] != "Group" {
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
	w := httptest.NewRecorder()
	WriteError(w, &Error{Status: http.StatusUnauthorized, Detail: "bearer token required"})
	if w.Code != 401 || w.Body.String() != `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"401","detail":"bearer token required"}`+"\n" {
		t.Fatalf("got %d %q", w.Code, w.Body.String())
	}
}

// TestReviewEdges covers filter values with " and " and escapes,
// member ids keeping their case, out-of-range error statuses and
// single-object emails.
func TestReviewEdges(t *testing.T) {
	for _, tc := range []struct {
		in    string
		f     filterTerm
		error bool
	}{
		{`displayName eq "Sales and Marketing"`, filterTerm{attr: "displayname", val: "Sales and Marketing"}, false},
		{`displayName eq "a\/b \"q\""`, filterTerm{attr: "displayname", val: `a/b "q"`}, false},
		{`id eq "g" AND members[value eq "U1"]`, filterTerm{attr: "id", val: "g", member: "U1"}, false},
		{`urn:ietf:params:scim:schemas:core:2.0:Group:displayName eq "x"`, filterTerm{attr: "displayname", val: "x"}, false},
		{`primary eq true`, filterTerm{attr: "primary", val: "true"}, false},
		{`displayName eq "\x41"`, filterTerm{}, true},
		{`displayName eq "x" or id eq "y"`, filterTerm{}, true},
		{`displayName co "x"`, filterTerm{}, true},
	} {
		f, err := parseFilter(tc.in, SchemaGroup)
		if (err != nil) != tc.error || f != tc.f {
			t.Errorf("%s: %+v %v", tc.in, f, err)
		}
	}
	d, h := newServer()
	d.groups["g"] = Group{ID: "g", GroupAttrs: GroupAttrs{DisplayName: "staff", Members: []string{"00uAbC", "00uabc"}}}
	if code, _ := do(t, h, "PATCH", "Groups/g", `{"Operations":[{"op":"remove","path":"members[value eq \"00uAbC\"]"},
		{"op":"replace","path":"members[value eq \"00uabc\"].display","value":"x"}]}`); code != 200 || !slices.Equal(d.groups["g"].Members, []string{"00uabc"}) {
		t.Fatalf("member case %d %+v", code, d.groups["g"])
	}
	if code, m := do(t, h, "PATCH", "Groups/g", `{"Operations":[{"op":"replace","path":"displayName","value":7}]}`); code != 400 || m["scimType"] != TypeInvalidValue {
		t.Fatalf("bad value type %d %v", code, m)
	}
	if code, _ := do(t, h, "PATCH", "Groups/g", `{"Operations":[{"op":"replace","path":"title","value":"x"}]}`); code != 200 || len(d.updates) != 1 {
		t.Fatalf("no-op patch wrote: %d %d", code, len(d.updates))
	}
	d.users["u"] = User{ID: "u", UserAttrs: UserAttrs{UserName: "ann"}}
	if code, _ := do(t, h, "PATCH", "Users/u", `{"Operations":[{"op":"add","path":"emails","value":{"value":"a@b","primary":true}}]}`); code != 200 || d.users["u"].Email != "a@b" {
		t.Fatalf("email object %d %+v", code, d.users["u"])
	}
	if code, _ := do(t, h, "PATCH", "Users/u", `{"Operations":[{"op":"remove","path":"emails[primary eq true]"}]}`); code != 200 || d.users["u"].Email != "" {
		t.Fatalf("email primary remove %d %+v", code, d.users["u"])
	}
	w := httptest.NewRecorder()
	WriteError(w, &Error{Detail: "x"})
	if w.Code != 500 || !strings.Contains(w.Body.String(), `"status":"500"`) {
		t.Fatalf("zero status %d %q", w.Code, w.Body.String())
	}
}
