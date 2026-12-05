package scimtest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/djylb/idpx/scim"
)

// TestDirectory checks a Directory against the contract a scim.Server
// relies on, through the Server's HTTP interface: ids it assigns, 404
// and 409 errors, case-insensitive userName lookup, cursor paging,
// ordered group updates and, when it implements scim.Conditional,
// versions and ETags. newDir returns an empty Directory per subtest;
// the Directory must accept the ids of its users as group members.
func TestDirectory(t *testing.T, newDir func(t *testing.T) scim.Directory) {
	t.Helper()
	t.Run("Users", func(t *testing.T) { testUsers(t, client(t, newDir(t))) })
	t.Run("Paging", func(t *testing.T) {
		d := newDir(t)
		testPaging(t, client(t, d))
		testCursor(t, d)
	})
	t.Run("Groups", func(t *testing.T) { testGroups(t, client(t, newDir(t))) })
	t.Run("GroupOrder", func(t *testing.T) { testGroupOrder(t, client(t, newDir(t))) })
	t.Run("Versions", func(t *testing.T) {
		d := newDir(t)
		if _, ok := d.(scim.Conditional); !ok {
			t.Skip("the Directory is not scim.Conditional")
		}
		testVersions(t, client(t, d))
	})
}

// tc sends requests to a Server around one Directory.
type tc struct {
	t *testing.T
	h http.Handler
}

func client(t *testing.T, d scim.Directory) *tc {
	t.Helper()
	return &tc{t: t, h: &scim.Server{Directory: d}}
}

// response is a decoded response.
type response struct {
	Header http.Header
	Body   map[string]any
	Code   int
}

// do sends a request with a JSON body (empty: none) and headers given
// as name, value pairs.
func (c *tc) do(method, path, body string, header ...string) response {
	c.t.Helper()
	r := httptest.NewRequestWithContext(c.t.Context(), method, "/"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", scim.ContentType)
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	res := response{Code: w.Code, Header: w.Header()}
	if w.Body.Len() > 0 && json.Unmarshal(w.Body.Bytes(), &res.Body) != nil {
		c.t.Fatalf("%s %s: body is not JSON: %q", method, path, w.Body.String())
	}
	return res
}

// must sends a request and fails unless the status is code.
func (c *tc) must(code int, method, path, body string, header ...string) response {
	c.t.Helper()
	res := c.do(method, path, body, header...)
	if res.Code != code {
		c.t.Fatalf("%s %s: status %d, want %d: %v", method, path, res.Code, code, res.Body)
	}
	return res
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// ids are the ids of a list response's resources.
func ids(res response) []string {
	rs, _ := res.Body["Resources"].([]any)
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		m, _ := r.(map[string]any)
		out = append(out, str(m, "id"))
	}
	return out
}

func total(res response) int {
	f, _ := res.Body["totalResults"].(float64)
	return int(f)
}

func members(res response) []string {
	ms, _ := res.Body["members"].([]any)
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		mm, _ := m.(map[string]any)
		out = append(out, str(mm, "value"))
	}
	slices.Sort(out)
	return out
}

func (c *tc) createUser(name string) string {
	c.t.Helper()
	res := c.must(http.StatusCreated, "POST", "Users", `{"userName":"`+name+`","externalId":"ext-`+name+`"}`)
	id := str(res.Body, "id")
	if id == "" || str(res.Body, "userName") != name {
		c.t.Fatalf("create %s: %v", name, res.Body)
	}
	return id
}

func testUsers(t *testing.T, c *tc) {
	t.Helper()
	id := c.createUser("ann")
	if res := c.do("POST", "Users", `{"userName":"ANN"}`); res.Code != http.StatusConflict || str(res.Body, "scimType") != scim.TypeUniqueness {
		t.Fatalf("duplicate userName: %d %v", res.Code, res.Body)
	}
	if res := c.must(http.StatusOK, "GET", "Users/"+id, ""); str(res.Body, "userName") != "ann" || res.Body["active"] != true {
		t.Fatalf("get: %v", res.Body)
	}
	testUserFilters(t, c, id)
	c.must(http.StatusOK, "PUT", "Users/"+id, `{"userName":"ann2","active":false,"emails":[{"value":"a@example.com"}]}`)
	if res := c.must(http.StatusOK, "GET", "Users/"+id, ""); str(res.Body, "userName") != "ann2" || res.Body["active"] != false {
		t.Fatalf("after put: %v", res.Body)
	}
	c.must(http.StatusOK, "PATCH", "Users/"+id, `{"Operations":[{"op":"replace","path":"active","value":true}]}`)
	c.must(http.StatusNoContent, "DELETE", "Users/"+id, "")
	c.must(http.StatusNotFound, "GET", "Users/"+id, "")
	c.must(http.StatusNotFound, "PUT", "Users/"+id, `{"userName":"x"}`)
	c.must(http.StatusNotFound, "DELETE", "Users/"+id, "")
}

func testPaging(t *testing.T, c *tc) {
	t.Helper()
	all := make([]string, 0, pagingUserCount)
	for i := range pagingUserCount {
		all = append(all, c.createUser("user"+strconv.Itoa(i)))
	}
	res := c.must(http.StatusOK, "GET", "Users?count=1000", "")
	got := ids(res)
	if total(res) != pagingUserCount || len(got) != pagingUserCount {
		t.Fatalf("all: %v", res.Body)
	}
	for i, id := range all {
		if !slices.Contains(got, id) {
			t.Fatalf("user %d missing from %v", i, got)
		}
	}
	testPageWindows(t, c, got)
	if w := c.must(http.StatusOK, "GET", "Users?count=0", ""); total(w) != pagingUserCount || len(ids(w)) != 0 {
		t.Fatalf("count=0: %v", w.Body)
	}
}

// testCursor walks FindUsers by Next cursors two at a time: the pages
// are disjoint and cover every user.
func testCursor(t *testing.T, d scim.Directory) {
	t.Helper()
	seen := map[string]bool{}
	after := ""
	for range 100 {
		p, err := d.FindUsers(t.Context(), scim.UserQuery{After: after, Limit: cursorPageSize})
		if err != nil || len(p.Users) > cursorPageSize || p.Total != pagingUserCount {
			t.Fatalf("page after %q: %+v %v", after, p, err)
		}
		for _, u := range p.Users {
			if seen[u.ID] {
				t.Fatalf("user %s on two pages", u.ID)
			}
			seen[u.ID] = true
		}
		if p.Next == "" {
			break
		}
		after = p.Next
	}
	if len(seen) != pagingUserCount {
		t.Fatalf("cursor walk saw %d of 7 users", len(seen))
	}
}

func testGroups(t *testing.T, c *tc) {
	t.Helper()
	u1, u2 := c.createUser("m1"), c.createUser("m2")
	res := c.must(http.StatusCreated, "POST", "Groups", `{"displayName":"Staff","externalId":"gx","members":[{"value":"`+u1+`"}]}`)
	id := str(res.Body, "id")
	if id == "" || !slices.Equal(members(res), []string{u1}) {
		t.Fatalf("create: %v", res.Body)
	}
	for _, f := range []string{`displayName eq "staff"`, `externalId eq "gx"`, `id eq "` + id + `"`} {
		if l := c.must(http.StatusOK, "GET", "Groups?filter="+urlq(f), ""); !slices.Equal(ids(l), []string{id}) {
			t.Fatalf("filter %s: %v", f, l.Body)
		}
	}
	if g := c.must(http.StatusOK, "GET", "Groups/"+id+"?excludedAttributes=members", ""); g.Body["members"] != nil {
		t.Fatalf("excluded members: %v", g.Body)
	}
	c.must(http.StatusOK, "PATCH", "Groups/"+id, `{"Operations":[{"op":"add","path":"members","value":[{"value":"`+u2+`"}]},{"op":"replace","path":"displayName","value":"Crew"}]}`)
	g := c.must(http.StatusOK, "GET", "Groups/"+id, "")
	want := []string{u1, u2}
	slices.Sort(want)
	if !slices.Equal(members(g), want) || str(g.Body, "displayName") != "Crew" {
		t.Fatalf("after add: %v", g.Body)
	}
	c.must(http.StatusOK, "PUT", "Groups/"+id, `{"displayName":"Crew","externalId":"gx"}`)
	if g = c.must(http.StatusOK, "GET", "Groups/"+id, ""); len(members(g)) != 0 {
		t.Fatalf("put cleared members: %v", g.Body)
	}
	c.must(http.StatusNotFound, "PATCH", "Groups/missing", `{"Operations":[{"op":"add","path":"members","value":[{"value":"`+u1+`"}]}]}`)
	c.must(http.StatusNoContent, "DELETE", "Groups/"+id, "")
	c.must(http.StatusNotFound, "GET", "Groups/"+id, "")
}

// testGroupOrder: the steps of one PATCH apply in their order.
func testGroupOrder(t *testing.T, c *tc) {
	t.Helper()
	u1, u2 := c.createUser("o1"), c.createUser("o2")
	id := str(c.must(http.StatusCreated, "POST", "Groups", `{"displayName":"order"}`).Body, "id")
	add := func(u string) string { return `{"op":"add","path":"members","value":[{"value":"` + u + `"}]}` }
	rm := func(u string) string { return `{"op":"remove","path":"members[value eq \"` + u + `\"]"}` }
	c.must(http.StatusOK, "PATCH", "Groups/"+id, `{"Operations":[`+add(u1)+`,`+rm(u1)+`,`+rm(u2)+`,`+add(u2)+`]}`)
	if g := c.must(http.StatusOK, "GET", "Groups/"+id, ""); !slices.Equal(members(g), []string{u2}) {
		t.Fatalf("ordered steps: %v", g.Body)
	}
}

func testVersions(t *testing.T, c *tc) {
	t.Helper()
	res := c.must(http.StatusCreated, "POST", "Users", `{"userName":"ver"}`)
	id, tag := str(res.Body, "id"), res.Header.Get("ETag")
	if tag == "" {
		t.Fatal("no ETag on create")
	}
	c.must(http.StatusNotModified, "GET", "Users/"+id, "", "If-None-Match", tag)
	res = c.must(http.StatusOK, "PUT", "Users/"+id, `{"userName":"ver2"}`, "If-Match", tag)
	if res.Header.Get("ETag") == tag {
		t.Fatal("version unchanged by a write")
	}
	c.must(http.StatusPreconditionFailed, "PUT", "Users/"+id, `{"userName":"ver3"}`, "If-Match", tag)
	c.must(http.StatusPreconditionFailed, "DELETE", "Users/"+id, "", "If-Match", tag)
	gres := c.must(http.StatusCreated, "POST", "Groups", `{"displayName":"vg"}`)
	gid, gtag := str(gres.Body, "id"), gres.Header.Get("ETag")
	c.must(http.StatusOK, "PATCH", "Groups/"+gid, `{"Operations":[{"op":"replace","path":"displayName","value":"vg2"}]}`, "If-Match", gtag)
	c.must(http.StatusPreconditionFailed, "PATCH", "Groups/"+gid, `{"Operations":[{"op":"replace","path":"displayName","value":"vg3"}]}`, "If-Match", gtag)
	c.must(http.StatusNoContent, "DELETE", "Users/"+id, "", "If-Match", "*")
}

// urlq escapes a query value.
func urlq(s string) string { return url.QueryEscape(s) }

func testUserFilters(t *testing.T, c *tc, id string) {
	t.Helper()
	for _, f := range []string{`userName eq "Ann"`, `externalId eq "ext-ann"`, `id eq "` + id + `"`} {
		if res := c.must(http.StatusOK, "GET", "Users?filter="+urlq(f), ""); total(res) != 1 || !slices.Equal(ids(res), []string{id}) {
			t.Fatalf("filter %s: %v", f, res.Body)
		}
	}
	if res := c.must(http.StatusOK, "GET", "Users?filter="+urlq(`userName eq "bob"`), ""); total(res) != 0 {
		t.Fatalf("no match: %v", res.Body)
	}
}

func testPageWindows(t *testing.T, c *tc, got []string) {
	t.Helper()
	// windows join up to the whole list, in the same order
	var walk []string
	for start := 1; start <= pagingUserCount; start += 3 {
		w := c.must(http.StatusOK, "GET", "Users?startIndex="+strconv.Itoa(start)+"&count=3", "")
		if total(w) != pagingUserCount {
			t.Fatalf("window %d total: %v", start, w.Body)
		}
		walk = append(walk, ids(w)...)
	}
	if !slices.Equal(walk, got) {
		t.Fatalf("windows %v, list %v", walk, got)
	}
}

const (
	pagingUserCount = 7
	cursorPageSize  = 2
)
