package scim

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Schema and message URNs.
const (
	SchemaUser   = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup  = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SchemaList   = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	SchemaPatch  = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	SchemaError  = "urn:ietf:params:scim:api:messages:2.0:Error"
	schemaSPC    = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	schemaRT     = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	schemaSchema = "urn:ietf:params:scim:schemas:core:2.0:Schema"
)

// ContentType is the media type of SCIM responses.
const ContentType = "application/scim+json"

const (
	bodyMax      = 1 << 20
	maxCount     = 1000
	defaultCount = 100
	idLen        = 16
)

// Server serves SCIM requests whose URL path is relative to the
// service root ("/Users", "/Groups/{id}", "/ServiceProviderConfig",
// ...); mount it with http.StripPrefix. A Server is safe for concurrent
// use and cheap to build per request.
//
// A created resource's id is the externalId of the request, or a random
// id when it has none.
type Server struct {
	Directory Directory
	// Base is the absolute URL of the service root, without a trailing
	// slash, for meta.location; empty leaves locations out.
	Base string
	// Rand makes generated ids; nil uses crypto/rand.
	Rand io.Reader
}

type req struct {
	s   *Server
	w   http.ResponseWriter
	r   *http.Request
	ctx context.Context
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) > 2 || parts[0] == "" {
		fail(w, http.StatusNotFound, "", "unknown resource")
		return
	}
	res, id := parts[0], ""
	if len(parts) == 2 {
		id = parts[1]
	}
	q := &req{s: s, w: w, r: r, ctx: r.Context()}
	get := r.Method == http.MethodGet && id == ""
	switch {
	case res == "ServiceProviderConfig" && get:
		writeJSON(w, http.StatusOK, serviceProviderConfig)
	case res == "ResourceTypes" && get:
		writeJSON(w, http.StatusOK, fixedList(resourceTypes))
	case res == "Schemas" && get:
		writeJSON(w, http.StatusOK, fixedList(schemas))
	case res == "Users":
		q.users(id)
	case res == "Groups":
		q.groups(id)
	default:
		fail(w, http.StatusNotFound, "", "unknown resource")
	}
}

// fail writes the response of a Directory error.
func (q *req) fail(err error) {
	if e, ok := errors.AsType[*Error](err); ok {
		WriteError(q.w, e)
		return
	}
	fail(q.w, http.StatusInternalServerError, "", "directory error")
}

func notFound() *Error { return &Error{Status: http.StatusNotFound, Detail: "resource not found"} }

func (q *req) body(v any) bool {
	b, err := io.ReadAll(io.LimitReader(q.r.Body, bodyMax+1))
	if err != nil {
		fail(q.w, http.StatusBadRequest, TypeInvalidSyntax, "body unreadable")
		return false
	}
	if len(b) > bodyMax {
		fail(q.w, http.StatusRequestEntityTooLarge, "", "body too large")
		return false
	}
	if json.Unmarshal(b, v) != nil {
		fail(q.w, http.StatusBadRequest, TypeInvalidSyntax, "body is not SCIM JSON")
		return false
	}
	return true
}

func (q *req) location(res, id string) string {
	if q.s.Base == "" {
		return ""
	}
	return q.s.Base + "/" + res + "/" + id
}

func (s *Server) newID() (string, error) {
	r := s.Rand
	if r == nil {
		r = rand.Reader
	}
	b := make([]byte, idLen)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// createID is the id of a resource created with externalId ext.
func (q *req) createID(ext string, exists func(string) (bool, error)) (string, bool) {
	if ext == "" {
		id, err := q.s.newID()
		if err != nil {
			q.fail(err)
			return "", false
		}
		return id, true
	}
	found, err := exists(ext)
	if err != nil {
		q.fail(err)
		return "", false
	}
	if found {
		fail(q.w, http.StatusConflict, TypeUniqueness, "resource exists")
		return "", false
	}
	return ext, true
}

func methodNotAllowed(w http.ResponseWriter) {
	fail(w, http.StatusMethodNotAllowed, "", "method not allowed")
}

// --- Users ---

type email struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

type meta struct {
	ResourceType string `json:"resourceType"`
	Created      string `json:"created,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	Location     string `json:"location,omitempty"`
}

type userRes struct {
	Schemas    []string `json:"schemas"`
	ID         string   `json:"id"`
	ExternalID string   `json:"externalId,omitempty"`
	UserName   string   `json:"userName"`
	Active     bool     `json:"active"`
	Emails     []email  `json:"emails,omitempty"`
	Meta       meta     `json:"meta"`
}

// userIn is a User body; Active is nil when absent (true on create).
type userIn struct {
	ExternalID string  `json:"externalId"`
	UserName   string  `json:"userName"`
	Active     *flex   `json:"active"`
	Emails     []email `json:"emails"`
}

// flex is a boolean some clients send as a string ("False").
type flex bool

func (f *flex) UnmarshalJSON(b []byte) error {
	v, err := strconv.ParseBool(strings.ToLower(strings.Trim(string(b), `"`)))
	*f = flex(v)
	return err
}

func (in userIn) attrs() UserAttrs {
	return UserAttrs{UserName: in.UserName, Email: primaryEmail(in.Emails), Active: in.Active == nil || bool(*in.Active)}
}

func primaryEmail(es []email) string {
	for _, e := range es {
		if e.Primary {
			return e.Value
		}
	}
	if len(es) > 0 {
		return es[0].Value
	}
	return ""
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (q *req) userOf(u User) userRes {
	r := userRes{Schemas: []string{SchemaUser}, ID: u.ID, ExternalID: u.ExternalID, UserName: u.UserName, Active: u.Active,
		Meta: meta{ResourceType: "User", Created: stamp(u.Created), LastModified: stamp(u.LastModified), Location: q.location("Users", u.ID)}}
	if u.Email != "" {
		r.Emails = []email{{Value: u.Email, Type: "work", Primary: true}}
	}
	return r
}

func (q *req) findUser(id string) (*User, error) {
	p, err := q.s.Directory.FindUsers(q.ctx, UserQuery{ID: id, Limit: 1})
	if err != nil {
		return nil, err
	}
	if len(p.Users) == 0 {
		return nil, notFound()
	}
	return &p.Users[0], nil
}

func (q *req) users(id string) {
	m := q.r.Method
	switch {
	case id == "" && m == http.MethodGet:
		q.listUsers()
	case id == "" && m == http.MethodPost:
		var in userIn
		if !q.body(&in) {
			return
		}
		nid, ok := q.createID(in.ExternalID, func(ext string) (bool, error) {
			p, err := q.s.Directory.FindUsers(q.ctx, UserQuery{ID: ext, Limit: 1})
			return len(p.Users) > 0, err
		})
		if ok {
			q.putUser(nid, in.attrs(), http.StatusCreated)
		}
	case id == "":
		methodNotAllowed(q.w)
	case m == http.MethodGet:
		u, err := q.findUser(id)
		if err != nil {
			q.fail(err)
			return
		}
		writeJSON(q.w, http.StatusOK, q.userOf(*u))
	case m == http.MethodPut:
		var in userIn
		if !q.body(&in) {
			return
		}
		if _, err := q.findUser(id); err != nil {
			q.fail(err)
			return
		}
		q.putUser(id, in.attrs(), http.StatusOK)
	case m == http.MethodPatch:
		q.patchUser(id)
	case m == http.MethodDelete:
		if err := q.s.Directory.DeleteUser(q.ctx, id); err != nil {
			q.fail(err)
			return
		}
		q.w.WriteHeader(http.StatusNoContent)
	default:
		methodNotAllowed(q.w)
	}
}

func (q *req) putUser(id string, a UserAttrs, status int) {
	u, err := q.s.Directory.PutUser(q.ctx, id, a)
	if err != nil {
		q.fail(err)
		return
	}
	writeJSON(q.w, status, q.userOf(u))
}

type patchOp struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

type patchBody struct {
	Operations []patchOp `json:"Operations"`
}

func patchVerb(op string) (OpKind, bool) {
	switch v := OpKind(strings.ToLower(op)); v {
	case OpAdd, OpRemove, OpReplace:
		return v, true
	default:
		return "", false
	}
}

// patchUser applies the operations to the stored user and replaces it.
func (q *req) patchUser(id string) {
	var pb patchBody
	if !q.body(&pb) {
		return
	}
	u, err := q.findUser(id)
	if err != nil {
		q.fail(err)
		return
	}
	a := u.UserAttrs
	for _, o := range pb.Operations {
		verb, ok := patchVerb(o.Op)
		if !ok {
			fail(q.w, http.StatusBadRequest, TypeInvalidValue, "unknown op")
			return
		}
		attrs := map[string]json.RawMessage{}
		if o.Path == "" {
			if json.Unmarshal(o.Value, &attrs) != nil {
				fail(q.w, http.StatusBadRequest, TypeInvalidValue, "value is not an object")
				return
			}
		} else {
			attrs[o.Path] = o.Value
		}
		for k, v := range attrs {
			if !userAttr(&a, strings.ToLower(k), verb, v) {
				fail(q.w, http.StatusBadRequest, TypeInvalidPath, "unsupported path "+k)
				return
			}
		}
	}
	q.putUser(id, a, http.StatusOK)
}

// userAttr applies one PATCH attribute; false: not supported.
func userAttr(a *UserAttrs, path string, op OpKind, v json.RawMessage) bool {
	switch {
	case path == "active":
		var f flex
		if op != OpRemove && json.Unmarshal(v, &f) != nil {
			return false
		}
		a.Active = bool(f)
	case path == "username":
		var s string
		if op != OpRemove && json.Unmarshal(v, &s) != nil {
			return false
		}
		a.UserName = s
	case path == "externalid":
		// the id follows the externalId of the create and never changes
	case path == "emails" || strings.HasPrefix(path, "emails[") || strings.HasPrefix(path, "emails."):
		if op == OpRemove {
			a.Email = ""
			return true
		}
		var es []email
		if json.Unmarshal(v, &es) != nil {
			var s string
			if json.Unmarshal(v, &s) != nil {
				return false
			}
			es = []email{{Value: s, Primary: true}}
		}
		a.Email = primaryEmail(es)
	default:
		return false
	}
	return true
}

func (q *req) listUsers() {
	var uq UserQuery
	attr, val, ok := filter(q.r.URL.Query().Get("filter"))
	switch {
	case !ok:
	case attr == "":
	case attr == "username":
		uq.UserName = val
	case attr == "id":
		uq.ID = val
	case attr == "externalid":
		uq.ExternalID = val
	default:
		ok = false
	}
	if !ok {
		fail(q.w, http.StatusBadRequest, TypeInvalidFilter, "unsupported filter")
		return
	}
	q.list(func(after string, limit int) ([]any, int, string, error) {
		uq.After, uq.Limit = after, limit
		p, err := q.s.Directory.FindUsers(q.ctx, uq)
		items := make([]any, 0, len(p.Users))
		for _, u := range p.Users {
			items = append(items, q.userOf(u))
		}
		return items, p.Total, p.Next, err
	})
}

// --- Groups ---

type member struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
}

type groupRes struct {
	Schemas     []string `json:"schemas"`
	ID          string   `json:"id"`
	ExternalID  string   `json:"externalId,omitempty"`
	DisplayName string   `json:"displayName"`
	Members     []member `json:"members,omitempty"`
	Meta        meta     `json:"meta"`
}

type groupIn struct {
	ExternalID  string   `json:"externalId"`
	DisplayName string   `json:"displayName"`
	Members     []member `json:"members"`
}

func (q *req) groupOf(g Group) groupRes {
	r := groupRes{Schemas: []string{SchemaGroup}, ID: g.ID, ExternalID: g.ExternalID, DisplayName: g.DisplayName,
		Meta: meta{ResourceType: "Group", Location: q.location("Groups", g.ID)}}
	if !q.noMembers() {
		for _, m := range g.Members {
			r.Members = append(r.Members, member{Value: m})
		}
	}
	return r
}

// noMembers reports excludedAttributes=members.
func (q *req) noMembers() bool {
	for a := range strings.SplitSeq(q.r.URL.Query().Get("excludedAttributes"), ",") {
		if strings.EqualFold(strings.TrimSpace(a), "members") {
			return true
		}
	}
	return false
}

func (q *req) groupExists(id string) (bool, error) {
	p, err := q.s.Directory.FindGroups(q.ctx, GroupQuery{ID: id, NoMembers: true, Limit: 1})
	return len(p.Groups) > 0, err
}

// mustGroup writes 404 (or the error) and reports false when id is
// not a group.
func (q *req) mustGroup(id string) bool {
	found, err := q.groupExists(id)
	switch {
	case err != nil:
		q.fail(err)
	case !found:
		q.fail(notFound())
	}
	return err == nil && found
}

func memberIDs(ms []member) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		if m.Value != "" {
			out = append(out, m.Value)
		}
	}
	return out
}

func (q *req) groups(id string) {
	m := q.r.Method
	switch {
	case id == "" && m == http.MethodGet:
		q.listGroups()
	case id == "" && m == http.MethodPost:
		var in groupIn
		if !q.body(&in) {
			return
		}
		if nid, ok := q.createID(in.ExternalID, q.groupExists); ok {
			q.updateGroup(nid, in.ops(), http.StatusCreated)
		}
	case id == "":
		methodNotAllowed(q.w)
	case m == http.MethodGet:
		p, err := q.s.Directory.FindGroups(q.ctx, GroupQuery{ID: id, NoMembers: q.noMembers(), Limit: 1})
		if err == nil && len(p.Groups) == 0 {
			err = notFound()
		}
		if err != nil {
			q.fail(err)
			return
		}
		writeJSON(q.w, http.StatusOK, q.groupOf(p.Groups[0]))
	case m == http.MethodPut:
		var in groupIn
		if !q.body(&in) || !q.mustGroup(id) {
			return
		}
		q.updateGroup(id, in.ops(), http.StatusOK)
	case m == http.MethodPatch:
		q.patchGroup(id)
	case m == http.MethodDelete:
		if err := q.s.Directory.DeleteGroup(q.ctx, id); err != nil {
			q.fail(err)
			return
		}
		q.w.WriteHeader(http.StatusNoContent)
	default:
		methodNotAllowed(q.w)
	}
}

func (q *req) updateGroup(id string, ops []GroupOp, status int) {
	g, err := q.s.Directory.UpdateGroup(q.ctx, id, ops)
	if err != nil {
		q.fail(err)
		return
	}
	writeJSON(q.w, status, q.groupOf(g))
}

// ops are the update steps of a whole group body (POST, PUT, PATCH
// replace without a path): its name when given, then its members.
func (in groupIn) ops() []GroupOp {
	var ops []GroupOp
	if in.DisplayName != "" {
		ops = append(ops, GroupOp{Op: OpReplace, Path: PathDisplayName, DisplayName: in.DisplayName})
	}
	if in.Members != nil {
		ops = append(ops, GroupOp{Op: OpReplace, Path: PathMembers, Members: memberIDs(in.Members)})
	}
	return ops
}

// memberPath reads members[value eq "x"]; false when path is not one.
func memberPath(path string) (string, bool) {
	l := strings.ToLower(path)
	if !strings.HasPrefix(l, "members[") || !strings.HasSuffix(l, "]") {
		return "", false
	}
	attr, val, ok := filter(path[len("members[") : len(path)-1])
	return val, ok && attr == "value"
}

// patchGroup turns the PATCH operations into update steps in their
// order and sends them as one UpdateGroup; a bad operation sends none.
func (q *req) patchGroup(id string) {
	var pb patchBody
	if !q.body(&pb) || !q.mustGroup(id) {
		return
	}
	var ops []GroupOp
	bad := func(m string) { fail(q.w, http.StatusBadRequest, TypeInvalidPath, m) }
	for _, o := range pb.Operations {
		verb, ok := patchVerb(o.Op)
		if !ok {
			fail(q.w, http.StatusBadRequest, TypeInvalidValue, "unknown op")
			return
		}
		path := strings.ToLower(o.Path)
		switch {
		case path == "displayname" && verb != OpRemove:
			var name string
			if json.Unmarshal(o.Value, &name) != nil {
				bad("displayName")
				return
			}
			ops = append(ops, GroupOp{Op: OpReplace, Path: PathDisplayName, DisplayName: name})
		case path == "" && verb != OpRemove:
			var in groupIn
			if json.Unmarshal(o.Value, &in) != nil {
				bad("value")
				return
			}
			if verb == OpAdd && in.Members != nil {
				// add without a path merges members (RFC 7644 §3.5.2.1)
				if in.DisplayName != "" {
					ops = append(ops, GroupOp{Op: OpReplace, Path: PathDisplayName, DisplayName: in.DisplayName})
				}
				ops = append(ops, GroupOp{Op: OpAdd, Path: PathMembers, Members: memberIDs(in.Members)})
				continue
			}
			ops = append(ops, in.ops()...)
		case path == "members":
			var ms []member
			if len(o.Value) > 0 && json.Unmarshal(o.Value, &ms) != nil {
				bad("members")
				return
			}
			step := GroupOp{Op: verb, Path: PathMembers, Members: memberIDs(ms)}
			if verb == OpRemove && len(ms) == 0 {
				step.Op = OpReplace // remove without a value removes every member (RFC 7644 §3.5.2.2)
			}
			ops = append(ops, step)
		case verb == OpRemove:
			v, ok := memberPath(o.Path)
			if !ok {
				bad("unsupported path " + o.Path)
				return
			}
			ops = append(ops, GroupOp{Op: OpRemove, Path: PathMembers, Members: []string{v}})
		case path == "externalid": // the id never changes
		default:
			bad("unsupported path " + o.Path)
			return
		}
	}
	q.updateGroup(id, ops, http.StatusOK)
}

func (q *req) listGroups() {
	gq := GroupQuery{NoMembers: q.noMembers()}
	attr, val, ok := filter(q.r.URL.Query().Get("filter"))
	switch {
	case !ok:
	case attr == "":
	case attr == "displayname":
		gq.DisplayName = val
	case attr == "id":
		gq.ID = val
	case attr == "externalid":
		gq.ExternalID = val
	default:
		ok = false
	}
	if !ok {
		fail(q.w, http.StatusBadRequest, TypeInvalidFilter, "unsupported filter")
		return
	}
	q.list(func(after string, limit int) ([]any, int, string, error) {
		gq.After, gq.Limit = after, limit
		p, err := q.s.Directory.FindGroups(q.ctx, gq)
		items := make([]any, 0, len(p.Groups))
		for _, g := range p.Groups {
			items = append(items, q.groupOf(g))
		}
		return items, p.Total, p.Next, err
	})
}

// --- lists ---

// filter reads the one supported filter form, <attr> eq "<value>"
// (attr lowered); an empty filter is ok with an empty attr.
func filter(s string) (attr, val string, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", true
	}
	a, v, found := strings.Cut(s, " ")
	if !found {
		return "", "", false
	}
	opr, v, found := strings.Cut(strings.TrimLeft(v, " "), " ")
	if !found || !strings.EqualFold(opr, "eq") || strings.ContainsAny(a, "[]()") {
		return "", "", false
	}
	uq, err := strconv.Unquote(strings.TrimSpace(v))
	if err != nil || !strings.HasPrefix(strings.TrimSpace(v), `"`) {
		return "", "", false
	}
	return strings.ToLower(a), uq, true
}

// paging reads startIndex (1-based; less than 1 is 1) and count
// (negative is 0; capped at maxCount) (RFC 7644 §3.4.2.4).
func paging(r *http.Request) (start, count int) {
	start, count = 1, defaultCount
	if v, err := strconv.Atoi(r.URL.Query().Get("startIndex")); err == nil && v > 1 {
		start = v
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("count")); err == nil {
		count = min(max(v, 0), maxCount)
	}
	return start, count
}

type listResp struct {
	Schemas   []string `json:"schemas"`
	Total     int      `json:"totalResults"`
	Start     int      `json:"startIndex"`
	PerPage   int      `json:"itemsPerPage"`
	Resources []any    `json:"Resources"`
}

func fixedList(items []any) listResp {
	return listResp{Schemas: []string{SchemaList}, Total: len(items), Start: 1, PerPage: len(items), Resources: items}
}

// list pages through the cursor-paged find from the start (SCIM pages
// by offset) and writes the startIndex/count window.
func (q *req) list(find func(after string, limit int) ([]any, int, string, error)) {
	start, count := paging(q.r)
	res := listResp{Schemas: []string{SchemaList}, Start: start, Resources: []any{}}
	skip, after := start-1, ""
	for {
		items, total, next, err := find(after, maxCount)
		if err != nil {
			q.fail(err)
			return
		}
		res.Total = total
		for _, it := range items {
			if skip > 0 {
				skip--
				continue
			}
			if len(res.Resources) < count {
				res.Resources = append(res.Resources, it)
			}
		}
		if next == "" || len(res.Resources) >= count {
			break
		}
		after = next
	}
	res.PerPage = len(res.Resources)
	writeJSON(q.w, http.StatusOK, res)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", ContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n')) // a failed write is the peer gone
}

// --- discovery (RFC 7644 §4) ---

var serviceProviderConfig = map[string]any{
	"schemas":        []string{schemaSPC},
	"patch":          map[string]bool{"supported": true},
	"bulk":           map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
	"filter":         map[string]any{"supported": true, "maxResults": maxCount},
	"changePassword": map[string]bool{"supported": false},
	"sort":           map[string]bool{"supported": false},
	"etag":           map[string]bool{"supported": false},
	"authenticationSchemes": []map[string]any{{"type": "oauthbearertoken", "name": "Bearer token",
		"description": "Bearer token authentication", "primary": true}},
	"meta": map[string]string{"resourceType": "ServiceProviderConfig"},
}

var resourceTypes = []any{
	map[string]any{"schemas": []string{schemaRT}, "id": "User", "name": "User", "endpoint": "/Users", "schema": SchemaUser,
		"meta": map[string]string{"resourceType": "ResourceType"}},
	map[string]any{"schemas": []string{schemaRT}, "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": SchemaGroup,
		"meta": map[string]string{"resourceType": "ResourceType"}},
}

func attr(name, typ string, required bool) map[string]any {
	return map[string]any{"name": name, "type": typ, "multiValued": false, "required": required, "mutability": "readWrite",
		"returned": "default", "uniqueness": "none", "caseExact": false}
}

func multi(name string) map[string]any {
	return map[string]any{"name": name, "type": "complex", "multiValued": true, "required": false, "mutability": "readWrite", "returned": "default"}
}

var schemas = []any{
	map[string]any{"schemas": []string{schemaSchema}, "id": SchemaUser, "name": "User",
		"attributes": []any{attr("userName", "string", true), attr("externalId", "string", false), attr("active", "boolean", false), multi("emails")},
		"meta":       map[string]string{"resourceType": "Schema"}},
	map[string]any{"schemas": []string{schemaSchema}, "id": SchemaGroup, "name": "Group",
		"attributes": []any{attr("displayName", "string", true), attr("externalId", "string", false), multi("members")},
		"meta":       map[string]string{"resourceType": "Schema"}},
}
