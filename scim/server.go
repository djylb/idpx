package scim

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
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

// DefaultMaxBody is the request body limit of a Server whose MaxBody is 0.
const DefaultMaxBody = 1 << 20

// Server serves SCIM requests whose URL path is relative to the
// service root ("/Users", "/Groups/{id}", "/ServiceProviderConfig",
// ...); mount it with http.StripPrefix. A Server is safe for concurrent
// use and cheap to build per request, so an application serving
// several tenants builds one per request around the tenant's
// Directory.
type Server struct {
	Directory Directory
	// Base is the absolute URL of the service root, without a trailing
	// slash, for meta.location and the Location header; empty leaves
	// them out.
	Base string
	// MaxBody bounds a request body in bytes; 0 is DefaultMaxBody and
	// a negative value is no bound.
	MaxBody int64
}

type req struct {
	ctx context.Context
	w   http.ResponseWriter
	r   *http.Request
	s   *Server
	cd  Conditional // nil: the Directory has no versions
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.EscapedPath(), "/"), "/")
	for i, p := range parts {
		u, err := url.PathUnescape(p)
		if err != nil {
			fail(w, http.StatusNotFound, "", "unknown resource")
			return
		}
		parts[i] = u
	}
	if len(parts) > 2 || parts[0] == "" {
		fail(w, http.StatusNotFound, "", "unknown resource")
		return
	}
	res, id := parts[0], ""
	if len(parts) == 2 {
		id = parts[1]
	}
	q := &req{s: s, w: w, r: r, ctx: r.Context()}
	q.cd, _ = s.Directory.(Conditional)
	get := r.Method == http.MethodGet
	switch {
	case res == "ServiceProviderConfig" && get && id == "":
		writeJSON(w, http.StatusOK, serviceProviderConfig(q.cd != nil))
	case res == "ResourceTypes" && get:
		discovery(w, resourceTypes, id)
	case res == "Schemas" && get:
		discovery(w, schemas, id)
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
	limit := q.s.MaxBody
	if limit == 0 {
		limit = DefaultMaxBody
	}
	rd := io.Reader(q.r.Body)
	if limit > 0 {
		rd = io.LimitReader(rd, limit+1)
	}
	b, err := io.ReadAll(rd)
	if err != nil {
		fail(q.w, http.StatusBadRequest, TypeInvalidSyntax, "body unreadable")
		return false
	}
	if limit > 0 && int64(len(b)) > limit {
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
	return q.s.Base + "/" + res + "/" + url.PathEscape(id)
}

// created writes a 201 with its Location header (RFC 7644 §3.3).
func (q *req) created(loc, version string, v any) {
	if loc != "" {
		q.w.Header().Set("Location", loc)
	}
	q.resource(http.StatusCreated, version, v)
}

// resource writes one resource with its ETag.
func (q *req) resource(status int, version string, v any) {
	if t := etag(version); t != "" {
		q.w.Header().Set("ETag", t)
	}
	writeJSON(q.w, status, v)
}

func methodNotAllowed(w http.ResponseWriter) {
	fail(w, http.StatusMethodNotAllowed, "", "method not allowed")
}

func required(w http.ResponseWriter, attr string) {
	fail(w, http.StatusBadRequest, TypeInvalidValue, attr+" is required")
}

// isNull reports an absent or null PATCH value.
func isNull(v json.RawMessage) bool {
	t := strings.TrimSpace(string(v))
	return t == "" || t == "null"
}

// --- ETags (RFC 7644 §3.14) ---

// etag is the weak entity tag of a version; empty for none.
func etag(version string) string {
	if version == "" {
		return ""
	}
	return `W/"` + version + `"`
}

// etagMatch reports whether an If-Match or If-None-Match list names
// version ("*" names any).
func etagMatch(list, version string) bool {
	for t := range strings.SplitSeq(list, ",") {
		t = strings.TrimSpace(t)
		if t == "*" {
			return true
		}
		t = strings.TrimPrefix(t, "W/")
		if len(t) >= 2 && t[0] == '"' && t[len(t)-1] == '"' && t[1:len(t)-1] == version {
			return true
		}
	}
	return false
}

// ifMatch is the If-Match list of a write the Directory can check; empty
// without one or without Conditional.
func (q *req) ifMatch() string {
	if q.cd == nil {
		return ""
	}
	return q.r.Header.Get("If-Match")
}

// precondition checks the If-Match list against the stored version;
// false: 412 written.
func (q *req) precondition(list, version string) bool {
	if list == "" || etagMatch(list, version) {
		return true
	}
	WriteError(q.w, PreconditionFailed())
	return false
}

// notModified answers a GET whose If-None-Match names version with 304.
func (q *req) notModified(version string) bool {
	if version == "" || q.cd == nil {
		return false
	}
	l := q.r.Header.Get("If-None-Match")
	if l == "" || !etagMatch(l, version) {
		return false
	}
	q.w.Header().Set("ETag", etag(version))
	q.w.WriteHeader(http.StatusNotModified)
	return true
}

// --- paths ---

// path is a parsed PATCH path (RFC 7644 §3.5.2): attr[filter].sub,
// attr and sub lowered, without the schema URN.
type path struct {
	f         node
	attr, sub string
}

func parsePath(s, schema string) (path, error) {
	p := &parser{s: s, schema: strings.ToLower(schema)}
	head, rest, hasFilter := strings.Cut(s, "[")
	if !hasFilter {
		attr, sub, ok := p.attrPath(strings.TrimSpace(head))
		if !ok {
			return path{}, errBadFilter
		}
		return path{attr: attr, sub: sub}, nil
	}
	attr, sub, ok := p.attrPath(head)
	i := strings.LastIndexByte(rest, ']')
	if !ok || sub != "" || i < 0 {
		return path{}, errBadFilter
	}
	f, err := parseFilter(rest[:i], "")
	if err != nil || f == nil {
		return path{}, errBadFilter
	}
	after := rest[i+1:]
	if after != "" {
		if sub, ok = strings.CutPrefix(after, "."); !ok || sub == "" || strings.ContainsAny(sub, ".[]") {
			return path{}, errBadFilter
		}
	}
	return path{attr: attr, f: f, sub: strings.ToLower(sub)}, nil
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
	Version      string `json:"version,omitempty"`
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

// userIn is a User body; Active is nil when absent or null (true).
type userIn struct {
	Active     *flex   `json:"active"`
	ExternalID string  `json:"externalId"`
	UserName   string  `json:"userName"`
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
	return UserAttrs{ExternalID: in.ExternalID, UserName: in.UserName, Email: primaryEmail(in.Emails),
		Active: in.Active == nil || bool(*in.Active)}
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

func metaOf(res string, created, modified time.Time, loc, version string) meta {
	return meta{ResourceType: res, Created: stamp(created), LastModified: stamp(modified), Location: loc, Version: etag(version)}
}

func (q *req) userOf(u User) userRes {
	r := userRes{Schemas: []string{SchemaUser}, ID: u.ID, ExternalID: u.ExternalID, UserName: u.UserName, Active: u.Active,
		Meta: metaOf("User", u.Created, u.LastModified, q.location("Users", u.ID), u.Version)}
	if u.Email != "" {
		r.Emails = []email{{Value: u.Email, Type: "work", Primary: true}}
	}
	return r
}

// emailElem is the one stored email as a filter value.
func emailElem(addr string) elem {
	return elem{"value": addr, "type": "work", "primary": true}
}

func metaElem(res string, created, modified time.Time, version string) elem {
	return elem{"resourcetype": res, "created": created, "lastmodified": modified, "version": exact(etag(version))}
}

// userView is u as a filter sees it.
func userView(u *User) view {
	return func(attr string) []any {
		switch attr {
		case "id":
			return []any{exact(u.ID)}
		case "externalid":
			return []any{exact(u.ExternalID)}
		case "username":
			return []any{u.UserName}
		case "active":
			return []any{u.Active}
		case "emails":
			if u.Email == "" {
				return nil
			}
			return []any{emailElem(u.Email)}
		case "meta":
			return []any{metaElem("User", u.Created, u.LastModified, u.Version)}
		}
		return nil
	}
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
		if in.UserName == "" {
			required(q.w, "userName")
			return
		}
		u, err := q.s.Directory.CreateUser(q.ctx, in.attrs())
		if err != nil {
			q.fail(err)
			return
		}
		q.created(q.location("Users", u.ID), u.Version, q.userOf(u))
	case id == "":
		methodNotAllowed(q.w)
	case m == http.MethodGet:
		u, err := q.findUser(id)
		if err != nil {
			q.fail(err)
			return
		}
		if !q.notModified(u.Version) {
			q.resource(http.StatusOK, u.Version, q.userOf(*u))
		}
	case m == http.MethodPut:
		var in userIn
		if !q.body(&in) {
			return
		}
		if in.UserName == "" {
			required(q.w, "userName")
			return
		}
		q.putUser(id, in.attrs())
	case m == http.MethodPatch:
		q.patchUser(id)
	case m == http.MethodDelete:
		q.deleteUser(id)
	default:
		methodNotAllowed(q.w)
	}
}

func (q *req) putUser(id string, a UserAttrs) {
	var u User
	var err error
	if l := q.ifMatch(); l != "" {
		var cur *User
		if cur, err = q.findUser(id); err == nil {
			if !q.precondition(l, cur.Version) {
				return
			}
			u, err = q.cd.ReplaceUserIf(q.ctx, id, cur.Version, a)
		}
	} else {
		u, err = q.s.Directory.ReplaceUser(q.ctx, id, a)
	}
	if err != nil {
		q.fail(err)
		return
	}
	q.resource(http.StatusOK, u.Version, q.userOf(u))
}

func (q *req) deleteUser(id string) {
	var err error
	if l := q.ifMatch(); l != "" {
		var cur *User
		if cur, err = q.findUser(id); err == nil {
			if !q.precondition(l, cur.Version) {
				return
			}
			err = q.cd.DeleteUserIf(q.ctx, id, cur.Version)
		}
	} else {
		err = q.s.Directory.DeleteUser(q.ctx, id)
	}
	if err != nil {
		q.fail(err)
		return
	}
	q.w.WriteHeader(http.StatusNoContent)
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

func badOp(w http.ResponseWriter) {
	fail(w, http.StatusBadRequest, TypeInvalidSyntax, "unknown op")
}

func badPath(p string) *Error {
	return &Error{Status: http.StatusBadRequest, Type: TypeInvalidPath, Detail: "unsupported path " + p}
}

// userStep is one attribute change of a user PATCH.
type userStep struct {
	v    json.RawMessage
	p    path
	verb OpKind
	name string // as sent, for errors
}

// userSteps parses the PATCH operations; e is the error of a bad one.
func userSteps(ops []patchOp) (steps []userStep, e *Error) {
	for _, o := range ops {
		verb, ok := patchVerb(o.Op)
		if !ok {
			return nil, &Error{Status: http.StatusBadRequest, Type: TypeInvalidSyntax, Detail: "unknown op"}
		}
		attrs := map[string]json.RawMessage{}
		if o.Path == "" {
			if json.Unmarshal(o.Value, &attrs) != nil {
				return nil, &Error{Status: http.StatusBadRequest, Type: TypeInvalidValue, Detail: "value is not an object"}
			}
		} else {
			attrs[o.Path] = o.Value
		}
		for k, v := range attrs {
			p, err := parsePath(k, SchemaUser)
			if err != nil {
				return nil, badPath(k)
			}
			steps = append(steps, userStep{p: p, verb: verb, v: v, name: k})
		}
	}
	return steps, nil
}

// patchUser applies the operations to the stored user and replaces it.
// With a Conditional Directory the replace is conditional on the read
// version and, without If-Match, is retried on a conflict while the
// stored version keeps moving.
func (q *req) patchUser(id string) {
	var pb patchBody
	if !q.body(&pb) {
		return
	}
	steps, e := userSteps(pb.Operations)
	if e != nil {
		WriteError(q.w, e)
		return
	}
	l, failed := q.ifMatch(), ""
	for {
		u, err := q.findUser(id)
		if err != nil {
			q.fail(err)
			return
		}
		if failed != "" && u.Version == failed {
			WriteError(q.w, PreconditionFailed()) // no newer version to apply to
			return
		}
		if !q.precondition(l, u.Version) {
			return
		}
		a := u.UserAttrs
		for _, st := range steps {
			if !userAttr(&a, st.p, st.verb, st.v) {
				fail(q.w, http.StatusBadRequest, TypeInvalidValue, "bad value for "+st.name)
				return
			}
		}
		if a.UserName == "" {
			required(q.w, "userName")
			return
		}
		if a == u.UserAttrs {
			q.resource(http.StatusOK, u.Version, q.userOf(*u)) // nothing modelled changed
			return
		}
		var out User
		if q.cd == nil {
			out, err = q.s.Directory.ReplaceUser(q.ctx, id, a)
		} else {
			out, err = q.cd.ReplaceUserIf(q.ctx, id, u.Version, a)
			if ce, ok := errors.AsType[*Error](err); ok && ce.Status == http.StatusPreconditionFailed && l == "" && q.ctx.Err() == nil {
				failed = u.Version
				continue // changed since read: apply again to the new version
			}
		}
		if err != nil {
			q.fail(err)
			return
		}
		q.resource(http.StatusOK, out.Version, q.userOf(out))
		return
	}
}

// userAttr applies one PATCH step; false: a malformed value.
// Attributes the package does not model are ignored.
func userAttr(a *UserAttrs, p path, op OpKind, v json.RawMessage) bool {
	if isNull(v) {
		op = OpRemove
	}
	str := func(dst *string) bool {
		var s string
		if op != OpRemove && json.Unmarshal(v, &s) != nil {
			return false
		}
		*dst = s
		return true
	}
	switch {
	case p.attr == "emails" && (p.sub == "" || p.sub == "value"):
		// the one stored email is the work primary; a value filter
		// that does not select it changes nothing
		if p.f != nil && (a.Email == "" || !p.f.match(emailElem(a.Email).view)) {
			return true
		}
		if op == OpRemove {
			a.Email = ""
			return true
		}
		a.Email = primaryEmail(emailsOf(v))
		return a.Email != ""
	case p.sub != "" || p.f != nil:
		return true // a sub-attribute of an unmodelled attribute
	case p.attr == "active":
		var f flex
		if op != OpRemove && json.Unmarshal(v, &f) != nil {
			return false
		}
		a.Active = bool(f)
	case p.attr == "username":
		return str(&a.UserName)
	case p.attr == "externalid":
		return str(&a.ExternalID)
	}
	return true
}

// emailsOf reads an emails value: an array, one object or a bare
// address (emails[...].value); nil when it is none of them.
func emailsOf(v json.RawMessage) []email {
	var es []email
	if json.Unmarshal(v, &es) == nil {
		return es
	}
	var e email
	if json.Unmarshal(v, &e) == nil && e.Value != "" {
		return []email{e}
	}
	var s string
	if json.Unmarshal(v, &s) == nil && s != "" {
		return []email{{Value: s, Primary: true}}
	}
	return nil
}

func (q *req) listUsers() {
	f, err := parseFilter(q.r.URL.Query().Get("filter"), SchemaUser)
	if err != nil {
		fail(q.w, http.StatusBadRequest, TypeInvalidFilter, "invalid filter")
		return
	}
	var uq UserQuery
	attr, val, exactly := hint(f, "id", "externalid", "username")
	switch attr {
	case "id":
		uq.ID = val
	case "externalid":
		uq.ExternalID = val
	case "username":
		uq.UserName = val
	}
	q.list(f == nil || exactly, func(after string, limit int) (page, error) {
		uq.After, uq.Limit = after, limit
		p, err := q.s.Directory.FindUsers(q.ctx, uq)
		out := page{raw: len(p.Users), total: p.Total, next: p.Next}
		for i := range p.Users {
			if f == nil || f.match(userView(&p.Users[i])) {
				out.items = append(out.items, q.userOf(p.Users[i]))
			}
		}
		return out, err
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
	ExternalID  *string  `json:"externalId"`
	DisplayName *string  `json:"displayName"`
	Members     []member `json:"members"`
}

func (q *req) groupOf(g Group) groupRes {
	r := groupRes{Schemas: []string{SchemaGroup}, ID: g.ID, ExternalID: g.ExternalID, DisplayName: g.DisplayName,
		Meta: metaOf("Group", g.Created, g.LastModified, q.location("Groups", g.ID), g.Version)}
	if !q.noMembers() {
		for _, m := range g.Members {
			r.Members = append(r.Members, member{Value: m})
		}
	}
	return r
}

func memberElem(id string) elem { return elem{"value": exact(id), "type": "User"} }

// groupView is g as a filter sees it.
func groupView(g *Group) view {
	return func(attr string) []any {
		switch attr {
		case "id":
			return []any{exact(g.ID)}
		case "externalid":
			return []any{exact(g.ExternalID)}
		case "displayname":
			return []any{g.DisplayName}
		case "members":
			out := make([]any, 0, len(g.Members))
			for _, m := range g.Members {
				out = append(out, memberElem(m))
			}
			return out
		case "meta":
			return []any{metaElem("Group", g.Created, g.LastModified, g.Version)}
		}
		return nil
	}
}

// noMembers reports excludedAttributes=members.
func (q *req) noMembers() bool {
	for a := range strings.SplitSeq(q.r.URL.Query().Get("excludedAttributes"), ",") {
		if p, err := parsePath(strings.TrimSpace(a), SchemaGroup); err == nil && p.attr == "members" && p.sub == "" {
			return true
		}
	}
	return false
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

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (q *req) findGroup(id string, noMembers bool) (*Group, error) {
	p, err := q.s.Directory.FindGroups(q.ctx, GroupQuery{ID: id, NoMembers: noMembers, Limit: 1})
	if err != nil {
		return nil, err
	}
	if len(p.Groups) == 0 {
		return nil, notFound()
	}
	return &p.Groups[0], nil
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
		if deref(in.DisplayName) == "" {
			required(q.w, "displayName")
			return
		}
		g, err := q.s.Directory.CreateGroup(q.ctx, GroupAttrs{ExternalID: deref(in.ExternalID), DisplayName: *in.DisplayName, Members: memberIDs(in.Members)})
		if err != nil {
			q.fail(err)
			return
		}
		q.created(q.location("Groups", g.ID), g.Version, q.groupOf(g))
	case id == "":
		methodNotAllowed(q.w)
	case m == http.MethodGet:
		g, err := q.findGroup(id, q.noMembers())
		if err != nil {
			q.fail(err)
			return
		}
		if !q.notModified(g.Version) {
			q.resource(http.StatusOK, g.Version, q.groupOf(*g))
		}
	case m == http.MethodPut:
		var in groupIn
		if !q.body(&in) {
			return
		}
		if deref(in.DisplayName) == "" {
			required(q.w, "displayName")
			return
		}
		// PUT replaces every writable attribute (RFC 7644 §3.5.1)
		q.updateGroup(id, []GroupOp{
			{Op: OpReplace, Path: PathDisplayName, Value: *in.DisplayName},
			{Op: OpReplace, Path: PathExternalID, Value: deref(in.ExternalID)},
			{Op: OpReplace, Path: PathMembers, Members: memberIDs(in.Members)},
		}, nil)
	case m == http.MethodPatch:
		q.patchGroup(id)
	case m == http.MethodDelete:
		q.deleteGroup(id)
	default:
		methodNotAllowed(q.w)
	}
}

func (q *req) deleteGroup(id string) {
	var err error
	if l := q.ifMatch(); l != "" {
		var cur *Group
		if cur, err = q.findGroup(id, true); err == nil {
			if !q.precondition(l, cur.Version) {
				return
			}
			err = q.cd.DeleteGroupIf(q.ctx, id, cur.Version)
		}
	} else {
		err = q.s.Directory.DeleteGroup(q.ctx, id)
	}
	if err != nil {
		q.fail(err)
		return
	}
	q.w.WriteHeader(http.StatusNoContent)
}

// updateGroup sends ops as one update; cur is the group already read,
// if any. With If-Match the update is conditional on the read version.
func (q *req) updateGroup(id string, ops []GroupOp, cur *Group) {
	var g Group
	var err error
	if l := q.ifMatch(); l != "" {
		if cur == nil {
			cur, err = q.findGroup(id, true)
		}
		if err == nil {
			if !q.precondition(l, cur.Version) {
				return
			}
			g, err = q.cd.UpdateGroupIf(q.ctx, id, cur.Version, ops)
		}
	} else {
		g, err = q.s.Directory.UpdateGroup(q.ctx, id, ops)
	}
	if err != nil {
		q.fail(err)
		return
	}
	q.resource(http.StatusOK, g.Version, q.groupOf(g))
}

// patchGroup turns the PATCH operations into update steps in their
// order and sends them as one UpdateGroup; a bad operation sends none.
// A members remove by a filter other than value equality resolves the
// filter against the members read before the update.
func (q *req) patchGroup(id string) {
	var pb patchBody
	if !q.body(&pb) {
		return
	}
	var cur *Group
	read := func() (*Group, error) {
		if cur != nil {
			return cur, nil
		}
		g, err := q.findGroup(id, false)
		cur = g
		return g, err
	}
	var ops []GroupOp
	for _, o := range pb.Operations {
		verb, ok := patchVerb(o.Op)
		if !ok {
			badOp(q.w)
			return
		}
		var keys []string
		var vals map[string]json.RawMessage
		if o.Path == "" {
			// a whole-resource value: each attribute is a step (§3.5.2)
			if verb == OpRemove || json.Unmarshal(o.Value, &vals) != nil {
				fail(q.w, http.StatusBadRequest, TypeInvalidValue, "value is not an object")
				return
			}
			keys = sortedKeys(vals)
		} else {
			keys, vals = []string{o.Path}, map[string]json.RawMessage{o.Path: o.Value}
		}
		for _, k := range keys {
			p, err := parsePath(k, SchemaGroup)
			if err != nil {
				WriteError(q.w, badPath(k))
				return
			}
			st, e := groupStep(p, verb, vals[k], read)
			if e != nil {
				q.fail(e)
				return
			}
			ops = append(ops, st...)
		}
	}
	if len(ops) == 0 {
		// nothing modelled changes: answer with the group as it is
		g, err := q.findGroup(id, q.noMembers())
		if err != nil {
			q.fail(err)
			return
		}
		if q.precondition(q.ifMatch(), g.Version) {
			q.resource(http.StatusOK, g.Version, q.groupOf(*g))
		}
		return
	}
	q.updateGroup(id, ops, cur)
}

// sortedKeys orders a whole-resource value's attributes: displayName
// and externalId before members, so a single object reads as one
// replace in a stable order.
func sortedKeys(m map[string]json.RawMessage) []string {
	isMembers := func(k string) bool {
		p, err := parsePath(k, SchemaGroup)
		return err == nil && p.attr == "members"
	}
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.SortFunc(ks, func(a, b string) int {
		am, bm := isMembers(a), isMembers(b)
		if am != bm {
			if am {
				return 1
			}
			return -1
		}
		return strings.Compare(a, b)
	})
	return ks
}

// groupStep is the update step of one PATCH path; e is the error of a
// malformed one. Unmodelled attributes give no step. read returns the
// stored group, for a members filter.
func groupStep(p path, verb OpKind, v json.RawMessage, read func() (*Group, error)) (ops []GroupOp, e error) {
	bad := func(typ, m string) *Error { return &Error{Status: http.StatusBadRequest, Type: typ, Detail: m} }
	if isNull(v) && p.attr != "members" {
		verb = OpRemove
	}
	switch {
	case p.attr == "members" && p.f != nil:
		// only removing members changes anything; sub-attributes of a
		// member are not modelled
		if verb != OpRemove || p.sub != "" && p.sub != "value" {
			return nil, nil
		}
		if a, val, ok := eqOf(p.f); ok && a == "value" {
			return []GroupOp{{Op: OpRemove, Path: PathMembers, Members: []string{val}}}, nil
		}
		g, err := read()
		if err != nil {
			return nil, err
		}
		var ids []string
		for _, m := range g.Members {
			if p.f.match(memberElem(m).view) {
				ids = append(ids, m)
			}
		}
		if len(ids) == 0 {
			return nil, nil
		}
		return []GroupOp{{Op: OpRemove, Path: PathMembers, Members: ids}}, nil
	case p.sub != "" || p.f != nil:
		return nil, nil
	case p.attr == "displayname":
		var name string
		if verb == OpRemove || json.Unmarshal(v, &name) != nil || name == "" {
			return nil, bad(TypeInvalidValue, "displayName is required")
		}
		return []GroupOp{{Op: OpReplace, Path: PathDisplayName, Value: name}}, nil
	case p.attr == "externalid":
		var s string
		if verb != OpRemove && json.Unmarshal(v, &s) != nil {
			return nil, bad(TypeInvalidValue, "externalId is not a string")
		}
		return []GroupOp{{Op: OpReplace, Path: PathExternalID, Value: s}}, nil
	case p.attr == "members":
		var ms []member
		if !isNull(v) && json.Unmarshal(v, &ms) != nil {
			return nil, bad(TypeInvalidValue, "members is not a list of members")
		}
		step := GroupOp{Op: verb, Path: PathMembers, Members: memberIDs(ms)}
		if verb == OpRemove && len(ms) == 0 {
			step.Op = OpReplace // remove without a value removes every member (RFC 7644 §3.5.2.2)
		}
		return []GroupOp{step}, nil
	}
	return nil, nil
}

func (q *req) listGroups() {
	f, err := parseFilter(q.r.URL.Query().Get("filter"), SchemaGroup)
	if err != nil {
		fail(q.w, http.StatusBadRequest, TypeInvalidFilter, "invalid filter")
		return
	}
	// the filter may need the members the response leaves out
	gq := GroupQuery{NoMembers: q.noMembers() && (f == nil || !uses(f, "members"))}
	attr, val, exactly := hint(f, "id", "externalid", "displayname")
	switch attr {
	case "id":
		gq.ID = val
	case "externalid":
		gq.ExternalID = val
	case "displayname":
		gq.DisplayName = val
	}
	q.list(f == nil || exactly, func(after string, limit int) (page, error) {
		gq.After, gq.Limit = after, limit
		p, err := q.s.Directory.FindGroups(q.ctx, gq)
		out := page{raw: len(p.Groups), total: p.Total, next: p.Next}
		for i := range p.Groups {
			if f == nil || f.match(groupView(&p.Groups[i])) {
				out.items = append(out.items, q.groupOf(p.Groups[i]))
			}
		}
		return out, err
	})
}

// --- lists ---

// page is one directory page: the rendered resources matching the
// filter, of raw read; total and next as the Directory reported them.
type page struct {
	next       string
	items      []any
	raw, total int
}

// paging reads startIndex (1-based; less than 1 is 1) and count
// (negative is 0; -1 when absent) (RFC 7644 §3.4.2.4).
func paging(r *http.Request) (start, count int) {
	start, count = 1, -1
	if v, err := strconv.Atoi(r.URL.Query().Get("startIndex")); err == nil && v > 1 {
		start = v
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("count")); err == nil {
		count = max(v, 0)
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

// list pages through the cursor-paged find from the start (SCIM pages
// by offset) and writes the startIndex/count window; without count the
// window is the directory's page size. exact: find's pages hold just
// the matches and their total, so the walk stops at the window; else
// it reads every page and counts the matches itself.
func (q *req) list(exact bool, find func(after string, limit int) (page, error)) {
	start, count := paging(q.r)
	res := listResp{Schemas: []string{SchemaList}, Start: start, Resources: []any{}}
	skip, after, matched := start-1, "", 0
	for first := true; ; first = false {
		limit := 0
		switch {
		case exact && count == 0:
			limit = 1 // the total only
		case exact && count > 0:
			limit = skip + count - len(res.Resources)
		}
		p, err := find(after, limit)
		if err != nil {
			q.fail(err)
			return
		}
		if first && count < 0 && p.next != "" {
			count = p.raw // the directory's page size
		}
		res.Total, matched = p.total, matched+len(p.items)
		for _, it := range p.items {
			if skip > 0 {
				skip--
			} else if count < 0 || len(res.Resources) < count {
				res.Resources = append(res.Resources, it)
			}
		}
		if p.raw == 0 || p.next == "" || p.next == after || exact && count >= 0 && len(res.Resources) >= count {
			break
		}
		after = p.next
	}
	if !exact {
		res.Total = matched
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

// serviceProviderConfig describes the Server; etag: the Directory is
// Conditional. Paging has no service maximum: the Directory pages.
func serviceProviderConfig(etag bool) map[string]any {
	return map[string]any{
		"schemas":        []string{schemaSPC},
		"patch":          map[string]bool{"supported": true},
		"bulk":           map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":         map[string]any{"supported": true},
		"changePassword": map[string]bool{"supported": false},
		"sort":           map[string]bool{"supported": false},
		"etag":           map[string]bool{"supported": etag},
		"authenticationSchemes": []map[string]any{{"type": "oauthbearertoken", "name": "Bearer token",
			"description": "Bearer token authentication", "primary": true}},
		"meta": map[string]string{"resourceType": "ServiceProviderConfig"},
	}
}

// discovery writes the list of items, or the one whose id is id
// (RFC 7644 §4).
func discovery(w http.ResponseWriter, items []map[string]any, id string) {
	if id == "" {
		all := make([]any, 0, len(items))
		for _, it := range items {
			all = append(all, it)
		}
		writeJSON(w, http.StatusOK, listResp{Schemas: []string{SchemaList}, Total: len(all), Start: 1, PerPage: len(all), Resources: all})
		return
	}
	for _, it := range items {
		if it["id"] == id {
			writeJSON(w, http.StatusOK, it)
			return
		}
	}
	fail(w, http.StatusNotFound, "", "unknown resource")
}

var resourceTypes = []map[string]any{
	map[string]any{"schemas": []string{schemaRT}, "id": "User", "name": "User", "endpoint": "/Users", "schema": SchemaUser,
		"meta": map[string]string{"resourceType": "ResourceType"}},
	map[string]any{"schemas": []string{schemaRT}, "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": SchemaGroup,
		"meta": map[string]string{"resourceType": "ResourceType"}},
}

func attr(name, typ string, required bool) map[string]any {
	return map[string]any{"name": name, "type": typ, "multiValued": false, "required": required, "mutability": "readWrite",
		"returned": "default", "uniqueness": "none", "caseExact": false}
}

func multi(name string, sub ...map[string]any) map[string]any {
	return map[string]any{"name": name, "type": "complex", "multiValued": true, "required": false, "mutability": "readWrite",
		"returned": "default", "subAttributes": sub}
}

var schemas = []map[string]any{
	map[string]any{"schemas": []string{schemaSchema}, "id": SchemaUser, "name": "User",
		"attributes": []any{attr("userName", "string", true), attr("externalId", "string", false), attr("active", "boolean", false), multi("emails", attr("value", "string", false), attr("type", "string", false), attr("primary", "boolean", false))},
		"meta":       map[string]string{"resourceType": "Schema"}},
	map[string]any{"schemas": []string{schemaSchema}, "id": SchemaGroup, "name": "Group",
		"attributes": []any{attr("displayName", "string", true), attr("externalId", "string", false), multi("members", attr("value", "string", false), attr("display", "string", false))},
		"meta":       map[string]string{"resourceType": "Schema"}},
}
