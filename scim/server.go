package scim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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
	w  http.ResponseWriter
	r  *http.Request
	s  *Server
	cd Conditional // nil: the Directory has no versions
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	res, id, ok := splitResourcePath(r.URL.EscapedPath())
	if !ok {
		fail(w, http.StatusNotFound, "", "unknown resource")
		return
	}
	q := &req{s: s, w: w, r: r}
	q.cd, _ = s.Directory.(Conditional)
	get := r.Method == http.MethodGet
	switch res {
	case "ServiceProviderConfig":
		if get && id == "" {
			writeJSON(w, http.StatusOK, serviceProviderConfig(q.cd != nil))
			return
		}
	case "ResourceTypes", "Schemas":
		if get {
			discovery(w, discoveryResources(res), id)
			return
		}
	case "Users":
		q.users(r.Context(), id)
		return
	case "Groups":
		q.groups(r.Context(), id)
		return
	}
	fail(w, http.StatusNotFound, "", "unknown resource")
}

func splitResourcePath(escaped string) (string, string, bool) {
	parts := strings.Split(strings.Trim(escaped, "/"), "/")
	for i, p := range parts {
		u, err := url.PathUnescape(p)
		if err != nil {
			return "", "", false
		}
		parts[i] = u
	}
	if len(parts) > resourcePathSegments || parts[0] == "" {
		return "", "", false
	}
	res, id := parts[0], ""
	if len(parts) == resourcePathSegments {
		id = parts[1]
	}
	return res, id, true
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
	if limit > 0 && limit < math.MaxInt64 {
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
	f         filter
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
	if err != nil || f.empty() {
		return path{}, errBadFilter
	}
	sub, ok = patchPathSuffix(rest[i+1:])
	if !ok {
		return path{}, errBadFilter
	}
	return path{attr: attr, f: f, sub: strings.ToLower(sub)}, nil
}

func patchPathSuffix(after string) (string, bool) {
	var sub string
	var ok bool
	if after != "" {
		if sub, ok = strings.CutPrefix(after, "."); !ok || sub == "" || strings.ContainsAny(sub, ".[]") {
			return "", false
		}
	}
	return sub, true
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
	if err != nil {
		return fmt.Errorf("decode boolean: %w", err)
	}
	return nil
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
		Meta: metaOf(resourceUser, u.Created, u.LastModified, q.location("Users", u.ID), u.Version)}
	if u.Email != "" {
		r.Emails = []email{{Value: u.Email, Type: "work", Primary: true}}
	}
	return r
}

// emailElem is the one stored email as a filter value.
func emailElem(addr string) elem {
	return elem{keyValue: addr, keyType: "work", "primary": true}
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
		case attrExternalID:
			return []any{exact(u.ExternalID)}
		case attrUserName:
			return []any{u.UserName}
		case "active":
			return []any{u.Active}
		case "emails":
			if u.Email == "" {
				return nil
			}
			return []any{emailElem(u.Email)}
		case attrMeta:
			return []any{metaElem(resourceUser, u.Created, u.LastModified, u.Version)}
		}
		return nil
	}
}

func (q *req) findUser(ctx context.Context, id string) (*User, error) {
	p, err := q.s.Directory.FindUsers(ctx, UserQuery{ID: id, Limit: 1})
	if err != nil {
		return nil, fmt.Errorf("lookup resource: %w", err)
	}
	if len(p.Users) == 0 {
		return nil, notFound()
	}
	return &p.Users[0], nil
}

func (q *req) users(ctx context.Context, id string) {
	if id == "" {
		q.userCollection(ctx)
		return
	}
	switch q.r.Method {
	case http.MethodGet:
		q.getUser(ctx, id)
	case http.MethodPut:
		q.replaceUser(ctx, id)
	case http.MethodPatch:
		q.patchUser(ctx, id)
	case http.MethodDelete:
		q.deleteUser(ctx, id)
	default:
		methodNotAllowed(q.w)
	}
}

func (q *req) userCollection(ctx context.Context) {
	switch q.r.Method {
	case http.MethodGet:
		q.listUsers(ctx)
	case http.MethodPost:
		q.createUser(ctx)
	default:
		methodNotAllowed(q.w)
	}
}

func (q *req) createUser(ctx context.Context) {
	var in userIn
	if !q.body(&in) {
		return
	}
	if in.UserName == "" {
		required(q.w, "userName")
		return
	}
	u, err := q.s.Directory.CreateUser(ctx, in.attrs())
	if err != nil {
		q.fail(err)
		return
	}
	q.created(q.location("Users", u.ID), u.Version, q.userOf(u))
}

func (q *req) getUser(ctx context.Context, id string) {
	u, err := q.findUser(ctx, id)
	if err != nil {
		q.fail(err)
		return
	}
	if !q.notModified(u.Version) {
		q.resource(http.StatusOK, u.Version, q.userOf(*u))
	}
}

func (q *req) replaceUser(ctx context.Context, id string) {
	var in userIn
	if !q.body(&in) {
		return
	}
	if in.UserName == "" {
		required(q.w, "userName")
		return
	}
	q.putUser(ctx, id, in.attrs())
}

func (q *req) putUser(ctx context.Context, id string, a UserAttrs) {
	var u User
	var err error
	if l := q.ifMatch(); l != "" {
		var cur *User
		if cur, err = q.findUser(ctx, id); err == nil {
			if !q.precondition(l, cur.Version) {
				return
			}
			u, err = q.cd.ReplaceUserIf(ctx, id, cur.Version, a)
		}
	} else {
		u, err = q.s.Directory.ReplaceUser(ctx, id, a)
	}
	if err != nil {
		q.fail(err)
		return
	}
	q.resource(http.StatusOK, u.Version, q.userOf(u))
}

func (q *req) deleteUser(ctx context.Context, id string) {
	var err error
	if l := q.ifMatch(); l != "" {
		var cur *User
		if cur, err = q.findUser(ctx, id); err == nil {
			if !q.precondition(l, cur.Version) {
				return
			}
			err = q.cd.DeleteUserIf(ctx, id, cur.Version)
		}
	} else {
		err = q.s.Directory.DeleteUser(ctx, id)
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
	Operations []patchOp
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
func userSteps(ops []patchOp) ([]userStep, *Error) {
	var steps []userStep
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
func (q *req) patchUser(ctx context.Context, id string) {
	steps, ok := q.readUserSteps()
	if !ok {
		return
	}
	l, failed := q.ifMatch(), ""
	for {
		u, err := q.findUser(ctx, id)
		if err != nil {
			q.fail(err)
			return
		}
		if !q.patchVersionAllowed(l, failed, u.Version) {
			return
		}
		a, ok := q.applyUserSteps(u.UserAttrs, steps)
		if !ok {
			return
		}
		if a == u.UserAttrs {
			q.resource(http.StatusOK, u.Version, q.userOf(*u)) // nothing modelled changed
			return
		}
		out, err := q.replacePatchedUser(ctx, id, u.Version, a)
		if q.retryUserPatch(ctx, l, err) {
			failed = u.Version
			continue // changed since read: apply again to the new version
		}
		if err != nil {
			q.fail(err)
			return
		}
		q.resource(http.StatusOK, out.Version, q.userOf(out))
		return
	}
}

func (q *req) readUserSteps() ([]userStep, bool) {
	var pb patchBody
	if !q.body(&pb) {
		return nil, false
	}
	steps, e := userSteps(pb.Operations)
	if e != nil {
		WriteError(q.w, e)
		return nil, false
	}
	return steps, true
}

func (q *req) patchVersionAllowed(match, failed, current string) bool {
	if failed != "" && current == failed {
		WriteError(q.w, PreconditionFailed()) // No newer version to apply to.
		return false
	}
	return q.precondition(match, current)
}

func (q *req) applyUserSteps(a UserAttrs, steps []userStep) (UserAttrs, bool) {
	for _, st := range steps {
		if !userAttr(&a, st.p, st.verb, st.v) {
			fail(q.w, http.StatusBadRequest, TypeInvalidValue, "bad value for "+st.name)
			return UserAttrs{}, false
		}
	}
	if a.UserName == "" {
		required(q.w, "userName")
		return UserAttrs{}, false
	}
	return a, true
}

func (q *req) replacePatchedUser(ctx context.Context, id, version string, attrs UserAttrs) (User, error) {
	if q.cd == nil {
		u, err := q.s.Directory.ReplaceUser(ctx, id, attrs)
		if err != nil {
			return u, fmt.Errorf("replace user: %w", err)
		}
		return u, nil
	}
	u, err := q.cd.ReplaceUserIf(ctx, id, version, attrs)
	if err != nil {
		return u, fmt.Errorf("replace user by version: %w", err)
	}
	return u, nil
}

func (q *req) retryUserPatch(ctx context.Context, match string, err error) bool {
	ce, ok := errors.AsType[*Error](err)
	return q.cd != nil && ok && ce.Status == http.StatusPreconditionFailed && match == "" && ctx.Err() == nil
}

// userAttr applies one PATCH step; false: a malformed value.
// Attributes the package does not model are ignored.
func userAttr(a *UserAttrs, p path, op OpKind, v json.RawMessage) bool {
	if isNull(v) {
		op = OpRemove
	}
	switch {
	case p.attr == "emails" && (p.sub == "" || p.sub == keyValue):
		return patchEmail(a, p, op, v)
	case p.sub != "" || !p.f.empty():
		return true // a sub-attribute of an unmodelled attribute
	default:
		return patchUserScalar(a, p.attr, op, v)
	}
}

func patchUserScalar(a *UserAttrs, attr string, op OpKind, v json.RawMessage) bool {
	switch attr {
	case "active":
		var f flex
		if op != OpRemove && json.Unmarshal(v, &f) != nil {
			return false
		}
		a.Active = bool(f)
	case attrUserName:
		return patchString(&a.UserName, op, v)
	case attrExternalID:
		return patchString(&a.ExternalID, op, v)
	}
	return true
}

func patchString(dst *string, op OpKind, v json.RawMessage) bool {
	var s string
	if op != OpRemove && json.Unmarshal(v, &s) != nil {
		return false
	}
	*dst = s
	return true
}

func patchEmail(a *UserAttrs, p path, op OpKind, v json.RawMessage) bool {
	// the one stored email is the work primary; a value filter
	// that does not select it changes nothing
	if !p.f.empty() && (a.Email == "" || !p.f.match(emailElem(a.Email).view)) {
		return true
	}
	if op == OpRemove {
		a.Email = ""
		return true
	}
	a.Email = primaryEmail(emailsOf(v))
	return a.Email != ""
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

func (q *req) listUsers(ctx context.Context) {
	f, err := parseFilter(q.r.URL.Query().Get("filter"), SchemaUser)
	if err != nil {
		fail(q.w, http.StatusBadRequest, TypeInvalidFilter, "invalid filter")
		return
	}
	var uq UserQuery
	attr, val, exactly := hint(f, "id", attrExternalID, attrUserName)
	switch attr {
	case "id":
		uq.ID = val
	case attrExternalID:
		uq.ExternalID = val
	case attrUserName:
		uq.UserName = val
	}
	q.list(f.empty() || exactly, func(after string, limit int) (page, error) {
		uq.After, uq.Limit = after, limit
		p, err := q.s.Directory.FindUsers(ctx, uq)
		out := page{raw: len(p.Users), total: p.Total, next: p.Next}
		for i := range p.Users {
			if f.empty() || f.match(userView(&p.Users[i])) {
				out.items = append(out.items, q.userOf(p.Users[i]))
			}
		}
		if err != nil {
			return out, fmt.Errorf("list resources: %w", err)
		}
		return out, nil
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
		Meta: metaOf(resourceGroup, g.Created, g.LastModified, q.location("Groups", g.ID), g.Version)}
	if !q.noMembers() {
		for _, m := range g.Members {
			r.Members = append(r.Members, member{Value: m})
		}
	}
	return r
}

func memberElem(id string) elem { return elem{keyValue: exact(id), keyType: resourceUser} }

// groupView is g as a filter sees it.
func groupView(g *Group) view {
	return func(attr string) []any {
		switch attr {
		case "id":
			return []any{exact(g.ID)}
		case attrExternalID:
			return []any{exact(g.ExternalID)}
		case attrDisplayName:
			return []any{g.DisplayName}
		case attrMembers:
			out := make([]any, 0, len(g.Members))
			for _, m := range g.Members {
				out = append(out, memberElem(m))
			}
			return out
		case attrMeta:
			return []any{metaElem(resourceGroup, g.Created, g.LastModified, g.Version)}
		}
		return nil
	}
}

// noMembers reports excludedAttributes=members.
func (q *req) noMembers() bool {
	for a := range strings.SplitSeq(q.r.URL.Query().Get("excludedAttributes"), ",") {
		if p, err := parsePath(strings.TrimSpace(a), SchemaGroup); err == nil && p.attr == attrMembers && p.sub == "" {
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

func (q *req) findGroup(ctx context.Context, id string, noMembers bool) (*Group, error) {
	p, err := q.s.Directory.FindGroups(ctx, GroupQuery{ID: id, NoMembers: noMembers, Limit: 1})
	if err != nil {
		return nil, fmt.Errorf("lookup resource: %w", err)
	}
	if len(p.Groups) == 0 {
		return nil, notFound()
	}
	return &p.Groups[0], nil
}

func (q *req) groups(ctx context.Context, id string) {
	if id == "" {
		q.groupCollection(ctx)
		return
	}
	switch q.r.Method {
	case http.MethodGet:
		q.getGroup(ctx, id)
	case http.MethodPut:
		q.replaceGroup(ctx, id)
	case http.MethodPatch:
		q.patchGroup(ctx, id)
	case http.MethodDelete:
		q.deleteGroup(ctx, id)
	default:
		methodNotAllowed(q.w)
	}
}

func (q *req) groupCollection(ctx context.Context) {
	switch q.r.Method {
	case http.MethodGet:
		q.listGroups(ctx)
	case http.MethodPost:
		q.createGroup(ctx)
	default:
		methodNotAllowed(q.w)
	}
}

func (q *req) createGroup(ctx context.Context) {
	var in groupIn
	if !q.body(&in) {
		return
	}
	if deref(in.DisplayName) == "" {
		required(q.w, "displayName")
		return
	}
	g, err := q.s.Directory.CreateGroup(ctx, GroupAttrs{ExternalID: deref(in.ExternalID), DisplayName: *in.DisplayName, Members: memberIDs(in.Members)})
	if err != nil {
		q.fail(err)
		return
	}
	q.created(q.location("Groups", g.ID), g.Version, q.groupOf(g))
}

func (q *req) getGroup(ctx context.Context, id string) {
	g, err := q.findGroup(ctx, id, q.noMembers())
	if err != nil {
		q.fail(err)
		return
	}
	if !q.notModified(g.Version) {
		q.resource(http.StatusOK, g.Version, q.groupOf(*g))
	}
}

func (q *req) replaceGroup(ctx context.Context, id string) {
	var in groupIn
	if !q.body(&in) {
		return
	}
	if deref(in.DisplayName) == "" {
		required(q.w, "displayName")
		return
	}
	// PUT replaces every writable attribute (RFC 7644 §3.5.1)
	q.updateGroup(ctx, id, []GroupOp{
		{Op: OpReplace, Path: PathDisplayName, Value: *in.DisplayName},
		{Op: OpReplace, Path: PathExternalID, Value: deref(in.ExternalID)},
		{Op: OpReplace, Path: PathMembers, Members: memberIDs(in.Members)},
	}, nil)
}

func (q *req) deleteGroup(ctx context.Context, id string) {
	var err error
	if l := q.ifMatch(); l != "" {
		var cur *Group
		if cur, err = q.findGroup(ctx, id, true); err == nil {
			if !q.precondition(l, cur.Version) {
				return
			}
			err = q.cd.DeleteGroupIf(ctx, id, cur.Version)
		}
	} else {
		err = q.s.Directory.DeleteGroup(ctx, id)
	}
	if err != nil {
		q.fail(err)
		return
	}
	q.w.WriteHeader(http.StatusNoContent)
}

// updateGroup sends ops as one update; cur is the group already read,
// if any. With If-Match the update is conditional on the read version.
func (q *req) updateGroup(ctx context.Context, id string, ops []GroupOp, cur *Group) {
	var g Group
	var err error
	l := q.ifMatch()
	if l == "" {
		g, err = q.s.Directory.UpdateGroup(ctx, id, ops)
	} else {
		cur, err = q.groupForUpdate(ctx, id, cur)
		if err != nil {
			q.fail(err)
			return
		}
		if !q.precondition(l, cur.Version) {
			return
		}
		g, err = q.cd.UpdateGroupIf(ctx, id, cur.Version, ops)
	}
	if err != nil {
		q.fail(err)
		return
	}
	q.resource(http.StatusOK, g.Version, q.groupOf(g))
}

func (q *req) groupForUpdate(ctx context.Context, id string, current *Group) (*Group, error) {
	if current != nil {
		return current, nil
	}
	return q.findGroup(ctx, id, true)
}

// patchGroup turns the PATCH operations into update steps in their
// order and sends them as one UpdateGroup; a bad operation sends none.
// A members remove by a filter other than value equality resolves the
// filter against the members after earlier operations in this PATCH.
func (q *req) patchGroup(ctx context.Context, id string) {
	var pb patchBody
	if !q.body(&pb) {
		return
	}
	var cur *Group
	read := func() (*Group, error) {
		if cur != nil {
			return cur, nil
		}
		g, err := q.findGroup(ctx, id, false)
		cur = g
		return g, err
	}
	ops, ok := q.groupSteps(pb.Operations, read)
	if !ok {
		return
	}
	if len(ops) == 0 {
		// nothing modelled changes: answer with the group as it is
		g, err := q.findGroup(ctx, id, q.noMembers())
		if err != nil {
			q.fail(err)
			return
		}
		if q.precondition(q.ifMatch(), g.Version) {
			q.resource(http.StatusOK, g.Version, q.groupOf(*g))
		}
		return
	}
	q.updateGroup(ctx, id, ops, cur)
}

func (q *req) groupSteps(request []patchOp, read func() (*Group, error)) ([]GroupOp, bool) {
	var ops []GroupOp
	var current *Group
	readCurrent := func() (*Group, error) {
		if current == nil {
			g, err := read()
			if err != nil {
				return nil, err
			}
			preview := *g
			preview.Members = slices.Clone(g.Members)
			projectMembers(&preview, ops)
			current = &preview
		}
		return current, nil
	}
	for _, o := range request {
		verb, ok := patchVerb(o.Op)
		if !ok {
			badOp(q.w)
			return nil, false
		}
		keys, vals, ok := q.groupPatchAttrs(o, verb)
		if !ok {
			return nil, false
		}
		for _, k := range keys {
			p, err := parsePath(k, SchemaGroup)
			if err != nil {
				WriteError(q.w, badPath(k))
				return nil, false
			}
			st, e := groupStep(p, verb, vals[k], readCurrent)
			if e != nil {
				q.fail(e)
				return nil, false
			}
			ops = append(ops, st...)
			if current != nil {
				projectMembers(current, st)
			}
		}
	}
	return ops, true
}

func (q *req) groupPatchAttrs(o patchOp, verb OpKind) ([]string, map[string]json.RawMessage, bool) {
	if o.Path != "" {
		return []string{o.Path}, map[string]json.RawMessage{o.Path: o.Value}, true
	}
	// A whole-resource value supplies one step per attribute (§3.5.2).
	var vals map[string]json.RawMessage
	if verb == OpRemove || json.Unmarshal(o.Value, &vals) != nil {
		fail(q.w, http.StatusBadRequest, TypeInvalidValue, "value is not an object")
		return nil, nil, false
	}
	return sortedKeys(vals), vals, true
}

// projectMembers applies completed steps to a private preview. The Directory
// still receives all steps together, so a later invalid operation writes nothing.
func projectMembers(g *Group, ops []GroupOp) {
	for _, op := range ops {
		if op.Path != PathMembers {
			continue
		}
		switch op.Op {
		case OpReplace:
			g.Members = slices.Clone(op.Members)
		case OpAdd:
			for _, id := range op.Members {
				if !slices.Contains(g.Members, id) {
					g.Members = append(g.Members, id)
				}
			}
		case OpRemove:
			g.Members = slices.DeleteFunc(g.Members, func(id string) bool {
				return slices.Contains(op.Members, id)
			})
		}
	}
}

// sortedKeys orders a whole-resource value's attributes: displayName
// and externalId before members, so a single object reads as one
// replace in a stable order.
func sortedKeys(m map[string]json.RawMessage) []string {
	isMembers := func(k string) bool {
		p, err := parsePath(k, SchemaGroup)
		return err == nil && p.attr == attrMembers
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
func groupStep(p path, verb OpKind, v json.RawMessage, read func() (*Group, error)) ([]GroupOp, error) {
	if isNull(v) && p.attr != attrMembers {
		verb = OpRemove
	}
	switch {
	case p.attr == attrMembers && !p.f.empty():
		return removeFilteredMembers(p, verb, read)
	case p.sub != "" || !p.f.empty():
		return nil, nil
	default:
		return groupAttributeStep(p.attr, verb, v)
	}
}

func removeFilteredMembers(p path, verb OpKind, read func() (*Group, error)) ([]GroupOp, error) {
	// only removing members changes anything; sub-attributes of a
	// member are not modelled
	if verb != OpRemove || p.sub != "" && p.sub != keyValue {
		return nil, nil
	}
	if a, val, ok := eqOf(p.f); ok && a == keyValue {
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
}

func groupAttributeStep(attr string, verb OpKind, v json.RawMessage) ([]GroupOp, error) {
	switch attr {
	case attrDisplayName:
		var name string
		if verb == OpRemove || json.Unmarshal(v, &name) != nil || name == "" {
			return nil, invalidGroupValue("displayName is required")
		}
		return []GroupOp{{Op: OpReplace, Path: PathDisplayName, Value: name}}, nil
	case attrExternalID:
		var s string
		if verb != OpRemove && json.Unmarshal(v, &s) != nil {
			return nil, invalidGroupValue("externalId is not a string")
		}
		return []GroupOp{{Op: OpReplace, Path: PathExternalID, Value: s}}, nil
	case attrMembers:
		return groupMembersStep(verb, v)
	}
	return nil, nil
}

func invalidGroupValue(detail string) *Error {
	return &Error{Status: http.StatusBadRequest, Type: TypeInvalidValue, Detail: detail}
}

func groupMembersStep(verb OpKind, v json.RawMessage) ([]GroupOp, error) {
	var ms []member
	if !isNull(v) && json.Unmarshal(v, &ms) != nil {
		return nil, invalidGroupValue("members is not a list of members")
	}
	step := GroupOp{Op: verb, Path: PathMembers, Members: memberIDs(ms)}
	if verb == OpRemove && len(ms) == 0 {
		step.Op = OpReplace // remove without a value removes every member (RFC 7644 §3.5.2.2)
	}
	return []GroupOp{step}, nil
}

func (q *req) listGroups(ctx context.Context) {
	f, err := parseFilter(q.r.URL.Query().Get("filter"), SchemaGroup)
	if err != nil {
		fail(q.w, http.StatusBadRequest, TypeInvalidFilter, "invalid filter")
		return
	}
	// the filter may need the members the response leaves out
	attr, val, exactly := hint(f, "id", attrExternalID, attrDisplayName)
	gq := q.groupQuery(f, attr, val)
	q.list(f.empty() || exactly, func(after string, limit int) (page, error) {
		gq.After, gq.Limit = after, limit
		p, err := q.s.Directory.FindGroups(ctx, gq)
		out := page{raw: len(p.Groups), total: p.Total, next: p.Next}
		for i := range p.Groups {
			if f.empty() || f.match(groupView(&p.Groups[i])) {
				out.items = append(out.items, q.groupOf(p.Groups[i]))
			}
		}
		if err != nil {
			return out, fmt.Errorf("list resources: %w", err)
		}
		return out, nil
	})
}

func (q *req) groupQuery(f filter, attr, val string) GroupQuery {
	gq := GroupQuery{NoMembers: q.noMembers() && (f.empty() || !uses(f, attrMembers))}
	switch attr {
	case "id":
		gq.ID = val
	case attrExternalID:
		gq.ExternalID = val
	case attrDisplayName:
		gq.DisplayName = val
	}
	return gq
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
func paging(r *http.Request) (int, int) {
	start, count := 1, -1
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
	Resources []any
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
		limit := pageLimit(exact, skip, count, len(res.Resources))
		p, err := find(after, limit)
		if err != nil {
			q.fail(err)
			return
		}
		if first && count < 0 && p.next != "" {
			count = p.raw // the directory's page size
		}
		res.Total, matched = p.total, matched+len(p.items)
		res.Resources, skip = appendWindow(res.Resources, p.items, skip, count)
		if p.finished(after) || reachedPageEnd(exact, count, len(res.Resources)) {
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

func pageLimit(exact bool, skip, count, returned int) int {
	limit := 0
	switch {
	case exact && count == 0:
		limit = 1 // the total only
	case exact && count > 0:
		limit = skip + min(count-returned, math.MaxInt-skip)
	}
	return limit
}

func appendWindow(resources, items []any, skip, count int) ([]any, int) {
	for _, it := range items {
		if skip > 0 {
			skip--
		} else if count < 0 || len(resources) < count {
			resources = append(resources, it)
		}
	}
	return resources, skip
}

func (p page) finished(after string) bool {
	return p.raw == 0 || p.next == "" || p.next == after
}

func reachedPageEnd(exact bool, count, returned int) bool {
	return exact && count >= 0 && returned >= count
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
		keySchemas:       []string{schemaSPC},
		"patch":          map[string]bool{keySupported: true},
		"bulk":           map[string]any{keySupported: false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":         map[string]any{keySupported: true},
		"changePassword": map[string]bool{keySupported: false},
		"sort":           map[string]bool{keySupported: false},
		"etag":           map[string]bool{keySupported: etag},
		"authenticationSchemes": []map[string]any{{keyType: "oauthbearertoken", keyName: "Bearer token",
			"description": "Bearer token authentication", "primary": true}},
		attrMeta: map[string]string{keyResourceType: "ServiceProviderConfig"},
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

func discoveryResources(resource string) []map[string]any {
	if resource == "ResourceTypes" {
		return resourceTypes()
	}
	return schemas()
}

func resourceTypes() []map[string]any {
	return []map[string]any{
		{keySchemas: []string{schemaRT}, "id": resourceUser, keyName: resourceUser, "endpoint": "/Users", "schema": SchemaUser,
			attrMeta: map[string]string{keyResourceType: "ResourceType"}},
		{keySchemas: []string{schemaRT}, "id": resourceGroup, keyName: resourceGroup, "endpoint": "/Groups", "schema": SchemaGroup,
			attrMeta: map[string]string{keyResourceType: "ResourceType"}},
	}
}

func attr(name, typ string, required bool) map[string]any {
	return map[string]any{keyName: name, keyType: typ, "multiValued": false, "required": required, "mutability": "readWrite",
		"returned": "default", "uniqueness": "none", "caseExact": false}
}

func multi(name string, sub ...map[string]any) map[string]any {
	return map[string]any{keyName: name, keyType: "complex", "multiValued": true, "required": false, "mutability": "readWrite",
		"returned": "default", "subAttributes": sub}
}

func schemas() []map[string]any {
	return []map[string]any{
		{keySchemas: []string{schemaSchema}, "id": SchemaUser, keyName: resourceUser,
			"attributes": []any{attr("userName", "string", true), attr("externalId", "string", false), attr("active", "boolean", false), multi("emails", attr(keyValue, "string", false), attr(keyType, "string", false), attr("primary", "boolean", false))},
			attrMeta:     map[string]string{keyResourceType: "Schema"}},
		{keySchemas: []string{schemaSchema}, "id": SchemaGroup, keyName: resourceGroup,
			"attributes": []any{attr("displayName", "string", true), attr("externalId", "string", false), multi(attrMembers, attr(keyValue, "string", false), attr("display", "string", false))},
			attrMeta:     map[string]string{keyResourceType: "Schema"}},
	}
}

const (
	keyType         = "type"
	attrExternalID  = "externalid"
	attrUserName    = "username"
	attrMeta        = "meta"
	resourceUser    = "User"
	attrDisplayName = "displayname"
	attrMembers     = string(PathMembers)
	keySchemas      = "schemas"
	keySupported    = "supported"
	keyName         = "name"
	keyResourceType = "resourceType"
	resourceGroup   = "Group"
)

const keyValue = "value"

const resourcePathSegments = 2 // Collection and optional resource ID.
