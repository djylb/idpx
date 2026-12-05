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

const (
	bodyMax      = 1 << 20
	maxCount     = 1000
	defaultCount = 100
)

// Server serves SCIM requests whose URL path is relative to the
// service root ("/Users", "/Groups/{id}", "/ServiceProviderConfig",
// ...); mount it with http.StripPrefix. A Server is safe for concurrent
// use and cheap to build per request.
type Server struct {
	Directory Directory
	// Base is the absolute URL of the service root, without a trailing
	// slash, for meta.location and the Location header; empty leaves
	// them out.
	Base string
}

type req struct {
	ctx context.Context
	w   http.ResponseWriter
	r   *http.Request
	s   *Server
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
	get := r.Method == http.MethodGet
	switch {
	case res == "ServiceProviderConfig" && get && id == "":
		writeJSON(w, http.StatusOK, serviceProviderConfig)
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
	return q.s.Base + "/" + res + "/" + url.PathEscape(id)
}

// created writes a 201 with its Location header (RFC 7644 §3.3).
func (q *req) created(loc string, v any) {
	if loc != "" {
		q.w.Header().Set("Location", loc)
	}
	writeJSON(q.w, http.StatusCreated, v)
}

func methodNotAllowed(w http.ResponseWriter) {
	fail(w, http.StatusMethodNotAllowed, "", "method not allowed")
}

func required(w http.ResponseWriter, attr string) {
	fail(w, http.StatusBadRequest, TypeInvalidValue, attr+" is required")
}

// attrName lowers a PATCH path or filter attribute and drops the core
// schema URN prefix of res.
func attrName(a, res string) string {
	// the attribute part only: a value filter keeps its case
	if i := strings.IndexByte(a, '['); i >= 0 {
		a = strings.ToLower(a[:i]) + a[i:]
	} else {
		a = strings.ToLower(a)
	}
	if rest, ok := strings.CutPrefix(a, strings.ToLower(res)+":"); ok {
		return rest
	}
	return a
}

// isNull reports an absent or null PATCH value.
func isNull(v json.RawMessage) bool {
	t := strings.TrimSpace(string(v))
	return t == "" || t == "null"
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
		if in.UserName == "" {
			required(q.w, "userName")
			return
		}
		u, err := q.s.Directory.CreateUser(q.ctx, in.attrs())
		if err != nil {
			q.fail(err)
			return
		}
		q.created(q.location("Users", u.ID), q.userOf(u))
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
		if in.UserName == "" {
			required(q.w, "userName")
			return
		}
		q.replaceUser(id, in.attrs())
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

func (q *req) replaceUser(id string, a UserAttrs) {
	u, err := q.s.Directory.ReplaceUser(q.ctx, id, a)
	if err != nil {
		q.fail(err)
		return
	}
	writeJSON(q.w, http.StatusOK, q.userOf(u))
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
			badOp(q.w)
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
			if !userAttr(&a, attrName(k, SchemaUser), verb, v) {
				fail(q.w, http.StatusBadRequest, TypeInvalidValue, "bad value for "+k)
				return
			}
		}
	}
	if a.UserName == "" {
		required(q.w, "userName")
		return
	}
	if a == u.UserAttrs {
		writeJSON(q.w, http.StatusOK, q.userOf(*u)) // nothing modelled changed
		return
	}
	q.replaceUser(id, a)
}

// userAttr applies one PATCH attribute; false: a malformed value.
// Attributes the package does not model are ignored.
func userAttr(a *UserAttrs, path string, op OpKind, v json.RawMessage) bool {
	if isNull(v) {
		op = OpRemove
	}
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
		var s string
		if op != OpRemove && json.Unmarshal(v, &s) != nil {
			return false
		}
		a.ExternalID = s
	case path == "emails" || strings.HasPrefix(path, "emails[") || strings.HasPrefix(path, "emails."):
		if op == OpRemove {
			if emailTargeted(path, a.Email) {
				a.Email = ""
			}
			return true
		}
		a.Email = primaryEmail(emailsOf(v))
		if a.Email == "" && !isNull(v) {
			return false
		}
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

// emailTargeted reports whether a remove of path reaches the one stored
// (primary, work) email cur.
func emailTargeted(path, cur string) bool {
	sel, ok := strings.CutPrefix(path, "emails[")
	if !ok {
		return true // emails or emails.value
	}
	sel, _, ok = strings.Cut(sel, "]")
	if !ok {
		return false
	}
	f, err := parseFilter(sel, "")
	if err != nil || f.member != "" {
		return false
	}
	switch f.attr {
	case "value":
		return strings.EqualFold(f.val, cur)
	case "type":
		return strings.EqualFold(f.val, "work")
	case "primary":
		return f.val == "true"
	}
	return false
}

func (q *req) listUsers() {
	f, err := parseFilter(q.r.URL.Query().Get("filter"), SchemaUser)
	var uq UserQuery
	switch {
	case err != nil || f.member != "":
		err = errBadFilter
	case f.attr == "":
	case f.attr == "username":
		uq.UserName = f.val
	case f.attr == "id":
		uq.ID = f.val
	case f.attr == "externalid":
		uq.ExternalID = f.val
	default:
		err = errBadFilter
	}
	if err != nil {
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
	ExternalID  *string  `json:"externalId"`
	DisplayName *string  `json:"displayName"`
	Members     []member `json:"members"`
}

func (q *req) groupOf(g Group) groupRes {
	r := groupRes{Schemas: []string{SchemaGroup}, ID: g.ID, ExternalID: g.ExternalID, DisplayName: g.DisplayName,
		Meta: meta{ResourceType: "Group", Created: stamp(g.Created), LastModified: stamp(g.LastModified), Location: q.location("Groups", g.ID)}}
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
		if attrName(strings.TrimSpace(a), SchemaGroup) == "members" {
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
		q.created(q.location("Groups", g.ID), q.groupOf(g))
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
		})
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

func (q *req) updateGroup(id string, ops []GroupOp) {
	g, err := q.s.Directory.UpdateGroup(q.ctx, id, ops)
	if err != nil {
		q.fail(err)
		return
	}
	writeJSON(q.w, http.StatusOK, q.groupOf(g))
}

// patchGroup turns the PATCH operations into update steps in their
// order and sends them as one UpdateGroup; a bad operation sends none.
func (q *req) patchGroup(id string) {
	var pb patchBody
	if !q.body(&pb) {
		return
	}
	var ops []GroupOp
	for _, o := range pb.Operations {
		verb, ok := patchVerb(o.Op)
		if !ok {
			badOp(q.w)
			return
		}
		if o.Path == "" {
			// a whole-resource value: each attribute is a step (§3.5.2)
			var attrs map[string]json.RawMessage
			if verb == OpRemove || json.Unmarshal(o.Value, &attrs) != nil {
				fail(q.w, http.StatusBadRequest, TypeInvalidValue, "value is not an object")
				return
			}
			for _, k := range sortedKeys(attrs) {
				st, e := groupStep(attrName(k, SchemaGroup), verb, attrs[k])
				if e != nil {
					WriteError(q.w, e)
					return
				}
				ops = append(ops, st...)
			}
			continue
		}
		st, e := groupStep(attrName(o.Path, SchemaGroup), verb, o.Value)
		if e != nil {
			WriteError(q.w, e)
			return
		}
		ops = append(ops, st...)
	}
	if len(ops) == 0 {
		// nothing modelled changes: answer with the group as it is
		p, err := q.s.Directory.FindGroups(q.ctx, GroupQuery{ID: id, NoMembers: q.noMembers(), Limit: 1})
		if err == nil && len(p.Groups) == 0 {
			err = notFound()
		}
		if err != nil {
			q.fail(err)
			return
		}
		writeJSON(q.w, http.StatusOK, q.groupOf(p.Groups[0]))
		return
	}
	q.updateGroup(id, ops)
}

// sortedKeys orders a whole-resource value's attributes: displayName
// and externalId before members, so a single object reads as one
// replace in a stable order.
func sortedKeys(m map[string]json.RawMessage) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.SortFunc(ks, func(a, b string) int {
		am, bm := attrName(a, SchemaGroup) == "members", attrName(b, SchemaGroup) == "members"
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

// groupStep is the update step of one PATCH path (attribute part
// lowered); e is the error of a malformed one. Unmodelled attributes
// give no step.
func groupStep(path string, verb OpKind, v json.RawMessage) (ops []GroupOp, e *Error) {
	bad := func(typ, m string) *Error { return &Error{Status: http.StatusBadRequest, Type: typ, Detail: m} }
	if isNull(v) && path != "members" {
		verb = OpRemove
	}
	switch {
	case path == "displayname":
		var name string
		if verb == OpRemove || json.Unmarshal(v, &name) != nil || name == "" {
			return nil, bad(TypeInvalidValue, "displayName is required")
		}
		return []GroupOp{{Op: OpReplace, Path: PathDisplayName, Value: name}}, nil
	case path == "externalid":
		var s string
		if verb != OpRemove && json.Unmarshal(v, &s) != nil {
			return nil, bad(TypeInvalidValue, "externalId is not a string")
		}
		return []GroupOp{{Op: OpReplace, Path: PathExternalID, Value: s}}, nil
	case path == "members":
		var ms []member
		if !isNull(v) && json.Unmarshal(v, &ms) != nil {
			return nil, bad(TypeInvalidValue, "members is not a list of members")
		}
		step := GroupOp{Op: verb, Path: PathMembers, Members: memberIDs(ms)}
		if verb == OpRemove && len(ms) == 0 {
			step.Op = OpReplace // remove without a value removes every member (RFC 7644 §3.5.2.2)
		}
		return []GroupOp{step}, nil
	case strings.HasPrefix(path, "members["):
		sel, sub, ok := strings.Cut(path[len("members["):], "]")
		if !ok {
			return nil, bad(TypeInvalidPath, "unsupported path "+path)
		}
		f, err := parseFilter(sel, "")
		if err != nil || f.member != "" {
			return nil, bad(TypeInvalidPath, "unsupported path "+path)
		}
		// only removing a member by value changes anything; sub-attributes
		// of a member are not modelled
		if verb != OpRemove || f.attr != "value" || sub != "" && !strings.EqualFold(sub, ".value") {
			return nil, nil
		}
		return []GroupOp{{Op: OpRemove, Path: PathMembers, Members: []string{f.val}}}, nil
	}
	return nil, nil
}

func (q *req) listGroups() {
	f, err := parseFilter(q.r.URL.Query().Get("filter"), SchemaGroup)
	gq := GroupQuery{NoMembers: q.noMembers()}
	switch {
	case err != nil:
	case f.attr == "":
	case f.attr == "displayname":
		gq.DisplayName = f.val
	case f.attr == "id":
		gq.ID = f.val
	case f.attr == "externalid":
		gq.ExternalID = f.val
	default:
		err = errBadFilter
	}
	if f.member != "" && gq.ID == "" && gq.ExternalID == "" {
		err = errBadFilter
	}
	if err != nil {
		fail(q.w, http.StatusBadRequest, TypeInvalidFilter, "unsupported filter")
		return
	}
	if f.member != "" {
		gq.NoMembers = false // the membership test needs them
	}
	q.list(func(after string, limit int) ([]any, int, string, error) {
		gq.After, gq.Limit = after, limit
		p, err := q.s.Directory.FindGroups(q.ctx, gq)
		items := make([]any, 0, len(p.Groups))
		for _, g := range p.Groups {
			if f.member == "" || slices.Contains(g.Members, f.member) {
				items = append(items, q.groupOf(g))
			}
		}
		if f.member != "" {
			// one group by id: the total is what matched
			return items, len(items), "", err
		}
		return items, p.Total, p.Next, err
	})
}

// --- lists ---

var errBadFilter = errors.New("unsupported filter")

// filterTerm is a parsed filter: attr eq val, optionally "and
// members[value eq member]" (the membership test of a group by id).
type filterTerm struct {
	attr, val, member string
}

// parseFilter reads the supported filter forms (RFC 7644 §3.4.2.2):
// <attr> eq "<value>", optionally followed by
// and members[value eq "<id>"]; attr is lowered, without the core
// schema URN prefix of res. An empty filter has an empty attr.
func parseFilter(s, res string) (filterTerm, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return filterTerm{}, nil
	}
	a, rest, ok := strings.Cut(s, " ")
	if !ok || strings.ContainsAny(a, "[]()\"") {
		return filterTerm{}, errBadFilter
	}
	opr, rest, ok := strings.Cut(strings.TrimLeft(rest, " "), " ")
	if !ok || !strings.EqualFold(opr, "eq") {
		return filterTerm{}, errBadFilter
	}
	val, rest, ok := jsonString(strings.TrimLeft(rest, " "))
	if !ok {
		return filterTerm{}, errBadFilter
	}
	f := filterTerm{attr: attrName(a, res), val: val}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return f, nil
	}
	const and, mem = "and ", "members["
	if len(rest) < len(and) || !strings.EqualFold(rest[:len(and)], and) {
		return filterTerm{}, errBadFilter
	}
	rest = strings.TrimLeft(rest[len(and):], " ")
	inner, ok := strings.CutSuffix(rest, "]")
	if !ok || len(inner) < len(mem) || !strings.EqualFold(inner[:len(mem)], mem) {
		return filterTerm{}, errBadFilter
	}
	m, err := parseFilter(inner[len(mem):], "")
	if err != nil || m.attr != "value" || m.member != "" {
		return filterTerm{}, errBadFilter
	}
	f.member = m.val
	return f, nil
}

// jsonString decodes the JSON string literal that s starts with and
// returns the rest of s.
func jsonString(s string) (val, rest string, ok bool) {
	if !strings.HasPrefix(s, `"`) {
		// a boolean literal: primary eq true
		tok, rest, _ := strings.Cut(s, " ")
		return tok, rest, tok == "true" || tok == "false"
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			if json.Unmarshal([]byte(s[:i+1]), &val) != nil {
				return "", "", false
			}
			return val, s[i+1:], true
		}
	}
	return "", "", false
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

// list pages through the cursor-paged find from the start (SCIM pages
// by offset) and writes the startIndex/count window. A deep startIndex
// costs a walk over the skipped items.
func (q *req) list(find func(after string, limit int) ([]any, int, string, error)) {
	start, count := paging(q.r)
	res := listResp{Schemas: []string{SchemaList}, Start: start, Resources: []any{}}
	skip, after := start-1, ""
	for {
		items, total, next, err := find(after, min(maxCount, max(1, skip+count-len(res.Resources))))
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
		if len(items) == 0 || next == "" || next == after || len(res.Resources) >= count {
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
