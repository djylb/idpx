// Package scimtest helps test SCIM service providers built on package
// scim: Directory is an in-memory scim.Directory, and TestDirectory
// checks an application's Directory against the contract the Server
// relies on.
package scimtest

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/djylb/idpx/scim"
)

// Directory is an in-memory scim.Directory and scim.Conditional. It
// pages in id order, enforces unique userName (case-insensitively),
// unique user and group externalId, and versions every resource. The
// zero value is empty and ready; it is safe for concurrent use.
type Directory struct {
	// Now stamps Created and LastModified; nil: time.Now.
	Now func() time.Time
	// PageSize is the page size of a query with Limit 0; 0: no bound.
	PageSize int

	mu     sync.Mutex
	seq    int
	ver    int
	users  map[string]scim.User
	groups map[string]scim.Group
}

var (
	_ scim.Directory   = (*Directory)(nil)
	_ scim.Conditional = (*Directory)(nil)
)

func notFound() error { return &scim.Error{Status: http.StatusNotFound, Detail: "resource not found"} }

func taken(attr string) error {
	return &scim.Error{Status: http.StatusConflict, Type: scim.TypeUniqueness, Detail: attr + " is taken"}
}

func (d *Directory) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// stamp sets the id (if new), times and a new version; under d.mu.
func (d *Directory) stamp(id *string, created, modified *time.Time, version *string, prefix string) {
	if *id == "" {
		d.seq++
		*id = prefix + strconv.Itoa(d.seq)
		*created = d.now()
	}
	*modified = d.now()
	d.ver++
	*version = strconv.Itoa(d.ver)
}

func (d *Directory) init() {
	if d.users == nil {
		d.users, d.groups = map[string]scim.User{}, map[string]scim.Group{}
	}
}

// page selects the keys of items that keep, in order, after after.
func page[T any](items map[string]T, keep func(T) bool, after string, limit, size int) ([]T, int, string) {
	var next string
	keys := make([]string, 0, len(items))
	for k, v := range items {
		if keep(v) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	total := len(keys)
	i, found := slices.BinarySearch(keys, after)
	if found {
		i++
	}
	keys = keys[i:]
	if limit == 0 {
		limit = size
	}
	if limit > 0 && limit < len(keys) {
		keys = keys[:limit]
		next = keys[limit-1]
	}
	if len(keys) == 0 {
		return nil, total, next
	}
	out := make([]T, 0, len(keys))
	for _, k := range keys {
		out = append(out, items[k])
	}
	return out, total, next
}

// FindUsers implements scim.Directory.
func (d *Directory) FindUsers(_ context.Context, q scim.UserQuery) (scim.UserPage, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	us, total, next := page(d.users, func(u scim.User) bool {
		return (q.ID == "" || u.ID == q.ID) && (q.ExternalID == "" || u.ExternalID == q.ExternalID) &&
			(q.UserName == "" || strings.EqualFold(q.UserName, u.UserName))
	}, q.After, q.Limit, d.PageSize)
	return scim.UserPage{Users: us, Total: total, Next: next}, nil
}

// unique checks a's userName and externalId against the users but id;
// under d.mu.
func (d *Directory) unique(id string, a scim.UserAttrs) error {
	for _, u := range d.users {
		switch {
		case u.ID == id:
		case strings.EqualFold(u.UserName, a.UserName):
			return taken("userName")
		case a.ExternalID != "" && u.ExternalID == a.ExternalID:
			return taken("externalId")
		}
	}
	return nil
}

// CreateUser implements scim.Directory.
func (d *Directory) CreateUser(_ context.Context, a scim.UserAttrs) (scim.User, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	if err := d.unique("", a); err != nil {
		return scim.User{}, err
	}
	u := scim.User{UserAttrs: a}
	d.stamp(&u.ID, &u.Created, &u.LastModified, &u.Version, "u")
	d.users[u.ID] = u
	return u, nil
}

// ReplaceUser implements scim.Directory.
func (d *Directory) ReplaceUser(ctx context.Context, id string, a scim.UserAttrs) (scim.User, error) {
	return d.ReplaceUserIf(ctx, id, "", a)
}

// ReplaceUserIf implements scim.Conditional; an empty version is
// unconditional.
func (d *Directory) ReplaceUserIf(_ context.Context, id, version string, a scim.UserAttrs) (scim.User, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	u, ok := d.users[id]
	switch {
	case !ok:
		return scim.User{}, notFound()
	case version != "" && u.Version != version:
		return scim.User{}, fmt.Errorf("%w", scim.PreconditionFailed())
	}
	if err := d.unique(id, a); err != nil {
		return scim.User{}, err
	}
	u.UserAttrs = a
	d.stamp(&u.ID, &u.Created, &u.LastModified, &u.Version, "u")
	d.users[id] = u
	return u, nil
}

// DeleteUser implements scim.Directory; the user leaves every group.
func (d *Directory) DeleteUser(ctx context.Context, id string) error {
	return d.DeleteUserIf(ctx, id, "")
}

// DeleteUserIf implements scim.Conditional.
func (d *Directory) DeleteUserIf(_ context.Context, id, version string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	u, ok := d.users[id]
	switch {
	case !ok:
		return notFound()
	case version != "" && u.Version != version:
		return fmt.Errorf("%w", scim.PreconditionFailed())
	}
	delete(d.users, id)
	for gid, g := range d.groups {
		if slices.Contains(g.Members, id) {
			g.Members = slices.DeleteFunc(slices.Clone(g.Members), func(m string) bool { return m == id })
			d.stamp(&g.ID, &g.Created, &g.LastModified, &g.Version, "g")
			d.groups[gid] = g
		}
	}
	return nil
}

// FindGroups implements scim.Directory; DisplayName is compared
// case-insensitively.
func (d *Directory) FindGroups(_ context.Context, q scim.GroupQuery) (scim.GroupPage, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	gs, total, next := page(d.groups, func(g scim.Group) bool {
		return (q.ID == "" || g.ID == q.ID) && (q.ExternalID == "" || g.ExternalID == q.ExternalID) &&
			(q.DisplayName == "" || strings.EqualFold(g.DisplayName, q.DisplayName))
	}, q.After, q.Limit, d.PageSize)
	for i := range gs {
		if q.NoMembers {
			gs[i].Members = nil
		} else {
			gs[i].Members = slices.Clone(gs[i].Members)
		}
	}
	return scim.GroupPage{Groups: gs, Total: total, Next: next}, nil
}

func (d *Directory) uniqueGroup(id, ext string) error {
	for _, g := range d.groups {
		if g.ID != id && ext != "" && g.ExternalID == ext {
			return taken("externalId")
		}
	}
	return nil
}

// CreateGroup implements scim.Directory; duplicate members are kept once.
func (d *Directory) CreateGroup(_ context.Context, a scim.GroupAttrs) (scim.Group, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	if err := d.uniqueGroup("", a.ExternalID); err != nil {
		return scim.Group{}, err
	}
	g := scim.Group{GroupAttrs: a}
	g.Members = union(nil, a.Members)
	d.stamp(&g.ID, &g.Created, &g.LastModified, &g.Version, "g")
	d.groups[g.ID] = g
	g.Members = slices.Clone(g.Members)
	return g, nil
}

// union appends to ms the ids of add it lacks.
func union(ms, add []string) []string {
	for _, m := range add {
		if !slices.Contains(ms, m) {
			ms = append(ms, m)
		}
	}
	return ms
}

// UpdateGroup implements scim.Directory.
func (d *Directory) UpdateGroup(ctx context.Context, id string, ops []scim.GroupOp) (scim.Group, error) {
	return d.UpdateGroupIf(ctx, id, "", ops)
}

// UpdateGroupIf implements scim.Conditional.
func (d *Directory) UpdateGroupIf(_ context.Context, id, version string, ops []scim.GroupOp) (scim.Group, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	g, ok := d.groups[id]
	switch {
	case !ok:
		return scim.Group{}, notFound()
	case version != "" && g.Version != version:
		return scim.Group{}, fmt.Errorf("%w", scim.PreconditionFailed())
	}
	applyGroupOps(&g, ops)
	if err := d.uniqueGroup(id, g.ExternalID); err != nil {
		return scim.Group{}, err
	}
	d.stamp(&g.ID, &g.Created, &g.LastModified, &g.Version, "g")
	d.groups[id] = g
	g.Members = slices.Clone(g.Members)
	return g, nil
}

// DeleteGroup implements scim.Directory.
func (d *Directory) DeleteGroup(ctx context.Context, id string) error {
	return d.DeleteGroupIf(ctx, id, "")
}

// DeleteGroupIf implements scim.Conditional.
func (d *Directory) DeleteGroupIf(_ context.Context, id, version string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	g, ok := d.groups[id]
	switch {
	case !ok:
		return notFound()
	case version != "" && g.Version != version:
		return fmt.Errorf("%w", scim.PreconditionFailed())
	}
	delete(d.groups, id)
	return nil
}

func applyGroupOps(g *scim.Group, ops []scim.GroupOp) {
	g.Members = slices.Clone(g.Members)
	for _, o := range ops {
		switch {
		case o.Path == scim.PathDisplayName:
			g.DisplayName = o.Value
		case o.Path == scim.PathExternalID:
			g.ExternalID = o.Value
		case o.Op == scim.OpReplace:
			g.Members = union(nil, o.Members)
		case o.Op == scim.OpAdd:
			g.Members = union(g.Members, o.Members)
		case o.Op == scim.OpRemove:
			g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return slices.Contains(o.Members, m) })
		}
	}
}
