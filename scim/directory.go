// Package scim is a SCIM 2.0 service provider (RFC 7643, RFC 7644) for
// the core User and Group resources. A Server decodes and encodes the
// protocol (resources, eq filters, offset paging, PATCH, discovery and
// errors) and keeps no state: every read and write goes to a Directory
// supplied by the application, which also owns ids and authentication.
//
// Attributes the package does not model (name, title, enterprise
// extension attributes and so on) are accepted and ignored on writes.
package scim

import (
	"context"
	"time"
)

// Directory stores the users and groups a Server serves. Its methods
// may run concurrently.
//
// A returned *Error is written as the SCIM error it describes; any
// other error is written as 500. Methods on an id that does not exist
// return an *Error with Status 404; creates of a resource that would
// break a uniqueness rule (such as a taken userName or externalId)
// return Status 409 with Type TypeUniqueness.
type Directory interface {
	// FindUsers returns the users matching q, at most q.Limit, after
	// the q.After cursor. An unknown id is an empty page.
	FindUsers(ctx context.Context, q UserQuery) (UserPage, error)
	// CreateUser stores a new user and assigns its id.
	CreateUser(ctx context.Context, a UserAttrs) (User, error)
	// ReplaceUser replaces the attributes of the user id. PATCH reads
	// the user and replaces it, so concurrent PATCHes of one user are
	// last-write-wins.
	ReplaceUser(ctx context.Context, id string, a UserAttrs) (User, error)
	// DeleteUser removes the user id.
	DeleteUser(ctx context.Context, id string) error
	// FindGroups returns the groups matching q like FindUsers.
	FindGroups(ctx context.Context, q GroupQuery) (GroupPage, error)
	// CreateGroup stores a new group and assigns its id.
	CreateGroup(ctx context.Context, a GroupAttrs) (Group, error)
	// UpdateGroup applies ops, in order, to the group id as one change.
	UpdateGroup(ctx context.Context, id string, ops []GroupOp) (Group, error)
	// DeleteGroup removes the group id.
	DeleteGroup(ctx context.Context, id string) error
}

// UserAttrs are the writable attributes of a user.
type UserAttrs struct {
	ExternalID string // the client's identifier; empty for none
	UserName   string
	Email      string // the primary email; empty for none
	Active     bool
}

// User is a stored user.
type User struct {
	Created      time.Time // zero: not reported
	LastModified time.Time // zero: not reported
	ID           string
	UserAttrs
}

// UserQuery selects users; the zero value selects all of them. At most
// one of ID, ExternalID and UserName is set (from a filter).
type UserQuery struct {
	ID         string
	ExternalID string
	UserName   string // compared case-insensitively (RFC 7643 §4.1.1)
	After      string // the Next cursor of the previous page
	Limit      int    // at least 1
}

// UserPage is one page of users. Total counts every match; Next is
// empty on the last page.
type UserPage struct {
	Next  string
	Users []User
	Total int
}

// GroupAttrs are the writable attributes of a group: its member user
// ids among them.
type GroupAttrs struct {
	ExternalID  string
	DisplayName string
	Members     []string
}

// Group is a stored group.
type Group struct {
	Created      time.Time // zero: not reported
	LastModified time.Time // zero: not reported
	ID           string
	GroupAttrs
}

// GroupQuery selects groups; the zero value selects all of them. At
// most one of ID, ExternalID and DisplayName is set (from a filter).
type GroupQuery struct {
	ID          string
	ExternalID  string
	DisplayName string
	After       string
	Limit       int
	NoMembers   bool // the caller does not need GroupAttrs.Members
}

// GroupPage is one page of groups, like UserPage.
type GroupPage struct {
	Next   string
	Groups []Group
	Total  int
}

// GroupOp is one step of a group update.
type GroupOp struct {
	Op   OpKind
	Path GroupPath
	// Value is the new value of a PathDisplayName or PathExternalID
	// step (always OpReplace).
	Value string
	// Members are the member ids of a PathMembers step. OpReplace sets
	// exactly them, so an empty replace clears the group.
	Members []string
}

// OpKind is a group update operation.
type OpKind string

// Group update operations.
const (
	OpAdd     OpKind = "add"
	OpRemove  OpKind = "remove"
	OpReplace OpKind = "replace"
)

// GroupPath is the group attribute a GroupOp changes.
type GroupPath string

// Group update paths.
const (
	PathMembers     GroupPath = "members"
	PathDisplayName GroupPath = "displayName"
	PathExternalID  GroupPath = "externalId"
)
