// Package scim is a SCIM 2.0 service provider (RFC 7643, RFC 7644) for
// the core User and Group resources. A Server decodes and encodes the
// protocol (resources, the eq filter, offset paging, PATCH and errors)
// and keeps no state: every read and write goes to a Directory supplied
// by the application, which also owns authentication.
package scim

import (
	"context"
	"time"
)

// Directory stores the users and groups a Server serves. Its methods
// may run concurrently. A returned *Error is written as the SCIM error
// it describes; any other error is written as 500.
type Directory interface {
	// FindUsers returns the users matching q, at most q.Limit, after
	// the q.After cursor. An unknown id is an empty page.
	FindUsers(ctx context.Context, q UserQuery) (UserPage, error)
	// PutUser creates the user id or replaces its attributes.
	PutUser(ctx context.Context, id string, u UserAttrs) (User, error)
	// DeleteUser removes the user id.
	DeleteUser(ctx context.Context, id string) error
	// FindGroups returns the groups matching q like FindUsers.
	FindGroups(ctx context.Context, q GroupQuery) (GroupPage, error)
	// UpdateGroup applies ops, in order, to the group id as one change;
	// a group that does not exist starts empty and without a name.
	UpdateGroup(ctx context.Context, id string, ops []GroupOp) (Group, error)
	// DeleteGroup removes the group id.
	DeleteGroup(ctx context.Context, id string) error
}

// UserAttrs are the writable attributes of a user.
type UserAttrs struct {
	UserName string
	Email    string // the primary email; empty for none
	Active   bool
}

// User is a stored user.
type User struct {
	ID         string
	ExternalID string
	UserAttrs
	Created      time.Time // zero: not reported
	LastModified time.Time // zero: not reported
}

// UserQuery selects users; the zero value selects all of them. At most
// one of ID, ExternalID and UserName is set (from a filter).
type UserQuery struct {
	ID         string
	ExternalID string
	UserName   string // compared case-insensitively
	After      string // the Next cursor of the previous page
	Limit      int
}

// UserPage is one page of users. Total counts every match; Next is
// empty on the last page.
type UserPage struct {
	Users []User
	Total int
	Next  string
}

// Group is a stored group with the ids of its member users.
type Group struct {
	ID          string
	ExternalID  string
	DisplayName string
	Members     []string
}

// GroupQuery selects groups; the zero value selects all of them. At
// most one of ID, ExternalID and DisplayName is set (from a filter).
type GroupQuery struct {
	ID          string
	ExternalID  string
	DisplayName string
	NoMembers   bool // the caller does not need Group.Members
	After       string
	Limit       int
}

// GroupPage is one page of groups, like UserPage.
type GroupPage struct {
	Groups []Group
	Total  int
	Next   string
}

// GroupOp is one step of a group update.
type GroupOp struct {
	Op   OpKind
	Path GroupPath
	// Members are the member ids of a PathMembers step. OpReplace sets
	// exactly them, so an empty replace clears the group.
	Members []string
	// DisplayName is the new name of a PathDisplayName step (always
	// OpReplace).
	DisplayName string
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
)
