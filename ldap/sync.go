package ldap

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

// Overlap is the default window subtracted from an incremental cursor
// to account for directory clocks and replication lag.
const Overlap = 5 * time.Minute

// Pulled is the result of one directory read.
type Pulled struct {
	Entries []Entry

	// Cursor is the latest change time seen in the returned entries.
	// It is empty if there were no valid change times.
	Cursor string
}

const generalizedTime = "20060102150405"

// ChangeAfter reports whether a is a valid timestamp later than b.
func ChangeAfter(a, b string) bool {
	first, ok := parseChangeTime(a)
	second, previous := parseChangeTime(b)
	return ok && (!previous || first.After(second))
}

// Since returns the lower bound for the next incremental read, in the
// LDAP Generalized Time format of cursor. Cursors use full seconds with
// optional fractions and a time zone. An invalid cursor returns "".
func Since(cursor string) string {
	if _, ok := parseChangeTime(cursor); !ok {
		return ""
	}
	local, err := time.Parse(generalizedTime, cursor[:len(generalizedTime)])
	if err != nil {
		return ""
	}
	return local.Add(-Overlap).Format(generalizedTime) + cursor[len(generalizedTime):]
}

func parseChangeTime(value string) (time.Time, bool) {
	// Parse comparable timestamps across the common wire forms with
	// full seconds, optional fractions, and a numeric offset or Z.
	if len(value) <= len(generalizedTime) {
		return time.Time{}, false
	}
	layout := generalizedTime + "Z0700"
	if i := strings.LastIndexAny(value, "+-"); i >= 0 && len(value)-i == 3 {
		layout = generalizedTime + "Z07"
	}
	t, err := time.Parse(layout, value)
	return t, err == nil
}

// Phase identifies a stage of a directory pull.
type Phase string

// Directory pull phases, in execution order.
const (
	PhaseUsers  Phase = "users"
	PhaseActive Phase = "active"
	PhaseGroups Phase = "groups"
)

// PullOptions selects the lower bound, membership and progress reporting.
type PullOptions struct {
	Since        string      // Empty reads all users.
	Groups       bool        // Read group membership in the configured mode.
	NestedGroups []string    // Nil enumerates groups, as in Conn.Complete.
	OnPhase      func(Phase) // Called synchronously before each phase that runs.
}

// Pull reads users changed on or after options.Since. Nested and group-search
// pulls with Groups enabled enumerate groups under Config.GroupBase.
// A failure returns an empty result. The context bounds the complete pull,
// and the request timeout bounds each page or group lookup.
func (c *Conn) Pull(ctx context.Context, options PullOptions) (Pulled, error) {
	s, err := c.open(ctx)
	if err != nil {
		return Pulled{}, err
	}
	cfg := s.dir.cfg
	if options.Groups && cfg.Groups == GroupsNested && options.NestedGroups == nil && cfg.GroupBase == "" {
		return Pulled{}, fmt.Errorf("%w: group pull requires a group base", ErrConfig)
	}
	filter, err := pullFilter(cfg, options.Since)
	if err != nil {
		return Pulled{}, err
	}
	out, err := c.pullUsers(ctx, cfg, filter, options)
	if err != nil {
		return Pulled{}, err
	}
	if err := c.finishPull(ctx, cfg, options, filter, out.Entries); err != nil {
		return Pulled{}, err
	}
	for i := range out.Entries {
		out.Entries[i].raw = nil
		out.Entries[i].memberValue = ""
	}
	return out, nil
}

func (c *Conn) groupNames(ctx context.Context) ([]string, error) {
	cfg := c.session.dir.cfg
	if cfg.GroupBase == "" {
		return nil, fmt.Errorf("%w: nested groups require a group base or candidate DNs", ErrConfig)
	}
	var groups []string
	err := c.paged(ctx, cfg.GroupBase, paren(cfg.GroupFilter), []string{noAttributes}, func(e *goldap.Entry) error {
		groups = append(groups, e.DN)
		return nil
	})
	return groups, err
}

func (c *Conn) pullGroups(ctx context.Context, entries []Entry, candidates []string) error {
	cfg := c.session.dir.cfg
	switch cfg.Groups {
	case GroupsMemberOf:
		for i := range entries {
			groups, err := c.directMembership(ctx, entries[i].raw)
			if err != nil {
				return err
			}
			entries[i].Groups = groups
		}
		return nil
	case GroupsNested:
		return c.pullNested(ctx, entries, candidates)
	case GroupsSearch:
		return c.pullGroupSearch(ctx, entries)
	}
	return ErrConfig
}

func (c *Conn) pullNested(ctx context.Context, entries []Entry, candidates []string) error {
	partial := candidates != nil
	if !partial {
		var err error
		candidates, err = c.groupNames(ctx)
		if err != nil {
			return err
		}
	}
	byDN := make(map[string]int, len(entries))
	for i := range entries {
		byDN[NormalizeDN(entries[i].DN)] = i
		entries[i].GroupsPartial = partial
	}
	cfg := c.session.dir.cfg
	for _, dn := range candidates {
		key := NormalizeDN(dn)
		if key == "" {
			return failure(ErrInvalidGroupDN, ErrConfig, nil)
		}
		filter := "(&" + paren(cfg.UserFilter) + nestedFilter(dn) + ")"
		if err := c.paged(ctx, cfg.UserBase, filter, []string{noAttributes}, func(e *goldap.Entry) error {
			if i, ok := byDN[NormalizeDN(e.DN)]; ok {
				entries[i].Groups = append(entries[i].Groups, key)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func (c *Conn) pullGroupSearch(ctx context.Context, entries []Entry) error {
	cfg := c.session.dir.cfg
	keyOf := membershipKey(cfg)
	users := make(map[string][]int, len(entries))
	for i, entry := range entries {
		key := keyOf(entry.memberValue)
		users[key] = append(users[key], i)
	}
	assign := func(group *goldap.Entry, members []string) error {
		return assignMembership(entries, users, NormalizeDN(group.DN), members, keyOf)
	}
	// Finish the paged search before issuing any range reads.
	var pending []*goldap.Entry
	if err := c.paged(ctx, cfg.GroupBase, paren(cfg.GroupFilter), []string{cfg.MemberAttr}, func(e *goldap.Entry) error {
		values, more, err := attributeRange(e, cfg.MemberAttr, 0)
		if err != nil {
			return err
		}
		if more {
			pending = append(pending, e)
			return nil
		}
		return assign(e, values)
	}); err != nil {
		return err
	}
	for _, group := range pending {
		members, err := c.attributeValues(ctx, group, cfg.MemberAttr)
		if err != nil {
			return err
		}
		if err := assign(group, members); err != nil {
			return err
		}
	}
	return nil
}

func membershipKey(cfg Config) func(string) string {
	if cfg.MemberValueAttr != "" {
		return func(value string) string { return value }
	}
	return NormalizeDN
}

func assignMembership(entries []Entry, users map[string][]int, group string, members []string, keyOf func(string) string) error {
	for _, member := range members {
		key := keyOf(member)
		if key == "" {
			return failure(ErrIncompleteMembership, ErrProviderResponse, nil)
		}
		for _, i := range users[key] {
			entries[i].Groups = append(entries[i].Groups, group)
		}
	}
	return nil
}

// attributeValues reads a normal multivalued attribute or an AD range.
func (c *Conn) attributeValues(ctx context.Context, entry *goldap.Entry, attr string) ([]string, error) {
	dn := entry.DN
	var out []string
	for {
		values, more, err := attributeRange(entry, attr, len(out))
		if err != nil {
			return nil, err
		}
		out = append(out, values...)
		if !more {
			return out, nil
		}
		next := attr + ";range=" + strconv.Itoa(len(out)) + "-*"
		res, err := c.search(ctx, dn, goldap.ScopeBaseObject, 1, "(objectClass=*)", []string{next}, nil)
		if err != nil {
			return nil, err
		}
		if len(res.Entries) != 1 || NormalizeDN(res.Entries[0].DN) != NormalizeDN(dn) {
			return nil, failure(ErrIncompleteMembership, ErrProviderResponse, nil)
		}
		entry = res.Entries[0]
	}
}

func attributeRange(e *goldap.Entry, attr string, offset int) ([]string, bool, error) {
	var ranged *goldap.EntryAttribute
	var bounds string
	prefix := strings.ToLower(attr) + ";range="
	for _, a := range e.Attributes {
		if suffix, ok := strings.CutPrefix(strings.ToLower(a.Name), prefix); ok {
			if ranged != nil {
				return nil, false, failure(ErrIncompleteMembership, ErrProviderResponse, nil)
			}
			ranged, bounds = a, suffix
		}
	}
	plain := e.GetEqualFoldAttributeValues(attr)
	if ranged == nil && offset == 0 {
		return plain, false, nil
	}
	if ranged != nil && len(plain) == 0 && len(ranged.Values) != 0 {
		if more, ok := checkMemberBounds(bounds, offset, len(ranged.Values)); ok {
			return ranged.Values, more, nil
		}
	}
	return nil, false, failure(ErrIncompleteMembership, ErrProviderResponse, nil)
}

func checkMemberBounds(bounds string, offset, count int) (bool, bool) {
	low, high, split := strings.Cut(bounds, "-")
	if !split || low != strconv.Itoa(offset) {
		return false, false
	}
	if high == "*" {
		return false, true
	}
	end, err := strconv.Atoi(high)
	return true, err == nil && end >= offset && end-offset == count-1
}

func (c *Conn) paged(ctx context.Context, base, filter string, attrs []string, onEntry func(*goldap.Entry) error) error {
	caps, err := c.directoryCapabilities(ctx)
	if err != nil {
		return err
	}
	var paging *goldap.ControlPaging
	var controls []goldap.Control
	if caps.paging && !c.session.dir.cfg.DisablePaging {
		paging = goldap.NewControlPaging(c.session.dir.cfg.PageSize)
		controls = []goldap.Control{paging}
	}
	seen := map[string]bool{}
	for {
		res, err := c.search(ctx, base, goldap.ScopeWholeSubtree, 0, filter, attrs, controls)
		if err != nil {
			return err
		}
		if visitErr := visitEntries(res.Entries, seen, onEntry); visitErr != nil {
			return visitErr
		}
		if paging == nil {
			return nil
		}
		cookie, err := pageCookie(res)
		if err != nil || len(cookie) == 0 {
			return err
		}
		paging.SetCookie(cookie)
	}
}

func visitEntries(entries []*goldap.Entry, seen map[string]bool, onEntry func(*goldap.Entry) error) error {
	for _, entry := range entries {
		key := NormalizeDN(entry.DN)
		if key == "" {
			return failure(ErrDirectoryResponse, ErrProviderResponse, nil)
		}
		if seen[key] {
			return failure(ErrDuplicateIdentity, ErrProviderResponse, nil)
		}
		seen[key] = true
		if err := onEntry(entry); err != nil {
			return err
		}
	}
	return nil
}

func pageCookie(res *goldap.SearchResult) ([]byte, error) {
	control, ok := goldap.FindControl(res.Controls, goldap.ControlTypePaging).(*goldap.ControlPaging)
	if !ok || len(control.Cookie) != 0 && len(res.Entries) == 0 {
		return nil, failure(ErrIncompletePaging, ErrProviderResponse, nil)
	}
	return slices.Clone(control.Cookie), nil
}

func (c *Conn) pullActive(ctx context.Context, cfg Config, filter string, entries []Entry) error {
	activeFilter := "(&" + filter + paren(cfg.ActiveFilter) + ")"
	known := make(map[string]int, len(entries))
	for i := range entries {
		known[NormalizeDN(entries[i].DN)] = i
		entries[i].Active = false
	}
	return c.paged(ctx, cfg.UserBase, activeFilter, []string{noAttributes}, func(e *goldap.Entry) error {
		i, ok := known[NormalizeDN(e.DN)]
		if !ok {
			return failure(ErrDirectoryChanged, ErrProviderResponse, nil)
		}
		entries[i].Active = true
		return nil
	})
}

func pullFilter(cfg Config, since string) (string, error) {
	filter := paren(cfg.UserFilter)
	if since != "" {
		if _, ok := parseChangeTime(since); !ok {
			return "", fmt.Errorf("%w: invalid incremental lower bound", ErrConfig)
		}
		filter = fmt.Sprintf("(&%s(%s>=%s))", filter, cfg.ChangeAttr, goldap.EscapeFilter(since))
	}
	return filter, nil
}

func (c *Conn) pullUsers(ctx context.Context, cfg Config, filter string, options PullOptions) (Pulled, error) {
	attrs := append(userAttrs(cfg, options.Groups), cfg.ChangeAttr)
	var out Pulled
	subjects := map[string]bool{}
	options.phase(PhaseUsers)
	err := c.paged(ctx, cfg.UserBase, filter, attrs, func(e *goldap.Entry) error {
		entry, err := userEntry(cfg, e, options.Groups)
		if err != nil {
			return err
		}
		if subjects[entry.Subject] {
			return failure(ErrDuplicateIdentity, ErrProviderResponse, nil)
		}
		subjects[entry.Subject] = true
		value := e.GetEqualFoldAttributeValue(cfg.ChangeAttr)
		if ChangeAfter(value, out.Cursor) {
			out.Cursor = value
		}
		out.Entries = append(out.Entries, entry)
		return nil
	})
	if err != nil {
		return Pulled{}, err
	}
	return out, nil
}

func (options PullOptions) phase(phase Phase) {
	if options.OnPhase != nil {
		options.OnPhase(phase)
	}
}

func (c *Conn) finishPull(ctx context.Context, cfg Config, options PullOptions, filter string, entries []Entry) error {
	if len(entries) == 0 {
		return nil
	}
	if cfg.ActiveFilter != "" {
		options.phase(PhaseActive)
		if err := c.pullActive(ctx, cfg, filter, entries); err != nil {
			return err
		}
	}
	if options.Groups {
		if cfg.Groups != GroupsMemberOf {
			options.phase(PhaseGroups)
		}
		if err := c.pullGroups(ctx, entries, options.NestedGroups); err != nil {
			return err
		}
	}
	return nil
}
