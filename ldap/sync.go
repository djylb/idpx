package ldap

import (
	"context"
	"errors"
	"fmt"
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
	Since   string      // Empty reads all users.
	Groups  bool        // Read group membership in the configured mode.
	OnPhase func(Phase) // Called synchronously before each phase that runs.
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
	pullGroups := options.Groups && cfg.Groups != GroupsMemberOf
	if pullGroups && cfg.GroupBase == "" {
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
	if len(out.Entries) == 0 {
		return out, nil
	}
	if err := c.finishPull(ctx, cfg, options, filter, out.Entries, pullGroups); err != nil {
		return Pulled{}, err
	}
	return out, nil
}

func (c *Conn) pullGroups(ctx context.Context, entries []Entry) error {
	cfg := c.session.dir.cfg
	byDN := make(map[string][]int, len(entries))
	for i, entry := range entries {
		if key := dnKey(entry.DN); key != "" {
			byDN[key] = append(byDN[key], i)
		}
	}
	var groups []string
	if err := c.paged(ctx, cfg.GroupBase, paren(cfg.GroupFilter), []string{noAttributes}, func(e *goldap.Entry) {
		groups = append(groups, e.DN)
	}); err != nil {
		return err
	}
	for _, dn := range groups {
		key := dnKey(dn)
		if key == "" {
			continue
		}
		members, err := c.members(ctx, dn)
		if err != nil {
			return err
		}
		for _, member := range members {
			for _, i := range byDN[dnKey(member)] {
				entries[i].Groups = append(entries[i].Groups, key)
			}
		}
	}
	return nil
}

// members reads the member DNs of a group.
func (c *Conn) members(ctx context.Context, dn string) ([]string, error) {
	cfg := c.session.dir.cfg
	var out []string
	if cfg.Groups == GroupsNested {
		return c.nestedMembers(ctx, cfg, dn)
	}
	// Active Directory can return a range when asked for member.
	attr := "member"
	for {
		res, err := c.search(ctx, dn, goldap.ScopeBaseObject, 1, paren(cfg.GroupFilter), []string{attr}, nil)
		if len(out) == 0 && missingGroup(res, err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if len(res.Entries) != 1 {
			return nil, fmt.Errorf("%w: %w", ErrProviderResponse, errMemberRange)
		}
		values, more, err := memberRange(res.Entries[0], len(out))
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrProviderResponse, err)
		}
		out = append(out, values...)
		if !more {
			return out, nil
		}
		attr = "member;range=" + strconv.Itoa(len(out)) + "-*"
	}
}

var errMemberRange = errors.New("ldap: invalid member range")

func memberRange(e *goldap.Entry, offset int) ([]string, bool, error) {
	var ranged *goldap.EntryAttribute
	var bounds string
	for _, a := range e.Attributes {
		if suffix, ok := strings.CutPrefix(strings.ToLower(a.Name), "member;range="); ok {
			if ranged != nil {
				return nil, false, errMemberRange
			}
			ranged, bounds = a, suffix
		}
	}
	plain := e.GetEqualFoldAttributeValues("member")
	if ranged == nil && offset == 0 {
		return plain, false, nil
	}
	if ranged == nil || len(plain) != 0 || len(ranged.Values) == 0 {
		return nil, false, errMemberRange
	}
	more, err := checkMemberBounds(bounds, offset, len(ranged.Values))
	if err != nil {
		return nil, false, err
	}
	return ranged.Values, more, nil
}

func checkMemberBounds(bounds string, offset, count int) (bool, error) {
	low, high, ok := strings.Cut(bounds, "-")
	start, err := strconv.Atoi(low)
	if !ok || err != nil || start != offset {
		return false, errMemberRange
	}
	if high == "*" {
		return false, nil
	}
	end, err := strconv.Atoi(high)
	if err != nil || end < start || end-start != count-1 {
		return false, errMemberRange
	}
	return true, nil
}

func (c *Conn) paged(ctx context.Context, base, filter string, attrs []string, onEntry func(*goldap.Entry)) error {
	paging := goldap.NewControlPaging(c.session.dir.cfg.PageSize)
	for {
		res, err := c.search(ctx, base, goldap.ScopeWholeSubtree, 0, filter, attrs, []goldap.Control{paging})
		if err != nil {
			return err
		}
		for _, e := range res.Entries {
			onEntry(e)
		}
		control, ok := goldap.FindControl(res.Controls, goldap.ControlTypePaging).(*goldap.ControlPaging)
		if !ok || len(control.Cookie) == 0 {
			return nil
		}
		paging.SetCookie(control.Cookie)
	}
}

func (c *Conn) pullActive(ctx context.Context, cfg Config, filter string, entries []Entry) error {
	activeFilter := "(&" + filter + paren(cfg.ActiveFilter) + ")"
	active := map[string]bool{}
	if err := c.paged(ctx, cfg.UserBase, activeFilter, []string{noAttributes}, func(e *goldap.Entry) {
		if key := dnKey(e.DN); key != "" {
			active[key] = true
		}
	}); err != nil {
		return err
	}
	for i := range entries {
		entries[i].Active = active[dnKey(entries[i].DN)]
	}
	return nil
}

func (c *Conn) nestedMembers(ctx context.Context, cfg Config, dn string) ([]string, error) {
	var out []string
	filter := "(&" + paren(cfg.UserFilter) + nestedFilter(dn) + ")"
	err := c.paged(ctx, cfg.UserBase, filter, []string{noAttributes}, func(e *goldap.Entry) {
		out = append(out, e.DN)
	})
	return out, err
}

func missingGroup(res *goldap.SearchResult, err error) bool {
	return goldap.IsErrorWithCode(err, goldap.LDAPResultNoSuchObject) || (err == nil && len(res.Entries) == 0)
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
	var latest time.Time
	options.phase(PhaseUsers)
	err := c.paged(ctx, cfg.UserBase, filter, attrs, func(e *goldap.Entry) {
		entry := userEntry(cfg, e, options.Groups)
		if entry.Subject == "" {
			return
		}
		value := e.GetEqualFoldAttributeValue(cfg.ChangeAttr)
		if stamp, ok := parseChangeTime(value); ok && (out.Cursor == "" || stamp.After(latest)) {
			latest, out.Cursor = stamp, value
		}
		out.Entries = append(out.Entries, entry)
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

func (c *Conn) finishPull(ctx context.Context, cfg Config, options PullOptions, filter string, entries []Entry, pullGroups bool) error {
	if cfg.ActiveFilter != "" {
		options.phase(PhaseActive)
		if err := c.pullActive(ctx, cfg, filter, entries); err != nil {
			return err
		}
	}
	if pullGroups {
		options.phase(PhaseGroups)
		if err := c.pullGroups(ctx, entries); err != nil {
			return err
		}
	}
	return nil
}
