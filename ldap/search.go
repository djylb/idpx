package ldap

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	goldap "github.com/go-ldap/ldap/v3"
)

// Entry is one directory user. Group DNs use normalized, case-folded LDAP syntax.
type Entry struct {
	DN          string
	Subject     string
	Login       string
	Email       string
	DisplayName string
	Groups      []string

	raw           *goldap.Entry
	memberValue   string
	Active        bool
	GroupsPartial bool // Nested membership was checked only for supplied group DNs.
}

// FindLogin looks up one user by login. Call Complete on the same session
// for the active state and group memberships.
func (c *Conn) FindLogin(ctx context.Context, login string) (*Entry, error) {
	s, err := c.open(ctx)
	if err != nil {
		return nil, err
	}
	return c.find(ctx, s.dir.cfg.LoginAttr, goldap.EscapeFilter(login))
}

// FindSubject looks up one user by the configured identity attribute. For a
// binary subject attribute, use the hexadecimal value from Entry.Subject.
func (c *Conn) FindSubject(ctx context.Context, subject string) (*Entry, error) {
	s, err := c.open(ctx)
	if err != nil {
		return nil, err
	}
	cfg := s.dir.cfg
	value := goldap.EscapeFilter(subject)
	if cfg.BinaryID {
		raw, err := hex.DecodeString(subject)
		if err != nil || len(raw) == 0 {
			return nil, failure(ErrInvalidSubject, ErrConfig, nil)
		}
		var escaped strings.Builder
		for i := range raw {
			escaped.WriteByte('\\')
			escaped.WriteString(hex.EncodeToString(raw[i : i+1]))
		}
		value = escaped.String()
	}
	return c.find(ctx, cfg.IDAttr, value)
}

func (c *Conn) find(ctx context.Context, attr, escapedValue string) (*Entry, error) {
	cfg := c.session.dir.cfg
	filter := fmt.Sprintf("(&%s(%s=%s))", paren(cfg.UserFilter), attr, escapedValue)
	res, err := c.search(ctx, cfg.UserBase, goldap.ScopeWholeSubtree, uniqueMatchLimit, filter, userAttrs(cfg, true), nil)
	if res != nil && len(res.Entries) >= uniqueMatchLimit && (err == nil || errors.Is(err, ErrSearchLimit)) {
		return nil, failure(ErrAmbiguousUser, ErrCredentials, nil)
	}
	if err != nil {
		return nil, err
	}
	if res == nil || len(res.Entries) == 0 {
		return nil, failure(ErrUserNotFound, ErrCredentials, nil)
	}
	entry, err := userEntry(cfg, res.Entries[0], true)
	if err != nil {
		return nil, err
	}
	return &entry, nil
}

func userAttrs(cfg Config, groups bool) []string {
	attrs := []string{cfg.LoginAttr, cfg.IDAttr, cfg.EmailAttr, cfg.DisplayNameAttr, "cn"}
	if groups && cfg.Groups == GroupsMemberOf {
		attrs = append(attrs, memberOf)
	}
	if groups && cfg.Groups == GroupsSearch && cfg.MemberValueAttr != "" {
		attrs = append(attrs, cfg.MemberValueAttr)
	}
	return attrs
}

func userEntry(cfg Config, raw *goldap.Entry, groups bool) (Entry, error) {
	get := raw.GetEqualFoldAttributeValue
	values := raw.GetEqualFoldRawAttributeValues(cfg.IDAttr)
	login := get(cfg.LoginAttr)
	if len(values) != 1 || len(values[0]) == 0 || login == "" || parseDN(raw.DN) == nil {
		return Entry{}, failure(ErrMissingUserAttributes, ErrProviderResponse, nil)
	}
	subject := subjectOf(values[0], cfg.BinaryID)
	if subject == "" {
		return Entry{}, failure(ErrInvalidSubject, ErrProviderResponse, nil)
	}
	member, err := userMemberValue(cfg, raw, groups)
	if err != nil {
		return Entry{}, err
	}
	return Entry{
		DN: raw.DN, Subject: subject, Login: login, Email: get(cfg.EmailAttr),
		DisplayName: displayName(cfg, raw, login), Active: true, raw: raw, memberValue: member,
	}, nil
}

func displayName(cfg Config, entry *goldap.Entry, login string) string {
	if name := entry.GetEqualFoldAttributeValue(cfg.DisplayNameAttr); name != "" {
		return name
	}
	if name := entry.GetEqualFoldAttributeValue("cn"); name != "" {
		return name
	}
	return login
}

func userMemberValue(cfg Config, raw *goldap.Entry, groups bool) (string, error) {
	if !groups || cfg.Groups != GroupsSearch || cfg.MemberValueAttr == "" {
		return raw.DN, nil
	}
	values := raw.GetEqualFoldAttributeValues(cfg.MemberValueAttr)
	if len(values) != 1 || values[0] == "" {
		return "", failure(ErrMissingMemberAttribute, ErrProviderResponse, nil)
	}
	return values[0], nil
}

func parseDN(raw string) *goldap.DN {
	dn, err := goldap.ParseDN(raw)
	if err != nil || len(dn.RDNs) == 0 {
		return nil
	}
	return dn
}

// NormalizeDN returns a case-folded DN suitable for membership keys or
// the empty string if the value is empty or invalid.
func NormalizeDN(raw string) string {
	dn := parseDN(raw)
	if dn == nil {
		return ""
	}
	for _, rdn := range dn.RDNs {
		for _, attr := range rdn.Attributes {
			attr.Value = strings.Map(foldRune, attr.Value)
		}
	}
	return dn.String()
}

// Find the smallest rune in the simple-fold cycle, then use its lowercase
// representation to keep canonical keys readable.
func foldRune(r rune) rune {
	minimum := r
	for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
		minimum = min(minimum, next)
	}
	return unicode.ToLower(minimum)
}

func subjectOf(value []byte, binary bool) string {
	if binary {
		return hex.EncodeToString(value)
	}
	if !utf8.Valid(value) {
		return ""
	}
	for _, r := range string(value) {
		if !unicode.IsPrint(r) {
			return ""
		}
	}
	return string(value)
}

func (c *Conn) matches(ctx context.Context, dn, filter string) (bool, error) {
	if filter == "" {
		return true, nil
	}
	res, err := c.search(ctx, dn, goldap.ScopeBaseObject, 1, paren(filter), []string{noAttributes}, nil)
	if err != nil {
		return false, err
	}
	if len(res.Entries) == 1 && NormalizeDN(res.Entries[0].DN) != NormalizeDN(dn) {
		return false, failure(ErrDirectoryChanged, ErrProviderResponse, nil)
	}
	return len(res.Entries) == 1, nil
}

func nestedFilter(dn string) string {
	return "(memberOf:1.2.840.113556.1.4.1941:=" + goldap.EscapeFilter(dn) + ")"
}

const (
	noAttributes     = "1.1"
	memberOf         = "memberOf"
	uniqueMatchLimit = 2
)

// Complete reads the active state and memberships of a result from FindLogin
// or FindSubject on the same service session. The entry is only updated on
// success. In nested mode, a non-nil list restricts membership to those group
// DNs, while nil enumerates candidates under Config.GroupBase.
func (c *Conn) Complete(ctx context.Context, entry *Entry, nestedGroups []string) error {
	s, err := c.open(ctx)
	if err != nil {
		return err
	}
	if entry == nil || entry.raw == nil {
		return ErrConfig
	}
	cfg := s.dir.cfg
	active, err := c.matches(ctx, entry.DN, cfg.ActiveFilter)
	if err != nil {
		return err
	}
	var groups []string
	switch cfg.Groups {
	case GroupsMemberOf:
		groups, err = c.directMembership(ctx, entry.raw)
	case GroupsNested:
		groups, err = c.nestedMembership(ctx, entry.DN, nestedGroups)
	case GroupsSearch:
		groups, err = c.searchMembership(ctx, cfg, entry.memberValue)
	}
	if err != nil {
		return err
	}
	entry.Active, entry.Groups = active, groups
	entry.GroupsPartial = cfg.Groups == GroupsNested && nestedGroups != nil
	return nil
}

func (c *Conn) searchMembership(ctx context.Context, cfg Config, member string) ([]string, error) {
	filter := fmt.Sprintf("(&%s(%s=%s))", paren(cfg.GroupFilter), cfg.MemberAttr, goldap.EscapeFilter(member))
	attrs := []string{noAttributes}
	if cfg.MemberValueAttr != "" {
		attrs = []string{cfg.MemberAttr}
	}
	var groups []string
	var pending []*goldap.Entry
	if err := c.paged(ctx, cfg.GroupBase, filter, attrs, func(g *goldap.Entry) error {
		if cfg.MemberValueAttr == "" {
			groups = append(groups, NormalizeDN(g.DN))
		} else {
			pending = append(pending, g)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	for _, group := range pending {
		values, err := c.attributeValues(ctx, group, cfg.MemberAttr)
		if err != nil {
			return nil, err
		}
		if len(values) == 0 {
			return nil, failure(ErrIncompleteMembership, ErrProviderResponse, nil)
		}
		// Match explicit values exactly, just as bulk reads do, even when
		// the configured directory equality rule returns a broader set.
		if slices.Contains(values, member) {
			groups = append(groups, NormalizeDN(group.DN))
		}
	}
	return groups, nil
}

func (c *Conn) nestedMembership(ctx context.Context, dn string, candidates []string) ([]string, error) {
	if candidates == nil {
		var err error
		candidates, err = c.groupNames(ctx)
		if err != nil {
			return nil, err
		}
	}
	var groups []string
	for _, candidate := range candidates {
		key := NormalizeDN(candidate)
		if key == "" {
			return nil, failure(ErrInvalidGroupDN, ErrConfig, nil)
		}
		ok, err := c.matches(ctx, dn, nestedFilter(candidate))
		if err != nil {
			return nil, err
		}
		if ok {
			groups = append(groups, key)
		}
	}
	return groups, nil
}

func (c *Conn) directMembership(ctx context.Context, raw *goldap.Entry) ([]string, error) {
	values, err := c.attributeValues(ctx, raw, memberOf)
	if err != nil {
		return nil, err
	}
	var groups []string
	for _, value := range values {
		key := NormalizeDN(value)
		if key == "" {
			return nil, failure(ErrInvalidGroupDN, ErrProviderResponse, nil)
		}
		groups = append(groups, key)
	}
	return groups, nil
}
