package ldap

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	goldap "github.com/go-ldap/ldap/v3"
)

// Entry is one directory user. Group DNs use normalized, case-folded LDAP syntax.
type Entry struct {
	DN      string
	Subject string
	Login   string
	Email   string
	Active  bool
	Groups  []string
}

// FindLogin looks up a login using the configured login attribute.
// FindSubject and FindLogin return ok only for a unique match with a
// usable subject. In nested mode they test the supplied group DNs.
func (c *Conn) FindLogin(ctx context.Context, login string, groups []string) (*Entry, bool, error) {
	s, err := c.open(ctx)
	if err != nil {
		return nil, false, err
	}
	return c.find(ctx, s.dir.cfg.LoginAttr, goldap.EscapeFilter(login), groups)
}

// FindSubject looks up the configured subject attribute. For a binary
// subject attribute, use the hexadecimal value returned in Entry.Subject.
func (c *Conn) FindSubject(ctx context.Context, subject string, groups []string) (*Entry, bool, error) {
	s, err := c.open(ctx)
	if err != nil {
		return nil, false, err
	}
	cfg := s.dir.cfg
	value := goldap.EscapeFilter(subject)
	if cfg.BinaryID {
		raw := decodeBinarySubject(subject)
		if len(raw) == 0 {
			return nil, false, nil
		}
		filter := make([]byte, 0, escapedByteSize*len(raw))
		for i := range raw {
			filter = append(filter, '\\')
			filter = hex.AppendEncode(filter, raw[i:i+1])
		}
		value = string(filter)
	}
	return c.find(ctx, cfg.IDAttr, value, groups)
}

func (c *Conn) find(ctx context.Context, attr, escapedValue string, groups []string) (*Entry, bool, error) {
	cfg := c.session.dir.cfg
	filter := fmt.Sprintf("(&%s(%s=%s))", paren(cfg.UserFilter), attr, escapedValue)
	res, err := c.search(ctx, cfg.UserBase, goldap.ScopeWholeSubtree, uniqueMatchLimit, filter, userAttrs(cfg, true), nil)
	if err != nil {
		if errors.Is(err, goldap.ErrSizeLimitExceeded) || goldap.IsErrorWithCode(err, goldap.LDAPResultSizeLimitExceeded) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if len(res.Entries) != 1 {
		return nil, false, nil
	}
	e := res.Entries[0]
	entry := userEntry(cfg, e, true)
	if entry.Subject == "" {
		return nil, false, nil
	}
	if entry.Active, err = c.matches(ctx, e.DN, cfg.ActiveFilter); err != nil {
		return nil, false, err
	}
	if err := c.populateGroups(ctx, &entry, groups); err != nil {
		return nil, false, err
	}
	return &entry, true, nil
}

func userAttrs(cfg Config, groups bool) []string {
	attrs := []string{cfg.LoginAttr, cfg.IDAttr, cfg.EmailAttr}
	if groups && cfg.Groups == GroupsMemberOf {
		attrs = append(attrs, "memberOf")
	}
	return attrs
}

func userEntry(cfg Config, e *goldap.Entry, groups bool) Entry {
	entry := Entry{
		DN:      e.DN,
		Subject: subjectOf(e.GetEqualFoldRawAttributeValue(cfg.IDAttr), cfg.BinaryID),
		Login:   e.GetEqualFoldAttributeValue(cfg.LoginAttr),
		Email:   e.GetEqualFoldAttributeValue(cfg.EmailAttr),
		Active:  true,
	}
	if groups && cfg.Groups == GroupsMemberOf {
		for _, g := range e.GetEqualFoldAttributeValues("memberOf") {
			entry.Groups = appendGroup(entry.Groups, g)
		}
	}
	return entry
}

func appendGroup(groups []string, dn string) []string {
	if key := dnKey(dn); key != "" {
		return append(groups, key)
	}
	return groups
}

// Normalize the parsed DN before using it as a membership key. Folding
// values before serialization also makes multi-valued RDN ordering stable.
func dnKey(raw string) string {
	dn, err := goldap.ParseDN(raw)
	if err != nil {
		return ""
	}
	for _, rdn := range dn.RDNs {
		for _, attr := range rdn.Attributes {
			attr.Value = strings.Map(func(r rune) rune {
				for next := unicode.SimpleFold(r); next > r; next = unicode.SimpleFold(r) {
					r = next
				}
				return unicode.ToLower(unicode.SimpleFold(r))
			}, attr.Value)
		}
	}
	return dn.String()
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
	if goldap.IsErrorWithCode(err, goldap.LDAPResultNoSuchObject) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return len(res.Entries) == 1, nil
}

func nestedFilter(dn string) string {
	return "(memberOf:1.2.840.113556.1.4.1941:=" + goldap.EscapeFilter(dn) + ")"
}

const (
	noAttributes = "1.1"
)

func (c *Conn) populateGroups(ctx context.Context, entry *Entry, groups []string) error {
	cfg := c.session.dir.cfg
	switch cfg.Groups {
	case GroupsMemberOf:
		// userEntry already read memberOf.
	case GroupsNested:
		for _, dn := range groups {
			key := dnKey(dn)
			if key == "" {
				continue
			}
			ok, matchErr := c.matches(ctx, entry.DN, nestedFilter(dn))
			if matchErr != nil {
				return matchErr
			}
			if ok {
				entry.Groups = append(entry.Groups, key)
			}
		}
	case GroupsSearch:
		filter := fmt.Sprintf("(&%s(member=%s))", paren(cfg.GroupFilter), goldap.EscapeFilter(entry.DN))
		err := c.paged(ctx, cfg.GroupBase, filter, []string{noAttributes}, func(g *goldap.Entry) {
			entry.Groups = appendGroup(entry.Groups, g.DN)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

const (
	escapedByteSize  = 3 // Backslash followed by two hex digits.
	uniqueMatchLimit = 2 // A second result is enough to rule out uniqueness.
)

func decodeBinarySubject(subject string) []byte {
	raw, err := hex.DecodeString(subject)
	if err != nil {
		return nil
	}
	return raw
}
