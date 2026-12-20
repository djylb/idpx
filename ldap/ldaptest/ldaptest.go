// Package ldaptest is an in-process LDAP directory double for tests of
// LDAP clients: an LDAPv3 server answering simple bind, search (base and
// one-level and subtree scope; and, or, not, equality, ordering, present and
// extensible-match filters; the RFC 2696 paged results control; optional
// AD member ranges and search result references), StartTLS and unbind.
// It serves any net.Listener or net.Conn, or hands out in-memory
// connections through Dial. Equality and DN comparisons ignore case, as
// directory strings do; ordering filters compare bytewise. Entries and
// their attribute maps belong to the server once passed to New or Set: replace
// them with Set instead of modifying them. It is a test double, not a
// conformant server.
package ldaptest

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
)

// pagingOID is the RFC 2696 paged results control.
const pagingOID = "1.2.840.113556.1.4.319"

// pagingOf reads the size and cookie of a paged results control.
func pagingOf(c *ber.Packet) (int, string, bool) {
	if len(c.Children) < 2 || str(c.Children[0]) != pagingOID {
		return 0, "", false
	}
	v := c.Children[len(c.Children)-1]
	inner, err := ber.DecodePacketErr(v.Data.Bytes())
	if err != nil || len(inner.Children) != 2 {
		return 0, "", false
	}
	n, _ := inner.Children[0].Value.(int64)
	return int(n), inner.Children[1].Data.String(), true
}

// pagingControl encodes the response control with cookie ("" = done).
func pagingControl(cookie string) *ber.Packet {
	c := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "control")
	c.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, pagingOID, "type"))
	inner := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "paging")
	inner.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, "size"))
	inner.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, cookie, "cookie"))
	val := ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(inner.Bytes()), "value")
	c.AppendChild(val)
	return c
}

// Entry is one directory object. An empty Password cannot bind.
type Entry struct {
	Attrs    map[string][]string
	DN       string
	Password string
}

// Server is an in-memory directory. Configure responses before serving requests
// or use its synchronized setters while it is serving.
type Server struct {
	// binds counts bind requests by DN (lower case).
	binds              map[string]int
	tls                *tls.Config
	rootDSE            map[string][]string
	references         []string
	entries            []Entry
	wg                 sync.WaitGroup
	pages              int
	domainScoped       int
	memberLimit        int
	searchLimit        int
	failPage           int
	mu                 sync.Mutex
	honorDomainScope   bool
	omitPagingResponse bool
	fail               bool
}

// New makes a server holding entries.
func New(entries ...Entry) *Server {
	return &Server{entries: entries, binds: make(map[string]int), rootDSE: map[string][]string{"supportedControl": {pagingOID}}}
}

// Set replaces the entries.
func (s *Server) Set(entries ...Entry) {
	s.mu.Lock()
	s.entries = entries
	s.mu.Unlock()
}

// Pages returns the number of paged search requests answered.
func (s *Server) Pages() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pages
}

// Binds returns the number of bind requests for dn.
func (s *Server) Binds(dn string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.binds[strings.ToLower(dn)]
}

// SetMemberRange enables AD-style member range responses with a maximum
// of size values per response. Zero disables range responses.
func (s *Server) SetMemberRange(size int) {
	s.mu.Lock()
	s.memberLimit = size
	s.mu.Unlock()
}

// SetSearchLimit truncates unpaged subtree searches and returns sizeLimitExceeded.
func (s *Server) SetSearchLimit(size int) {
	s.mu.Lock()
	s.searchLimit = size
	s.mu.Unlock()
}

// OmitPagingResponse simulates a server that advertises paging but returns
// a truncated result without the requested response control.
func (s *Server) OmitPagingResponse(on bool) {
	s.mu.Lock()
	s.omitPagingResponse = on
	s.mu.Unlock()
}

// FailSearch makes every later search answer busy (on) or work again.
func (s *Server) FailSearch(on bool) {
	s.mu.Lock()
	s.fail = on
	s.mu.Unlock()
}

// FailPage makes the nth paged search request answer busy, counted over
// the life of the server. Zero disables it.
func (s *Server) FailPage(n int) {
	s.mu.Lock()
	s.failPage = n
	s.mu.Unlock()
}

// SetStartTLS makes the server accept StartTLS and upgrade the connection
// with cfg. Nil refuses StartTLS.
func (s *Server) SetStartTLS(cfg *tls.Config) {
	s.mu.Lock()
	s.tls = cfg
	s.mu.Unlock()
}

// SetReference appends a search continuation to every subtree search.
func (s *Server) SetReference(uri string) {
	if uri == "" {
		s.SetReferences()
		return
	}
	s.SetReferences(uri)
}

// SetReferences sets the continuation URIs returned by subtree searches.
func (s *Server) SetReferences(uris ...string) {
	s.mu.Lock()
	s.references = append([]string(nil), uris...)
	s.mu.Unlock()
}

// SetRootDSE supplies Root DSE attributes, including supportedControl.
func (s *Server) SetRootDSE(attrs map[string][]string, honorDomainScope bool) {
	s.mu.Lock()
	s.rootDSE, s.honorDomainScope = attrs, honorDomainScope
	s.mu.Unlock()
}

// DomainScoped returns the number of searches with the Domain Scope control.
func (s *Server) DomainScoped() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.domainScoped
}

// Serve accepts connections on l until Accept fails.
func (s *Server) Serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		s.wg.Go(func() { s.ServeConn(c) })
	}
}

// ServeConn serves one connection until the client unbinds or the
// connection fails, then closes it. Pass a tls.Server conn to serve LDAPS.
func (s *Server) ServeConn(c net.Conn) { s.conn(c) }

// Wait waits for the connections started by Serve, Dial and DialTLS to end.
// Call it only after the last of those.
func (s *Server) Wait() { s.wg.Wait() }

// Dial returns the client end of an in-memory connection served by s. Its
// signature fits a dialer hook; the network and address are ignored.
func (s *Server) Dial(ctx context.Context, _, _ string) (net.Conn, error) {
	return s.dial(ctx, nil)
}

// DialTLS is like Dial but the server end speaks TLS from the first byte
// with cfg, as LDAPS does.
func (s *Server) DialTLS(ctx context.Context, cfg *tls.Config) (net.Conn, error) {
	return s.dial(ctx, cfg)
}

func (s *Server) dial(ctx context.Context, cfg *tls.Config) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("dial LDAP fixture: %w", err)
	}
	client, server := net.Pipe()
	s.wg.Go(func() {
		if cfg != nil {
			s.ServeConn(tls.Server(server, cfg))
			return
		}
		s.ServeConn(server)
	})
	return client, nil
}

func (s *Server) conn(c net.Conn) {
	defer func(raw net.Conn) { _ = raw.Close() }(c)
	for {
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id := p.Children[0].Value
		req := p.Children[1]
		switch uint64(req.Tag) {
		case goldap.ApplicationBindRequest:
			_, _ = c.Write(s.bind(id, req).Bytes())
		case goldap.ApplicationUnbindRequest:
			return
		case goldap.ApplicationSearchRequest:
			s.writeSearch(c, p, id, req)
		case goldap.ApplicationExtendedRequest:
			upgraded, ok := s.startTLS(c, id, req)
			if !ok {
				return
			}
			c = upgraded
		default:
			return
		}
	}
}

func envelope(id any) *ber.Packet {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "message")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
	return p
}

func result(id any, tag ber.Tag, code int64, diag string) *ber.Packet {
	p := envelope(id)
	r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "result")
	r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "code"))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "dn"))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, diag, "diag"))
	p.AppendChild(r)
	return p
}

func (s *Server) bind(id any, req *ber.Packet) *ber.Packet {
	if len(req.Children) < bindFieldCount {
		return result(id, goldap.ApplicationBindResponse, goldap.LDAPResultProtocolError, "")
	}
	dn := str(req.Children[1])
	pw := req.Children[2].Data.String()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.binds[strings.ToLower(dn)]++
	for _, e := range s.entries {
		if strings.EqualFold(e.DN, dn) && e.Password != "" && e.Password == pw {
			return result(id, goldap.ApplicationBindResponse, goldap.LDAPResultSuccess, "")
		}
	}
	return result(id, goldap.ApplicationBindResponse, goldap.LDAPResultInvalidCredentials, "invalid credentials")
}

func str(p *ber.Packet) string {
	if v, ok := p.Value.(string); ok {
		return v
	}
	return p.Data.String()
}

func (s *Server) search(id any, req, ctrls *ber.Packet) []*ber.Packet {
	if len(req.Children) < searchFieldCount {
		return []*ber.Packet{result(id, goldap.ApplicationSearchResultDone, goldap.LDAPResultProtocolError, "")}
	}
	paged, pageSize, cookie := searchPaging(ctrls)
	if s.searchFails(paged) {
		return []*ber.Packet{result(id, goldap.ApplicationSearchResultDone, goldap.LDAPResultBusy, "busy")}
	}
	base := strings.ToLower(str(req.Children[0]))
	scope, _ := req.Children[1].Value.(int64)
	filter := req.Children[6]
	out, found, references := s.matchingEntries(id, req, base, scope, filter, ctrls)
	code := int64(goldap.LDAPResultSuccess)
	if !found && scope == goldap.ScopeBaseObject {
		code = goldap.LDAPResultNoSuchObject
	}
	out, done := s.searchResult(id, out, code, scope, paged, pageSize, cookie)
	for _, reference := range references {
		p := envelope(id)
		r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, goldap.ApplicationSearchResultReference, nil, "SearchResultReference")
		r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString,
			reference, "uri"))
		p.AppendChild(r)
		out = append(out, p)
	}
	return append(out, done)
}

func (s *Server) searchResult(id any, out []*ber.Packet, code, scope int64, paged bool, pageSize int, cookie string) ([]*ber.Packet, *ber.Packet) {
	s.mu.Lock()
	searchLimit, omitPaging := s.searchLimit, s.omitPagingResponse
	s.mu.Unlock()
	if !paged && scope == goldap.ScopeWholeSubtree && searchLimit > 0 && len(out) > searchLimit {
		out, code = out[:searchLimit], goldap.LDAPResultSizeLimitExceeded
	}
	done := result(id, goldap.ApplicationSearchResultDone, code, "")
	switch {
	case paged && omitPaging:
		out = out[:min(pageSize, len(out))]
	case paged:
		out = applyPaging(done, out, pageSize, cookie)
	}
	return out, done
}

func appendAttr(attrs *ber.Packet, key string, vs []string) {
	a := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attr")
	a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, key, "type"))
	set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "vals")
	for _, v := range vs {
		set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "val"))
	}
	a.AppendChild(set)
	attrs.AppendChild(a)
}

// appendMemberRange answers like Active Directory: only a request naming
// the attribute or attribute;range=N-* returns the attribute, in ranges of limit.
func appendMemberRange(attrs, requested *ber.Packet, key string, vs []string, limit int) {
	for _, a := range requested.Children {
		name := strings.ToLower(str(a))
		attr := strings.ToLower(key)
		start := 0
		if name == attr {
			if len(vs) <= limit {
				appendAttr(attrs, key, vs)
				return
			}
			appendAttr(attrs, key, nil)
		} else {
			bounds, ok := strings.CutPrefix(name, attr+";range=")
			if !ok {
				continue
			}
			low, ok := strings.CutSuffix(bounds, "-*")
			off, err := strconv.Atoi(low)
			if !ok || err != nil || off < 0 || off >= len(vs) {
				continue
			}
			start = off
		}
		end := start + min(limit, len(vs)-start)
		high := "*"
		if end < len(vs) {
			high = strconv.Itoa(end - 1)
		}
		appendAttr(attrs, key+";range="+strconv.Itoa(start)+"-"+high, vs[start:end])
		return
	}
}

func values(e Entry, attr string) []string {
	for k, vs := range e.Attrs {
		if strings.EqualFold(k, attr) {
			return vs
		}
	}
	if strings.EqualFold(attr, "distinguishedName") {
		return []string{e.DN}
	}
	return nil
}

func has(e Entry, attr, val string) bool {
	if strings.EqualFold(attr, "objectClass") && val == "*" {
		return true
	}
	for _, v := range values(e, attr) {
		if strings.EqualFold(v, val) {
			return true
		}
	}
	return false
}

// match evaluates an RFC 4511 filter.
func match(e Entry, f *ber.Packet) bool {
	switch uint64(f.Tag) {
	case goldap.FilterAnd:
		return !slices.ContainsFunc(f.Children, func(c *ber.Packet) bool { return !match(e, c) })
	case goldap.FilterOr:
		return slices.ContainsFunc(f.Children, func(c *ber.Packet) bool { return match(e, c) })
	case goldap.FilterNot:
		return len(f.Children) == 1 && !match(e, f.Children[0])
	case goldap.FilterEqualityMatch:
		return matchEquality(e, f)
	case goldap.FilterGreaterOrEqual, goldap.FilterLessOrEqual: // greaterOrEqual, lessOrEqual: compared as strings
		return matchOrdered(e, f)

	case goldap.FilterPresent:
		return strings.EqualFold(f.Data.String(), "objectClass") || len(values(e, f.Data.String())) > 0
	case goldap.FilterExtensibleMatch: // extensible: rule ignored, compared as equality (memberOf chain)
		return matchExtensible(e, f)
	}
	return false
}

const (
	bindFieldCount        = 3
	searchFieldCount      = 8
	assertionFieldCount   = 2
	matchingRuleAttribute = 2
	matchingRuleValue     = 3
)

func (s *Server) writeSearch(c net.Conn, packet *ber.Packet, id any, req *ber.Packet) {
	var ctrls *ber.Packet
	if len(packet.Children) > 2 && packet.Children[2].ClassType == ber.ClassContext && packet.Children[2].Tag == 0 {
		ctrls = packet.Children[2]
	}
	for _, r := range s.search(id, req, ctrls) {
		_, _ = c.Write(r.Bytes())
	}
}

func (s *Server) startTLS(c net.Conn, id any, req *ber.Packet) (net.Conn, bool) {
	s.mu.Lock()
	cfg := s.tls
	s.mu.Unlock()
	if cfg == nil || len(req.Children) != 1 || str(req.Children[0]) != "1.3.6.1.4.1.1466.20037" {
		_, _ = c.Write(result(id, goldap.ApplicationExtendedResponse, goldap.LDAPResultProtocolError, "unsupported").Bytes())
		return c, true
	}
	if _, err := c.Write(result(id, goldap.ApplicationExtendedResponse, goldap.LDAPResultSuccess, "").Bytes()); err != nil {
		return c, false
	}
	return tls.Server(c, cfg), true
}

func searchPaging(ctrls *ber.Packet) (bool, int, string) {
	paged, pageSize, cookie := false, 0, ""
	if ctrls != nil {
		for _, c := range ctrls.Children {
			if n, ck, ok := pagingOf(c); ok {
				paged, pageSize, cookie = true, n, ck
			}
		}
	}
	return paged, pageSize, cookie
}

func inScope(rawDN, base string, scope int64) bool {
	dn := strings.ToLower(rawDN)
	in := dn == base && scope != goldap.ScopeSingleLevel
	if rest, below := strings.CutSuffix(dn, ","+base); below {
		switch scope {
		case goldap.ScopeSingleLevel:
			in = !strings.Contains(rest, ",") // in is false here: the base itself is not in a one-level scope
		case goldap.ScopeWholeSubtree:
			in = true
		}
	}
	return in
}

func searchEntry(id any, e Entry, requested *ber.Packet, memberLimit int) *ber.Packet {
	p := envelope(id)
	r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, goldap.ApplicationSearchResultEntry, nil, "entry")
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.DN, "dn"))
	attrs := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attrs")
	for k, vs := range e.Attrs {
		if memberLimit > 0 && (strings.EqualFold(k, "member") || strings.EqualFold(k, "memberOf")) {
			appendMemberRange(attrs, requested, k, vs, memberLimit)
		} else {
			appendAttr(attrs, k, vs)
		}
	}
	r.AppendChild(attrs)
	p.AppendChild(r)
	return p
}

func applyPaging(done *ber.Packet, out []*ber.Packet, pageSize int, cookie string) []*ber.Packet {
	off, _ := strconv.Atoi(cookie)
	size := pageSize
	if size <= 0 {
		size = len(out)
	}
	all := len(out)
	off = min(off, all)
	end := min(off+size, all)
	out = out[off:end]
	next := ""
	if end < all {
		next = strconv.Itoa(end)
	}
	cs := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
	cs.AppendChild(pagingControl(next))
	done.AppendChild(cs)
	return out
}

func matchOrdered(e Entry, f *ber.Packet) bool {
	if len(f.Children) != assertionFieldCount {
		return false
	}
	want := f.Children[1].Data.String()
	for _, v := range values(e, str(f.Children[0])) {
		if f.Tag == goldap.FilterGreaterOrEqual && v >= want || f.Tag == goldap.FilterLessOrEqual && v <= want {
			return true
		}
	}
	return false
}

func (s *Server) searchFails(paged bool) bool {
	s.mu.Lock()
	failing := s.fail
	if paged {
		s.pages++
	}
	failing = failing || paged && s.pages == s.failPage
	s.mu.Unlock()
	return failing
}

func (s *Server) matchingEntries(id any, req *ber.Packet, base string, scope int64, filter, ctrls *ber.Packet) ([]*ber.Packet, bool, []string) {
	var out []*ber.Packet
	s.mu.Lock()
	entries := append([]Entry(nil), s.entries...)
	memberLimit, root := s.memberLimit, s.rootDSE
	var references []string
	if scope == goldap.ScopeWholeSubtree {
		if hasControl(ctrls, "1.2.840.113556.1.4.1339") {
			s.domainScoped++
			if !s.honorDomainScope {
				references = s.references
			}
		} else {
			references = s.references
		}
	}
	s.mu.Unlock()
	if base == "" && scope == goldap.ScopeBaseObject {
		return []*ber.Packet{searchEntry(id, Entry{Attrs: root}, req.Children[7], 0)}, true, nil
	}
	found := false
	for _, e := range entries {
		in := inScope(e.DN, base, scope)
		if in {
			found = true
		}
		if !in || !match(e, filter) {
			continue
		}
		out = append(out, searchEntry(id, e, req.Children[7], memberLimit))
	}
	return out, found, references
}

func matchExtensible(e Entry, f *ber.Packet) bool {
	var attr, val string
	for _, c := range f.Children {
		switch uint64(c.Tag) {
		case matchingRuleAttribute:
			attr = c.Data.String()
		case matchingRuleValue:
			val = c.Data.String()
		}
	}
	return has(e, attr, val)
}

func matchEquality(e Entry, f *ber.Packet) bool {
	if len(f.Children) != assertionFieldCount {
		return false
	}
	return has(e, str(f.Children[0]), f.Children[1].Data.String())
}

func hasControl(ctrls *ber.Packet, oid string) bool {
	if ctrls != nil {
		for _, c := range ctrls.Children {
			if len(c.Children) > 0 && str(c.Children[0]) == oid {
				return true
			}
		}
	}
	return false
}
