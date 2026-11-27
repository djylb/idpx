package ldap

import (
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"strings"
	"sync"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// pagingOID is the RFC 2696 paged results control.
const pagingOID = "1.2.840.113556.1.4.319"

// pagingOf reads the size and cookie of a paged results control.
func pagingOf(c *ber.Packet) (size int, cookie string, ok bool) {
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

// fakeEntry is a directory object. An empty password cannot bind.
type fakeEntry struct {
	DN       string
	Attrs    map[string][]string
	Password string
}

// fakeDirectory implements the LDAPv3 operations exercised by tests.
type fakeDirectory struct {
	// binds counts bind requests by DN (lower case).
	binds   map[string]int
	tls     *tls.Config
	entries []fakeEntry
	wg      sync.WaitGroup
	mu      sync.Mutex
	// pages counts the paged search requests answered.
	pages       int
	memberLimit int
	failPage    int
	reference   bool
}

func (s *fakeDirectory) pageCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pages
}

func newFakeDirectory(entries ...fakeEntry) *fakeDirectory {
	return &fakeDirectory{entries: entries, binds: make(map[string]int)}
}

func (s *fakeDirectory) set(entries ...fakeEntry) {
	s.mu.Lock()
	s.entries = entries
	s.mu.Unlock()
}

func (s *fakeDirectory) bindCount(dn string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.binds[strings.ToLower(dn)]
}

func (s *fakeDirectory) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	s.wg.Go(func() { s.conn(server) })
	return client, nil
}

func (s *fakeDirectory) conn(c net.Conn) {
	defer func(raw net.Conn) { _ = raw.Close() }(c)
	for {
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id := p.Children[0].Value
		req := p.Children[1]
		switch uint64(req.Tag) {
		case 0: // bind
			_, _ = c.Write(s.bind(id, req).Bytes())
		case 2: // unbind
			return
		case 3: // search
			var ctrls *ber.Packet
			if len(p.Children) > 2 && p.Children[2].ClassType == ber.ClassContext && p.Children[2].Tag == 0 {
				ctrls = p.Children[2]
			}
			for _, r := range s.search(id, req, ctrls) {
				_, _ = c.Write(r.Bytes())
			}
		case 23: // extended request
			if s.tls == nil || len(req.Children) != 1 || str(req.Children[0]) != "1.3.6.1.4.1.1466.20037" {
				_, _ = c.Write(result(id, 24, 2, "unsupported").Bytes())
				continue
			}
			if _, err := c.Write(result(id, 24, 0, "").Bytes()); err != nil {
				return
			}
			c = tls.Server(c, s.tls)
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

func (s *fakeDirectory) bind(id any, req *ber.Packet) *ber.Packet {
	if len(req.Children) < 3 {
		return result(id, 1, 2, "")
	}
	dn := str(req.Children[1])
	pw := req.Children[2].Data.String()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.binds[strings.ToLower(dn)]++
	for _, e := range s.entries {
		if strings.EqualFold(e.DN, dn) && e.Password != "" && e.Password == pw {
			return result(id, 1, 0, "")
		}
	}
	return result(id, 1, 49, "invalid credentials")
}

func str(p *ber.Packet) string {
	if v, ok := p.Value.(string); ok {
		return v
	}
	return p.Data.String()
}

func (s *fakeDirectory) search(id any, req, ctrls *ber.Packet) []*ber.Packet {
	if len(req.Children) < 8 {
		return []*ber.Packet{result(id, 5, 2, "")}
	}
	paged, pageSize, cookie := false, 0, ""
	if ctrls != nil {
		for _, c := range ctrls.Children {
			if n, ck, ok := pagingOf(c); ok {
				paged, pageSize, cookie = true, n, ck
			}
		}
	}
	s.mu.Lock()
	if paged {
		s.pages++
	}
	failing := paged && s.pages == s.failPage
	s.mu.Unlock()
	if failing {
		return []*ber.Packet{result(id, 5, 51, "busy")}
	}
	base := strings.ToLower(str(req.Children[0]))
	scope, _ := req.Children[1].Value.(int64)
	filter := req.Children[6]
	var out []*ber.Packet
	s.mu.Lock()
	entries := append([]fakeEntry(nil), s.entries...)
	memberLimit := s.memberLimit
	s.mu.Unlock()
	found := false
	for _, e := range entries {
		dn := strings.ToLower(e.DN)
		in := dn == base
		if scope != 0 {
			in = in || strings.HasSuffix(dn, ","+base)
		}
		if in {
			found = true
		}
		if !in || !match(e, filter) {
			continue
		}
		p := envelope(id)
		r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "entry")
		r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.DN, "dn"))
		attrs := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attrs")
		for k, vs := range e.Attrs {
			if memberLimit > 0 && strings.EqualFold(k, "member") {
				appendMemberRange(attrs, req.Children[7], k, vs, memberLimit)
			} else {
				appendAttr(attrs, k, vs)
			}
		}
		r.AppendChild(attrs)
		p.AppendChild(r)
		out = append(out, p)
	}
	code := int64(0)
	if !found && scope == 0 {
		code = 32 // noSuchObject
	}
	done := result(id, 5, code, "")
	if paged {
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
	}
	if s.reference {
		p := envelope(id)
		r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 19, nil, "SearchResultReference")
		r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString,
			"ldap://other.example.invalid/ou=people,dc=example", "uri"))
		p.AppendChild(r)
		out = append(out, p)
	}
	return append(out, done)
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

func appendMemberRange(attrs, requested *ber.Packet, key string, vs []string, limit int) {
	for _, a := range requested.Children {
		name := strings.ToLower(str(a))
		start := 0
		if name == "member" {
			if len(vs) <= limit {
				appendAttr(attrs, key, vs)
				return
			}
			appendAttr(attrs, key, nil)
		} else {
			bounds, ok := strings.CutPrefix(name, "member;range=")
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

func values(e fakeEntry, attr string) []string {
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

func has(e fakeEntry, attr, val string) bool {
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
func match(e fakeEntry, f *ber.Packet) bool {
	switch uint64(f.Tag) {
	case 0:
		for _, c := range f.Children {
			if !match(e, c) {
				return false
			}
		}
		return true
	case 1:
		for _, c := range f.Children {
			if match(e, c) {
				return true
			}
		}
		return false
	case 2:
		return len(f.Children) == 1 && !match(e, f.Children[0])
	case 3:
		if len(f.Children) != 2 {
			return false
		}
		return has(e, str(f.Children[0]), f.Children[1].Data.String())
	case 5, 6: // greaterOrEqual, lessOrEqual: compared as strings
		if len(f.Children) != 2 {
			return false
		}
		want := f.Children[1].Data.String()
		for _, v := range values(e, str(f.Children[0])) {
			if f.Tag == 5 && v >= want || f.Tag == 6 && v <= want {
				return true
			}
		}
		return false
	case 7:
		return strings.EqualFold(f.Data.String(), "objectClass") || len(values(e, f.Data.String())) > 0
	case 9: // extensible: rule ignored, compared as equality (memberOf chain)
		var attr, val string
		for _, c := range f.Children {
			switch uint64(c.Tag) {
			case 2:
				attr = c.Data.String()
			case 3:
				val = c.Data.String()
			}
		}
		return has(e, attr, val)
	}
	return false
}
