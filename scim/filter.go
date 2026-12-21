package scim

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A filter (RFC 7644 §3.4.2.2) is parsed into a tree of nodes and
// evaluated against a resource view: attribute name (lowered, without
// the schema URN) to its values. A value is a string, an exact string
// (compared case-sensitively), a bool, a time.Time or, for a complex
// attribute, an elem (sub-attribute name, lowered, to its value).

// exact is a string attribute compared case-sensitively (caseExact).
type exact string

// elem is one value of a complex attribute.
type elem map[string]any

// view returns the values of a top-level attribute; none for an
// attribute that is unknown or unassigned.
type view func(attr string) []any

// node is a filter expression.
type node interface {
	match(v view) bool
}

// filter holds a parsed expression. Its zero value represents an absent filter.
type filter struct{ node }

func (f filter) empty() bool { return f.node == nil }

type andNode struct{ l, r filter }
type orNode struct{ l, r filter }
type notNode struct{ x filter }

// cmpNode is attr[.sub] op value; op "pr" has no value.
type cmpNode struct {
	val       any // string, bool, float64 or nullValue
	attr, sub string
	op        string
}

// valueNode is attr[filter]: some value of the complex attribute attr
// matches the inner filter (whose attributes are sub-attributes).
type valueNode struct {
	f    filter
	attr string
}

func (n andNode) match(v view) bool { return n.l.match(v) && n.r.match(v) }
func (n orNode) match(v view) bool  { return n.l.match(v) || n.r.match(v) }
func (n notNode) match(v view) bool { return !n.x.match(v) }

func (n *cmpNode) match(v view) bool {
	vals := v(n.attr)
	if n.sub != "" {
		vals = subValues(vals, n.sub)
	}
	if n.op == "pr" {
		return slices.ContainsFunc(vals, present)
	}
	if _, null := n.val.(nullValue); null { // eq null: unassigned; ne null: assigned
		pr := (&cmpNode{attr: n.attr, sub: n.sub, op: "pr"}).match(v)
		return n.op == "eq" && !pr || n.op == "ne" && pr
	}
	// An unassigned attribute equals no value.
	return (n.op == "ne" && len(vals) == 0) || slices.ContainsFunc(vals, func(x any) bool {
		return compare(x, n.op, n.val)
	})
}

func (n *valueNode) match(v view) bool {
	for _, x := range v(n.attr) {
		e, ok := x.(elem)
		if ok && n.f.match(e.view) {
			return true
		}
	}
	return false
}

// view is the attributes of a complex value, for a value filter.
func (e elem) view(attr string) []any {
	if x, ok := e[attr]; ok {
		return []any{x}
	}
	return nil
}

func subValues(vals []any, sub string) []any {
	var out []any
	for _, x := range vals {
		if e, ok := x.(elem); ok {
			if y, ok := e[sub]; ok {
				out = append(out, y)
			}
		}
	}
	return out
}

func present(x any) bool {
	switch x := x.(type) {
	case string:
		return x != ""
	case exact:
		return x != ""
	case time.Time:
		return !x.IsZero()
	case elem:
		return len(x) > 0
	case nil:
		return false
	}
	return true
}

// compare evaluates x op want; values of other types never match.
func compare(x any, op string, want any) bool {
	switch x := x.(type) {
	case bool:
		w, ok := want.(bool)
		if !ok {
			return false
		}
		switch op {
		case "eq":
			return x == w
		case "ne":
			return x != w
		}
		return false // booleans have no order (§3.4.2.2)
	case string:
		w, ok := want.(string)
		return ok && compareString(strings.ToLower(x), op, strings.ToLower(w))
	case exact:
		w, ok := want.(string)
		return ok && compareString(string(x), op, w)
	case time.Time:
		return compareTime(x, op, want)
	}
	return false
}

func compareString(x, op, w string) bool {
	switch op {
	case "co":
		return strings.Contains(x, w)
	case "sw":
		return strings.HasPrefix(x, w)
	case "ew":
		return strings.HasSuffix(x, w)
	}
	return order(strings.Compare(x, w), op)
}

func order(c int, op string) bool {
	switch op {
	case "eq":
		return c == 0
	case "ne":
		return c != 0
	case "gt":
		return c > 0
	case "ge":
		return c >= 0
	case "lt":
		return c < 0
	case "le":
		return c <= 0
	}
	return false
}

var errBadFilter = errors.New("scim: invalid filter")

// parseFilter parses a filter whose attribute paths may carry the URN
// of schema (empty: none). An empty filter is nil.
func parseFilter(s, schema string) (filter, error) {
	if strings.TrimSpace(s) == "" {
		return filter{}, nil
	}
	p := &parser{s: s, schema: strings.ToLower(schema)}
	n, err := p.or()
	if err != nil {
		return filter{}, err
	}
	if p.skip(); p.i != len(p.s) {
		return filter{}, errBadFilter
	}
	return n, nil
}

type parser struct {
	s, schema string
	i         int
	inValue   bool // inside attr[...]: no nested value filter
}

func (p *parser) skip() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

// word reads the next token: a run up to a space, bracket or
// parenthesis.
func (p *parser) word() string {
	p.skip()
	j := p.i
	for p.i < len(p.s) && !strings.ContainsRune(" \t()[]", rune(p.s[p.i])) {
		p.i++
	}
	return p.s[j:p.i]
}

// keyword consumes kw (case-insensitive) followed by a separator.
func (p *parser) keyword(kw string) bool {
	save := p.i
	if w := p.word(); strings.EqualFold(w, kw) {
		return true
	}
	p.i = save
	return false
}

func (p *parser) peek(c byte) bool {
	p.skip()
	if p.i < len(p.s) && p.s[p.i] == c {
		p.i++
		return true
	}
	return false
}

// or = and *("or" and); and binds tighter (§3.4.2.2 precedence).
func (p *parser) or() (filter, error) {
	l, err := p.and()
	for err == nil && p.keyword("or") {
		var r filter
		if r, err = p.and(); err == nil {
			l = filter{orNode{l, r}}
		}
	}
	return l, err
}

func (p *parser) and() (filter, error) {
	l, err := p.unary()
	for err == nil && p.keyword("and") {
		var r filter
		if r, err = p.unary(); err == nil {
			l = filter{andNode{l, r}}
		}
	}
	return l, err
}

func (p *parser) unary() (filter, error) {
	if p.keyword("not") {
		if !p.peek('(') {
			return filter{}, errBadFilter
		}
		x, err := p.group()
		return filter{notNode{x}}, err
	}
	if p.peek('(') {
		return p.group()
	}
	return p.attrExp()
}

// group reads a parenthesised filter after its "(".
func (p *parser) group() (filter, error) {
	x, err := p.or()
	if err == nil && !p.peek(')') {
		err = errBadFilter
	}
	return x, err
}

func (p *parser) attrExp() (filter, error) {
	path := p.word()
	if path == "" {
		return filter{}, errBadFilter
	}
	if p.i < len(p.s) && p.s[p.i] == '[' {
		return p.valuePath(path)
	}
	attr, sub, ok := p.attrPath(path)
	if !ok {
		return filter{}, errBadFilter
	}
	op := strings.ToLower(p.word())
	n := &cmpNode{attr: attr, sub: sub, op: op}
	switch op {
	case "pr":
		return filter{n}, nil
	case "eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le":
	default:
		return filter{}, errBadFilter
	}
	v, err := p.value()
	if err != nil {
		return filter{}, err
	}
	if !validComparisonValue(op, v) {
		return filter{}, errBadFilter
	}
	n.val = v
	return filter{n}, nil
}

// attrPath splits [URN ":"] attr ["." sub], lowered; the URN must be
// the parser's schema.
func (p *parser) attrPath(s string) (string, string, bool) {
	s = strings.ToLower(s)
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		if s[:i] != p.schema {
			// an attribute of another schema (an extension): unknown
			return s, "", true
		}
		s = s[i+1:]
	}
	attr, sub, _ := strings.Cut(s, ".")
	return attr, sub, attr != "" && !strings.Contains(sub, ".")
}

// value reads a compValue: a JSON string, number, true, false or null.
func (p *parser) value() (any, error) {
	p.skip()
	if p.i < len(p.s) && p.s[p.i] == '"' {
		return p.quotedValue()
	}
	switch w := p.word(); w {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null":
		return nullValue{}, nil
	default:
		f, err := strconv.ParseFloat(w, 64)
		if err != nil || !json.Valid([]byte(w)) {
			return nil, errBadFilter
		}
		return f, nil
	}
}

// eqOf reports the attribute equality n is: attr eq "value" on a
// top-level attribute.
func eqOf(n filter) (string, string, bool) {
	c, ok := n.node.(*cmpNode)
	if !ok || c.op != "eq" || c.sub != "" {
		return "", "", false
	}
	val, ok := c.val.(string)
	return c.attr, val, ok
}

// hint picks, from the top-level conjuncts of n, an equality on an
// attribute in indexed: what a Directory can select by. exactly is
// whether n is that equality alone.
func hint(n filter, indexed ...string) (string, string, bool) {
	if a, v, ok := eqOf(n); ok {
		// Empty query fields mean no restriction to Directory, not an
		// equality on the empty string. Count those matches after filtering.
		if v != "" && slices.Contains(indexed, a) {
			return a, v, true
		}
		return "", "", false
	}
	if and, ok := n.node.(andNode); ok {
		if a, v, _ := hint(and.l, indexed...); a != "" {
			return a, v, false
		}
		a, v, _ := hint(and.r, indexed...)
		return a, v, false
	}
	return "", "", false
}

// uses reports whether n reads attribute attr.
func uses(n filter, attr string) bool {
	switch n := n.node.(type) {
	case andNode:
		return uses(n.l, attr) || uses(n.r, attr)
	case orNode:
		return uses(n.l, attr) || uses(n.r, attr)
	case notNode:
		return uses(n.x, attr)
	case *cmpNode:
		return n.attr == attr
	case *valueNode:
		return n.attr == attr
	}
	return false
}

func compareTime(x time.Time, op string, want any) bool {
	w, ok := want.(string)
	if !ok {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, w)
	if err != nil || x.IsZero() {
		return false
	}
	return order(x.Compare(t), op)
}

func (p *parser) valuePath(path string) (filter, error) {
	if p.inValue {
		return filter{}, errBadFilter
	}
	p.i++
	attr, sub, ok := p.attrPath(path)
	if !ok || sub != "" {
		return filter{}, errBadFilter
	}
	p.inValue = true
	f, err := p.or()
	p.inValue = false
	if err != nil || !p.peek(']') {
		return filter{}, errBadFilter
	}
	return filter{&valueNode{attr: attr, f: f}}, nil
}

func validComparisonValue(op string, v any) bool {
	switch v.(type) {
	case string, float64:
		return true
	default:
		return op == "eq" || op == "ne"
	}
}

func (p *parser) quotedValue() (string, error) {
	for j := p.i + 1; j < len(p.s); j++ {
		switch p.s[j] {
		case '\\':
			j++
		case '"':
			var v string
			if json.Unmarshal([]byte(p.s[p.i:j+1]), &v) != nil {
				return "", errBadFilter
			}
			p.i = j + 1
			return v, nil
		}
	}
	return "", errBadFilter
}

// nullValue represents a valid JSON null comparison operand.
type nullValue struct{}
