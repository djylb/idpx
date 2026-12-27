package ldap

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

// Schema selects the default directory attributes and user filters.
type Schema string

// Directory schema presets.
const (
	SchemaAD       Schema = "ad"
	SchemaOpenLDAP Schema = "openldap"
	SchemaCustom   Schema = "custom"
)

// GroupMode selects how directory group membership is read.
type GroupMode string

// Directory group lookup modes.
const (
	GroupsMemberOf GroupMode = "member_of"
	GroupsNested   GroupMode = "nested"
	GroupsSearch   GroupMode = "group_search"
)

// Transport describes the security of a connection before credentials are sent.
type Transport string

// LDAP transports.
const (
	TransportStartTLS  Transport = "starttls"
	TransportLDAPS     Transport = "ldaps"
	TransportPlaintext Transport = "plaintext"
)

// Endpoint describes the destination presented to the caller's policy.
type Endpoint struct {
	URL       string
	Index     int // Position in Config.URLs.
	Host      string
	Address   string // Host and port in net.Dial form.
	Transport Transport
}

// Options controls dialing, endpoint policy, timeouts and concurrency.
// Its zero value uses the standard dialer, requires encryption and sets
// the default timeouts and connection limit.
type Options struct {
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)

	// DialEndpoint replaces DialContext when the dial policy depends on transport.
	// Return an error matching ErrConfig for a destination rejected by policy.
	DialEndpoint func(ctx context.Context, endpoint Endpoint) (net.Conn, error)
	RootCAs      *x509.CertPool // Used when Config.CAPEM is empty.

	// ValidateEndpoint runs for every connection, before dialing. It may
	// enforce policy on any endpoint and is required for plaintext unless DialEndpoint is set.
	// Use DialContext to check resolved addresses or enforce network policy.
	ValidateEndpoint func(ctx context.Context, endpoint Endpoint) error

	DialTimeout    time.Duration    // Zero uses DefaultDialTimeout.
	RequestTimeout time.Duration    // Zero uses DefaultRequestTimeout.
	MaxConns       int              // Maximum concurrent connections. Zero uses DefaultMaxConns.
	Now            func() time.Time // Affects only TLS verification. Nil uses the system clock.
}

// Config describes a directory. URLs are required, and New requires UserBase. The zero
// value of the remaining fields uses secure transport and schema defaults.
type Config struct {
	URLs       []string
	CAPEM      string // Empty uses the system trust store.
	ServerName string // Empty uses the host of each endpoint.

	Schema Schema // Zero uses SchemaAD.
	BindDN string // Empty leaves a fresh connection anonymous.

	UserBase        string
	UserFilter      string
	LoginAttr       string
	IDAttr          string
	EmailAttr       string
	DisplayNameAttr string
	ActiveFilter    string

	Groups          GroupMode // Zero uses GroupsMemberOf.
	GroupBase       string    // Required for GroupsSearch and nested group pulls.
	GroupFilter     string
	MemberAttr      string // Zero uses member.
	MemberValueAttr string // Exact user attribute value. Zero uses the user DN.

	ChangeAttr string // Zero uses whenChanged for AD and modifyTimestamp otherwise.

	PageSize      uint32 // Zero uses 500.
	DisablePaging bool   // Always use an unpaged search.
	Plaintext     bool   // Applies to ldap://. Requires Options.ValidateEndpoint or Options.DialEndpoint.
	BinaryID      bool   // Encodes IDAttr values as hex. Implicit for objectGUID.
}

// Effective fills in the defaults for a copy of c.
func (c Config) Effective() Config {
	out := c
	out.URLs = slices.Clone(c.URLs)
	if out.Schema == "" {
		out.Schema = SchemaAD
	}
	if out.Groups == "" {
		out.Groups = GroupsMemberOf
	}
	setSchemaDefaults(&out)
	out.BinaryID = out.BinaryID || strings.EqualFold(out.IDAttr, "objectGUID")
	if out.EmailAttr == "" {
		out.EmailAttr = "mail"
	}
	if out.DisplayNameAttr == "" {
		out.DisplayNameAttr = "displayName"
	}
	if out.MemberAttr == "" {
		out.MemberAttr = "member"
	}
	setGroupAndChangeDefaults(&out)
	if out.PageSize == 0 {
		out.PageSize = 500
	}
	return out
}

var attributeDescription = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z0-9-]*|(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))+)(?:;[A-Za-z0-9-]+)*$`)

func (c Config) validate() error {
	switch c.Schema {
	case SchemaAD, SchemaOpenLDAP, SchemaCustom:
	default:
		return fmt.Errorf("%w: unknown schema %q", ErrConfig, c.Schema)
	}
	if err := c.validateGroups(); err != nil {
		return err
	}
	if NormalizeDN(c.UserBase) == "" {
		return fmt.Errorf("%w: a valid user base is required", ErrConfig)
	}
	if c.PageSize > math.MaxInt32 {
		return fmt.Errorf("%w: page size exceeds the LDAP INTEGER range", ErrConfig)
	}
	for _, attr := range []string{c.LoginAttr, c.IDAttr, c.EmailAttr, c.DisplayNameAttr, c.MemberAttr, c.ChangeAttr} {
		if !attributeDescription.MatchString(attr) {
			return fmt.Errorf("%w: invalid attribute description %q", ErrConfig, attr)
		}
	}
	if c.MemberValueAttr != "" && !ValidAttribute(c.MemberValueAttr) {
		return fmt.Errorf("%w: invalid member value attribute", ErrConfig)
	}
	return c.validateFilters()
}

// ParseEndpoint parses an LDAP origin and selects its transport. Plaintext
// applies only to ldap://, allowing mixed lists with ldaps://.
func ParseEndpoint(raw string, plaintext bool) (Endpoint, error) {
	u, err := url.Parse(raw)
	if err != nil || !isLDAPOrigin(u, raw) {
		return Endpoint{}, fmt.Errorf("%w: URL must be an LDAP server origin", ErrConfig)
	}

	port, mode, err := endpointTransport(u, plaintext)
	if err != nil {
		return Endpoint{}, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return Endpoint{}, fmt.Errorf("%w: invalid port", ErrConfig)
	}
	return Endpoint{URL: raw, Host: u.Hostname(), Address: net.JoinHostPort(u.Hostname(), port), Transport: mode}, nil
}

func paren(f string) string {
	if strings.HasPrefix(f, "(") {
		return f
	}
	return "(" + f + ")"
}

func (o Options) effective() (Options, error) {
	if o.DialTimeout < 0 || o.RequestTimeout < 0 || o.MaxConns < 0 {
		return Options{}, fmt.Errorf("%w: timeouts and connection limit must be nonnegative", ErrConfig)
	}
	if o.DialContext == nil {
		o.DialContext = (&net.Dialer{}).DialContext
	}
	if o.DialTimeout == 0 {
		o.DialTimeout = DefaultDialTimeout
	}
	if o.RequestTimeout == 0 {
		o.RequestTimeout = DefaultRequestTimeout
	}
	if o.MaxConns == 0 {
		o.MaxConns = DefaultMaxConns
	}
	return o, nil
}

// Errors reported by directory operations. Use errors.Is to classify them.
var (
	ErrConfig           = errors.New("ldap: invalid configuration or arguments")
	ErrUnavailable      = errors.New("ldap: directory or connection unavailable")
	ErrCredentials      = errors.New("ldap: invalid credentials")
	ErrProviderResponse = errors.New("ldap: invalid directory response")
)

func setSchemaDefaults(c *Config) {
	switch c.Schema {
	case SchemaAD:
		setADDefaults(c)
	case SchemaOpenLDAP:
		if c.UserFilter == "" {
			c.UserFilter = "(objectClass=inetOrgPerson)"
		}
		if c.LoginAttr == "" {
			c.LoginAttr = "uid"
		}
		if c.IDAttr == "" {
			c.IDAttr = "entryUUID"
		}
	case SchemaCustom:
		// A custom schema supplies the attributes and filter explicitly.
	}
}

func setGroupAndChangeDefaults(c *Config) {
	if c.GroupFilter == "" {
		c.GroupFilter = "(objectClass=groupOfNames)"
		if c.Schema == SchemaAD {
			c.GroupFilter = "(objectClass=group)"
		}
	}
	if c.ChangeAttr == "" {
		c.ChangeAttr = "modifyTimestamp"
		if c.Schema == SchemaAD {
			c.ChangeAttr = "whenChanged"
		}
	}
}

func (c Config) validateGroups() error {
	switch c.Groups {
	case GroupsMemberOf:
	case GroupsNested:
	case GroupsSearch:
		if c.GroupBase == "" {
			return fmt.Errorf("%w: group search requires a group base", ErrConfig)
		}
	default:
		return fmt.Errorf("%w: unknown group mode %q", ErrConfig, c.Groups)
	}
	return nil
}

func endpointTransport(u *url.URL, plaintext bool) (string, Transport, error) {
	port, mode := u.Port(), TransportStartTLS
	switch u.Scheme {
	case "ldap":
		if port == "" {
			port = "389"
		}
		if plaintext {
			mode = TransportPlaintext
		}
	case "ldaps":
		if port == "" {
			port = "636"
		}
		mode = TransportLDAPS
	default:
		return "", "", fmt.Errorf("%w: URL scheme must be ldap or ldaps", ErrConfig)
	}
	return port, mode, nil
}

func (c Config) validateFilters() error {
	if c.UserFilter == "" {
		return fmt.Errorf("%w: user filter is required", ErrConfig)
	}
	for _, filter := range []string{c.UserFilter, c.GroupFilter, c.ActiveFilter} {
		if filter == "" {
			continue
		}
		if !ValidFilter(filter) {
			return fmt.Errorf("%w: invalid search filter", ErrConfig)
		}
	}
	return nil
}

func isLDAPOrigin(u *url.URL, raw string) bool {
	return u.Hostname() != "" && u.User == nil && u.Opaque == "" &&
		!u.ForceQuery && u.RawQuery == "" && !strings.Contains(raw, "#") && (u.Path == "" || u.Path == "/")
}

func setADDefaults(c *Config) {
	if c.UserFilter == "" {
		c.UserFilter = "(&(objectCategory=person)(objectClass=user))"
	}
	if c.LoginAttr == "" {
		c.LoginAttr = "sAMAccountName"
	}
	if c.IDAttr == "" {
		c.IDAttr = "objectGUID"
	}
	if c.ActiveFilter == "" {
		c.ActiveFilter = "(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
	}
}

// ValidAttribute reports whether attr is an LDAP attribute description.
func ValidAttribute(attr string) bool { return attributeDescription.MatchString(attr) }

// ValidFilter reports whether filter is a syntactically valid LDAP search filter.
func ValidFilter(filter string) bool {
	_, err := goldap.CompileFilter(paren(filter))
	return err == nil
}
