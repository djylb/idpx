package ldap

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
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
	Host      string
	Address   string // Host and port in net.Dial form.
	Transport Transport
}

// Options controls dialing, endpoint policy, timeouts and concurrency.
// Its zero value uses the standard dialer, requires encryption and sets
// the default timeouts and connection limit.
type Options struct {
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)

	// ValidateEndpoint runs for every connection, before dialing. It may
	// enforce policy on any endpoint and is required for plaintext.
	// Use DialContext to check resolved addresses or enforce network policy.
	ValidateEndpoint func(ctx context.Context, endpoint Endpoint) error

	DialTimeout    time.Duration    // Zero uses DefaultDialTimeout.
	RequestTimeout time.Duration    // Zero uses DefaultRequestTimeout.
	MaxConns       int              // Maximum concurrent connections. Zero uses DefaultMaxConns.
	Now            func() time.Time // Affects only TLS verification. Nil uses the system clock.
}

// Config describes a directory. URL and UserBase are required. The zero
// value of the remaining fields uses secure transport and schema defaults.
type Config struct {
	URL        string
	CAPEM      string // Empty uses the system trust store.
	ServerName string // Empty uses the host in URL.

	Schema Schema // Zero uses SchemaAD.
	BindDN string // Empty leaves a fresh connection anonymous.

	UserBase     string
	UserFilter   string
	LoginAttr    string
	IDAttr       string
	EmailAttr    string
	ActiveFilter string

	Groups      GroupMode // Zero uses GroupsMemberOf.
	GroupBase   string    // Required for GroupsSearch and nested group pulls.
	GroupFilter string

	ChangeAttr string // Zero uses whenChanged for AD and modifyTimestamp otherwise.

	PageSize  uint32 // Zero uses 500.
	Plaintext bool   // Applies to ldap://. Requires Options.ValidateEndpoint.
	BinaryID  bool   // Encodes IDAttr values as hex. Implicit for objectGUID.
}

// Effective fills in the defaults for a copy of c.
func (c Config) Effective() Config {
	if c.Schema == "" {
		c.Schema = SchemaAD
	}
	if c.Groups == "" {
		c.Groups = GroupsMemberOf
	}
	c = c.withSchemaDefaults()
	c.BinaryID = c.BinaryID || strings.EqualFold(c.IDAttr, "objectGUID")
	if c.EmailAttr == "" {
		c.EmailAttr = "mail"
	}
	c = c.withGroupAndChangeDefaults()
	if c.PageSize == 0 {
		c.PageSize = 500
	}
	return c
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
	if c.UserBase == "" {
		return fmt.Errorf("%w: user base is required", ErrConfig)
	}
	if c.PageSize > math.MaxInt32 {
		return fmt.Errorf("%w: page size exceeds the LDAP INTEGER range", ErrConfig)
	}
	for _, attr := range []string{c.LoginAttr, c.IDAttr, c.EmailAttr, c.ChangeAttr} {
		if !attributeDescription.MatchString(attr) {
			return fmt.Errorf("%w: invalid attribute description %q", ErrConfig, attr)
		}
	}
	return c.validateFilters()
}

func (c Config) endpoint() (Endpoint, error) {
	u, err := url.Parse(c.URL)
	if err != nil || !isLDAPOrigin(u, c.URL) {
		return Endpoint{}, fmt.Errorf("%w: URL must be an LDAP server origin", ErrConfig)
	}

	port, mode, err := c.endpointTransport(u)
	if err != nil {
		return Endpoint{}, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return Endpoint{}, fmt.Errorf("%w: invalid port", ErrConfig)
	}
	return Endpoint{Host: u.Hostname(), Address: net.JoinHostPort(u.Hostname(), port), Transport: mode}, nil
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

func (c Config) withSchemaDefaults() Config {
	switch c.Schema {
	case SchemaAD:
		c = c.withADDefaults()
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
	return c
}

func (c Config) withGroupAndChangeDefaults() Config {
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
	return c
}

func (c Config) validateGroups() error {
	switch c.Groups {
	case GroupsMemberOf:
	case GroupsNested:
		if c.Schema == SchemaOpenLDAP {
			return fmt.Errorf("%w: nested group lookup requires the AD matching rule", ErrConfig)
		}
	case GroupsSearch:
		if c.GroupBase == "" {
			return fmt.Errorf("%w: group search requires a group base", ErrConfig)
		}
	default:
		return fmt.Errorf("%w: unknown group mode %q", ErrConfig, c.Groups)
	}
	return nil
}

func (c Config) endpointTransport(u *url.URL) (string, Transport, error) {
	port, mode := u.Port(), TransportStartTLS
	switch u.Scheme {
	case "ldap":
		if port == "" {
			port = "389"
		}
		if c.Plaintext {
			mode = TransportPlaintext
		}
	case "ldaps":
		if c.Plaintext {
			return "", "", fmt.Errorf("%w: plaintext requires an ldap:// URL", ErrConfig)
		}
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
		if _, err := goldap.CompileFilter(paren(filter)); err != nil {
			return fmt.Errorf("%w: invalid search filter: %w", ErrConfig, err)
		}
	}
	return nil
}

func isLDAPOrigin(u *url.URL, raw string) bool {
	return u.Hostname() != "" && u.User == nil && u.Opaque == "" &&
		!u.ForceQuery && u.RawQuery == "" && !strings.Contains(raw, "#") && (u.Path == "" || u.Path == "/")
}

func (c Config) withADDefaults() Config {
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
	return c
}
