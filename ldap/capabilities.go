package ldap

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"

	goldap "github.com/go-ldap/ldap/v3"
)

// NamingContexts reads the directory's advertised bases, with the default first.
// If the root DSE cannot be read, it returns an empty list.
func NamingContexts(ctx context.Context, cfg Config, bindPassword string, options Options) ([]string, error) {
	dir, err := newDirectory(cfg, bindPassword, options)
	if err != nil {
		return nil, err
	}
	conn, err := dir.ConnectService(ctx, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	attrs := []string{"defaultNamingContext", "namingContexts"}
	root, err := conn.rootDSE(ctx, attrs)
	bases := []string{}
	if err != nil || root == nil {
		return bases, nil
	}
	for _, attr := range attrs {
		for _, base := range root.GetEqualFoldAttributeValues(attr) {
			if base != "" && !slices.Contains(bases, base) {
				bases = append(bases, base)
			}
		}
	}
	return bases, nil
}

const domainScopeOID = "1.2.840.113556.1.4.1339"

type capabilities struct {
	paging, domainScope bool
	domain              *goldap.DN
	infrastructure      []*goldap.DN
}

func (c *Conn) directoryCapabilities(ctx context.Context) (*capabilities, error) {
	s, err := c.open(ctx)
	if err != nil {
		return nil, err
	}
	if s.capabilities != nil {
		return s.capabilities, nil
	}
	root, err := c.rootDSE(ctx, []string{
		"supportedControl", "defaultNamingContext", "rootDomainNamingContext", "configurationNamingContext",
	})
	if err != nil {
		return nil, err
	}
	caps := &capabilities{}
	if root != nil {
		caps.readRootDSE(root)
	}
	s.capabilities = caps
	return caps, nil
}

func (c *Conn) rootDSE(ctx context.Context, attrs []string) (*goldap.Entry, error) {
	res, err := c.searchRaw(ctx, "", goldap.ScopeBaseObject, 1, "(objectClass=*)", attrs, nil)
	if err != nil && !errors.Is(err, ErrBaseNotFound) && !errors.Is(err, ErrInsufficientAccess) {
		return nil, err
	}
	if res != nil && len(res.Referrals) > 0 {
		return nil, failure(ErrReferral, ErrProviderResponse, nil)
	}
	if err == nil && res != nil && len(res.Entries) == 1 {
		return res.Entries[0], nil
	}
	return nil, nil
}

func (caps *capabilities) readRootDSE(root *goldap.Entry) {
	controls := root.GetEqualFoldAttributeValues("supportedControl")
	caps.paging = slices.Contains(controls, goldap.ControlTypePaging)
	caps.domainScope = slices.Contains(controls, domainScopeOID)
	domain := root.GetEqualFoldAttributeValue("defaultNamingContext")
	forest := root.GetEqualFoldAttributeValue("rootDomainNamingContext")
	caps.domain = parseDN(domain)
	config := parseDN(root.GetEqualFoldAttributeValue("configurationNamingContext"))
	// AD DS defines these infrastructure naming contexts independently of
	// whether the selected DC hosts replicas of them.
	standardConfig := parseDN("CN=Configuration," + forest)
	if caps.domain == nil || parseDN(forest) == nil || config == nil || !config.EqualFold(standardConfig) {
		return
	}
	caps.infrastructure = []*goldap.DN{
		parseDN("DC=DomainDnsZones," + domain),
		parseDN("DC=ForestDnsZones," + forest),
		config,
		parseDN("CN=Schema,CN=Configuration," + forest),
	}
}

// SearchResultReference URI alternatives name the same continuation. No
// reference is chased. Even on AD only known infrastructure subordinate
// to a search inside the default domain can be excluded here.
func (caps *capabilities) excludesReference(base, ref string) bool {
	if len(caps.infrastructure) == 0 {
		return false
	}
	baseDN := parseDN(base)
	if baseDN == nil || !insideNamingContext(caps.domain, baseDN) {
		return false
	}
	target := referenceDN(ref)
	return target != nil && baseDN.AncestorOfFold(target) && slices.ContainsFunc(caps.infrastructure, target.EqualFold)
}

func insideNamingContext(root, dn *goldap.DN) bool {
	return root.EqualFold(dn) || root.AncestorOfFold(dn)
}

func referenceDN(ref string) *goldap.DN {
	u, err := url.Parse(ref)
	if err != nil || u.User != nil || u.Fragment != "" {
		return nil
	}
	switch u.Scheme {
	case "ldap", "ldaps":
		return parseDN(strings.TrimPrefix(u.Path, "/"))
	default:
		return nil
	}
}

func (c *Conn) search(ctx context.Context, base string, scope, limit int, filter string, attrs []string, controls []goldap.Control) (*goldap.SearchResult, error) {
	var caps *capabilities
	if scope == goldap.ScopeWholeSubtree {
		var err error
		caps, err = c.directoryCapabilities(ctx)
		if err != nil {
			return nil, err
		}
		if caps.domainScope {
			controls = append(controls, goldap.NewControlString(domainScopeOID, true, ""))
		}
	}
	res, err := c.searchRaw(ctx, base, scope, limit, filter, attrs, controls)
	if res != nil {
		for _, ref := range res.Referrals {
			if caps == nil || !caps.excludesReference(base, ref) {
				return nil, failure(ErrReferral, ErrProviderResponse, nil)
			}
		}
	}
	return res, err
}
