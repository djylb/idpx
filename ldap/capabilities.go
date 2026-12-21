package ldap

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"

	goldap "github.com/go-ldap/ldap/v3"
)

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
	res, err := c.searchRaw(ctx, "", goldap.ScopeBaseObject, 1, "(objectClass=*)",
		[]string{"supportedControl", "defaultNamingContext", "rootDomainNamingContext", "configurationNamingContext"}, nil)
	if err != nil && !errors.Is(err, ErrBaseNotFound) && !errors.Is(err, ErrInsufficientAccess) {
		return nil, err
	}
	caps := &capabilities{}
	if res != nil {
		if len(res.Referrals) > 0 {
			return nil, failure(ErrReferral, ErrProviderResponse, nil)
		}
		if err == nil && len(res.Entries) == 1 {
			caps.readRootDSE(res.Entries[0])
		}
	}
	s.capabilities = caps
	return caps, nil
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
