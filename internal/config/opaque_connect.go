package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var opaqueHostLabel = regexp.MustCompile("^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
var opaqueRuleLabel = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")

func (p ProxyConfig) validateOpaqueConnectRules() error {
	seen := make(map[string]bool)
	for i, rule := range p.OpaqueConnectRules {
		if !isOpaqueDNSName(rule.Host) || rule.Port < 1 || rule.Port > 65535 ||
			!opaqueRuleLabel.MatchString(rule.UserID) || !opaqueRuleLabel.MatchString(rule.Category) {
			return fmt.Errorf("proxy.opaque_connect_rules[%d] requires an exact DNS name, numeric port, user_id and category", i)
		}
		if _, err := rule.PrivateNetworks(); err != nil {
			return fmt.Errorf("proxy.opaque_connect_rules[%d]: %w", i, err)
		}
		authority := net.JoinHostPort(strings.ToLower(rule.Host), strconv.Itoa(rule.Port))
		if seen[authority] {
			return fmt.Errorf("proxy.opaque_connect_rules[%d] repeats an authority", i)
		}
		seen[authority] = true
	}
	return nil
}

// opaquePrivateRanges are the only ranges a rule can exempt: RFC 1918 and
// RFC 6598 (shared address space). Loopback and link-local stay refused.
var opaquePrivateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
}

// PrivateNetworks returns the private ranges this rule may dial, or an error if
// the list is present and empty, or an entry is not an exact IPv4 CIDR of /12 or narrower inside one private range.
func (r OpaqueConnectRule) PrivateNetworks() ([]*net.IPNet, error) {
	if r.AllowedPrivateCIDRs != nil && len(r.AllowedPrivateCIDRs) == 0 {
		return nil, errors.New("allowed_private_cidrs must not be empty: remove the field or list a range")
	}
	var networks []*net.IPNet
	for _, cidr := range r.AllowedPrivateCIDRs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil || prefix != prefix.Masked() || prefix.Bits() < 12 || !insideOpaquePrivateRange(prefix) {
			return nil, fmt.Errorf("allowed_private_cidrs entry %q must be an IPv4 CIDR of /12 or narrower inside a private range", cidr)
		}
		networks = append(networks, &net.IPNet{IP: prefix.Addr().AsSlice(), Mask: net.CIDRMask(prefix.Bits(), 32)})
	}
	return networks, nil
}

func insideOpaquePrivateRange(prefix netip.Prefix) bool {
	for _, private := range opaquePrivateRanges {
		if prefix.Bits() >= private.Bits() && private.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

func isOpaqueDNSName(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !opaqueHostLabel.MatchString(label) {
			return false
		}
	}
	return true
}
