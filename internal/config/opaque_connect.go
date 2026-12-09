package config

import (
	"fmt"
	"net"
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
		authority := net.JoinHostPort(strings.ToLower(rule.Host), strconv.Itoa(rule.Port))
		if seen[authority] {
			return fmt.Errorf("proxy.opaque_connect_rules[%d] repeats an authority", i)
		}
		seen[authority] = true
	}
	return nil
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
