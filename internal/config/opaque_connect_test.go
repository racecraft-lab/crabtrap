package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpaqueConnectRules(t *testing.T) {
	valid := OpaqueConnectRule{Host: "example.com", Port: 443, UserID: "gateway", Category: "secrets"}
	for _, test := range []struct {
		name  string
		rules []OpaqueConnectRule
		valid bool
	}{
		{"default disabled", nil, true},
		{"exact authority", []OpaqueConnectRule{valid}, true},
		{"wildcard", []OpaqueConnectRule{{Host: "*.example.com", Port: 443, UserID: "gateway", Category: "secrets"}}, false},
		{"missing principal", []OpaqueConnectRule{{Host: "example.com", Port: 443, Category: "secrets"}}, false},
		{"missing port", []OpaqueConnectRule{{Host: "example.com", UserID: "gateway", Category: "secrets"}}, false},
		{"duplicate authority", []OpaqueConnectRule{valid, {Host: "EXAMPLE.COM", Port: 443, UserID: "other", Category: "other"}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := (ProxyConfig{OpaqueConnectRules: test.rules}).validateOpaqueConnectRules()
			if (err == nil) != test.valid {
				t.Fatalf("validation of %s: %v", test.name, err)
			}
		})
	}
}

func TestOpaqueConnectRulePrivateCIDRs(t *testing.T) {
	for _, test := range []struct {
		cidr  string
		valid bool
	}{
		{"100.80.0.0/12", true},
		{"100.64.0.10/32", true},
		{"10.16.0.0/12", true},
		{"172.16.0.0/12", true},
		{"192.168.0.0/16", true},
		{"", false},
		{"100.64.0.10", false},
		{"100.64.0.0/33", false},
		{"100.64.0.10/12", false}, // host bits set
		{"100.64.0.0/10", false},  // broader than /12
		{"10.0.0.0/8", false},
		{"0.0.0.0/0", false},
		{"192.160.0.0/12", false}, // reaches past the private range
		{"203.0.113.0/24", false},
		{"127.0.0.0/12", false},
		{"127.0.0.1/32", false},
		{"169.254.0.0/16", false},
		{"169.254.169.254/32", false},
		{"0.0.0.0/32", false},
		{"fc00::/12", false},
		{"::1/128", false},
		{"::ffff:10.0.0.0/108", false},
	} {
		t.Run(test.cidr, func(t *testing.T) {
			rule := OpaqueConnectRule{Host: "example.test", Port: 443, UserID: "gateway", Category: "secrets",
				AllowedPrivateCIDRs: []string{"100.64.0.0/16", test.cidr}}
			err := (ProxyConfig{OpaqueConnectRules: []OpaqueConnectRule{rule}}).validateOpaqueConnectRules()
			if (err == nil) != test.valid {
				t.Fatalf("validation of %q: %v", test.cidr, err)
			}
		})
	}
}

func TestLoadOpaqueConnectRulePrivateCIDRs(t *testing.T) {
	for cidrs, valid := range map[string]bool{`["100.64.0.0/12"]`: true, `["127.0.0.0/12"]`: false, `[]`: false} {
		path := filepath.Join(t.TempDir(), "gateway.yaml")
		content := `
proxy:
  port: 8080
  opaque_connect_rules:
    - host: example.test
      port: 443
      user_id: reader
      category: test
      allowed_private_cidrs: ` + cidrs + `
tls: {ca_cert_path: ca.crt, ca_key_path: ca.key}
approval: {mode: passthrough}
audit: {output: stdout, format: json}
database: {url: "postgres://localhost/test"}
`
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := Load(path)
		if (err == nil) != valid {
			t.Fatalf("load with %s: %v", cidrs, err)
		}
		if valid && len(loaded.Proxy.OpaqueConnectRules[0].AllowedPrivateCIDRs) != 1 {
			t.Fatal("the loaded rule lost its private range")
		}
	}
}
