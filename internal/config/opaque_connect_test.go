package config

import "testing"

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
