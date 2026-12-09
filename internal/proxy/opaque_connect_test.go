package proxy

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/brexhq/CrabTrap/internal/admin"
	"github.com/brexhq/CrabTrap/internal/config"
)

type opaqueTestResolver struct {
	admin.UserResolver
}

func (opaqueTestResolver) GetUserByGatewayAuthToken(token string) (string, bool) {
	return "different-user", token == "gat_test"
}

func TestOpaqueConnectAuthorityAndAuth(t *testing.T) {
	handler := &Handler{
		opaqueConnectRules: []config.OpaqueConnectRule{
			{Host: "example.com", Port: 443, UserID: "gateway", Category: "secrets"},
		},
		userResolver: opaqueTestResolver{},
	}
	for _, test := range []struct {
		authority string
		port      int
		reserved  bool
	}{
		{"EXAMPLE.COM:443", 443, true},
		{"example.com:444", 0, true},
		{"example.com.:443", 0, true},
		{"example.com", 0, true},
		{"sub.example.com:443", 0, false},
		{"example.com.example.com:443", 0, false},
	} {
		got, reserved := handler.opaqueConnectRule(test.authority)
		if got.Port != test.port || reserved != test.reserved {
			t.Errorf("%s: port=%d, reserved=%v", test.authority, got.Port, reserved)
		}
	}
	validBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("gat_test:"))
	for _, test := range []struct {
		header string
		status int
	}{
		{"", http.StatusProxyAuthRequired},
		{"Bearer fixture", http.StatusProxyAuthRequired},
		{validBasic, http.StatusForbidden},
	} {
		request := httptest.NewRequest(http.MethodConnect, "example.com:443", nil)
		request.Header.Set("Proxy-Authorization", test.header)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status {
			t.Errorf("got status %d, want %d", response.Code, test.status)
		}
	}
	handler.userResolver = nil
	request := httptest.NewRequest(http.MethodConnect, "example.com:443", nil)
	request.Header.Set("Proxy-Authorization", validBasic)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusProxyAuthRequired {
		t.Fatalf("resolver missing: got status %d", response.Code)
	}
}

func TestOpaqueConnectValidatesAndPreservesClientHello(t *testing.T) {
	for _, name := range []string{"example.com", "other.example.com", ""} {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			defer client.Close()
			if err := server.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = tls.Client(client, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake()
			}()
			var wire bytes.Buffer
			prefix, allowed := opaqueClientHello(server, io.TeeReader(server, &wire), "example.com")
			server.Close()
			<-done
			if allowed != (name == "example.com") {
				t.Fatalf("SNI %q: allowed=%v", name, allowed)
			}
			if len(prefix) == 0 || !bytes.Equal(prefix, wire.Bytes()) {
				t.Fatal("original TLS bytes were lost or rewritten")
			}
		})
	}
}
