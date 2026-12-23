package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/brexhq/CrabTrap/internal/admin"
	"github.com/brexhq/CrabTrap/internal/config"
)

type opaqueUsers struct {
	admin.UserResolver
}

func (opaqueUsers) GetUserByGatewayAuthToken(token string) (string, bool) {
	user, ok := map[string]string{"gat_gateway": "gateway", "gat_reader": "reader"}[token]
	return user, ok
}

// answerDNS makes the lookups of this test return the given addresses: A for
// dotted ones, AAAA for the rest.
func answerDNS(t *testing.T, addresses ...string) {
	t.Helper()
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		query := make([]byte, 1500)
		for {
			n, peer, err := server.ReadFrom(query)
			if err != nil {
				return
			}
			end := 12
			for query[end] != 0 {
				end += int(query[end]) + 1
			}
			end += 5 // root label, type and class
			if n < end {
				continue
			}
			reply := append([]byte{}, query[:end]...)
			binary.BigEndian.PutUint16(reply[2:], 0x8180)
			clear(reply[6:12])
			for _, address := range addresses {
				kind, data := uint16(28), net.ParseIP(address).To16()
				if !strings.Contains(address, ":") {
					kind, data = 1, data.To4()
				}
				if binary.BigEndian.Uint16(query[end-4:]) == kind {
					reply[7]++
					reply = append(reply, 0xc0, 12, 0, byte(kind), 0, 1, 0, 0, 0, 0, 0, byte(len(data)))
					reply = append(reply, data...)
				}
			}
			_, _ = server.WriteTo(reply, peer)
		}
	}()
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", server.LocalAddr().String())
	}}
	t.Cleanup(func() {
		net.DefaultResolver = previous
		server.Close()
	})
}

func TestOpaqueConnectPrivateCIDRs(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "reached")
	}))
	defer backend.Close()

	_, everywhere, _ := net.ParseCIDR("0.0.0.0/0")
	rule := func(host, user string, cidrs ...string) config.OpaqueConnectRule {
		return config.OpaqueConnectRule{Host: host, Port: 443, UserID: user, Category: "test", AllowedPrivateCIDRs: cidrs}
	}
	private := rule("private.example.test", "reader", "100.64.0.0/12")
	for _, test := range []struct {
		name   string
		rules  []config.OpaqueConnectRule
		user   string
		host   string
		dns    []string
		status int
	}{
		{"allowed range", []config.OpaqueConnectRule{private}, "reader", private.Host, []string{"100.64.0.10"}, 200},
		{"same shared space outside the range", []config.OpaqueConnectRule{private}, "reader", private.Host, []string{"100.80.0.10"}, 502},
		{"other private address", []config.OpaqueConnectRule{private}, "reader", private.Host, []string{"10.0.0.10"}, 502},
		{"one answer outside the range", []config.OpaqueConnectRule{private}, "reader", private.Host, []string{"100.64.0.10", "10.0.0.10"}, 502},
		{"public address", []config.OpaqueConnectRule{private}, "reader", private.Host, []string{"203.0.113.10"}, 502},
		{"public then allowed", []config.OpaqueConnectRule{private}, "reader", private.Host, []string{"203.0.113.10", "100.64.0.10"}, 502},
		{"allowed then public", []config.OpaqueConnectRule{private}, "reader", private.Host, []string{"100.64.0.10", "203.0.113.10"}, 502},
		{"public IPv6 beside allowed", []config.OpaqueConnectRule{private}, "reader", private.Host, []string{"100.64.0.10", "2001:db8::10"}, 502},
		{"NAT64 of an allowed address", []config.OpaqueConnectRule{private}, "reader", private.Host, []string{"64:ff9b::100.64.0.10"}, 502},
		{"6to4 of an allowed address", []config.OpaqueConnectRule{private}, "reader", private.Host, []string{"2002:6440:a::1"}, 502},
		{"IPv4-mapped IPv6 of an allowed address", []config.OpaqueConnectRule{private}, "reader", private.Host, []string{"::ffff:100.64.0.10"}, 502},
		{"public address without the field", []config.OpaqueConnectRule{rule(private.Host, "reader")}, "reader", private.Host, []string{"203.0.113.10"}, 200},
		{"loopback", []config.OpaqueConnectRule{private}, "reader", private.Host, []string{"127.0.0.1"}, 502},
		{"link-local metadata", []config.OpaqueConnectRule{private}, "reader", private.Host, []string{"169.254.169.254"}, 502},
		{"no field", []config.OpaqueConnectRule{rule(private.Host, "reader")}, "reader", private.Host, []string{"100.64.0.10"}, 502},
		{"unvalidated entry", []config.OpaqueConnectRule{rule(private.Host, "reader", "0.0.0.0/0")}, "reader", private.Host, []string{"100.64.0.10"}, 502},
		{"empty list", []config.OpaqueConnectRule{rule(private.Host, "reader", []string{}...)}, "reader", private.Host, []string{"203.0.113.10"}, 502},
		{"rule of another user", []config.OpaqueConnectRule{private}, "gateway", private.Host, []string{"100.64.0.10"}, 403},
		{"own rule beside the rule of another user", []config.OpaqueConnectRule{private, rule("own.example.test", "gateway")},
			"gateway", "own.example.test", []string{"100.64.0.10"}, 502},
	} {
		t.Run(test.name, func(t *testing.T) {
			answerDNS(t, test.dns...)
			dialed := make(chan string, 1)
			previous := dialValidated
			dialValidated = func(ctx context.Context, network, address string) (net.Conn, error) {
				dialed <- address
				return previous(ctx, network, backend.Listener.Addr().String())
			}
			defer func() { dialValidated = previous }()

			// The exemption of the inspecting proxy must not reach a tunnel.
			proxy := httptest.NewServer(&Handler{opaqueConnectRules: test.rules, userResolver: opaqueUsers{},
				allowedPrivateCIDRs: []*net.IPNet{everywhere}})
			defer proxy.Close()
			conn, err := net.Dial("tcp", proxy.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			token := base64.StdEncoding.EncodeToString([]byte("gat_" + test.user + ":"))
			fmt.Fprintf(conn, "CONNECT %[1]s:443 HTTP/1.1\r\nHost: %[1]s:443\r\nProxy-Authorization: Basic %[2]s\r\n\r\n", test.host, token)
			response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Fatal(err)
			}
			if test.status != http.StatusOK && len(dialed) != 0 {
				t.Fatalf("refused request dialed %s", <-dialed)
			}
			if response.StatusCode != test.status {
				t.Fatalf("got status %d, want %d", response.StatusCode, test.status)
			}
			if test.status != http.StatusOK {
				return
			}
			if address := <-dialed; address != test.dns[0]+":443" {
				t.Fatalf("dialed %s", address)
			}
			tunnel := tls.Client(conn, &tls.Config{ServerName: test.host, InsecureSkipVerify: true})
			fmt.Fprintf(tunnel, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", test.host)
			body, err := io.ReadAll(tunnel)
			if err != nil || !strings.HasSuffix(string(body), "reached") {
				t.Fatalf("tunnel: %v, %q", err, body)
			}
		})
	}
}
