package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/brexhq/CrabTrap/internal/config"
)

const (
	opaqueHelloTimeout = 10 * time.Second
	opaqueHelloLimit   = 64 << 10
)

var errOpaqueHello = errors.New("opaque CONNECT: ClientHello inspected")

// An authority reserved for opaque TLS must never fall back to TLS interception.
func (h *Handler) opaqueConnectRule(authority string) (config.OpaqueConnectRule, bool) {
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		host = authority
	}
	var reserved config.OpaqueConnectRule
	for _, rule := range h.opaqueConnectRules {
		if !strings.EqualFold(strings.TrimSuffix(host, "."), rule.Host) {
			continue
		}
		if strings.EqualFold(host, rule.Host) && port == strconv.Itoa(rule.Port) {
			return rule, true
		}
		reserved.Category = rule.Category
	}
	return reserved, reserved.Category != ""
}

func logOpaqueConnect(requestID, category, result string) {
	slog.Info("opaque_connect", "request_id", requestID, "destination_category", category, "result", result)
}

func (h *Handler) handleOpaqueConnect(w http.ResponseWriter, r *http.Request, requestID string) bool {
	rule, reserved := h.opaqueConnectRule(r.Host)
	if !reserved {
		return false
	}
	auth, err := extractProxyAuth(r.Header.Get("Proxy-Authorization"))
	userID, authenticated := "", false
	if err == nil && auth.gatewayToken != "" && h.userResolver != nil {
		userID, authenticated = h.userResolver.GetUserByGatewayAuthToken(auth.gatewayToken)
	}
	switch {
	case !authenticated:
		logOpaqueConnect(requestID, rule.Category, "auth_required")
		w.Header().Set("Proxy-Authenticate", `Basic realm="CrabTrap"`)
		http.Error(w, "Proxy authentication required", http.StatusProxyAuthRequired)
	case rule.Port == 0 || rule.UserID != userID:
		logOpaqueConnect(requestID, rule.Category, "denied")
		http.Error(w, "Opaque CONNECT not authorized", http.StatusForbidden)
	default:
		h.relayOpaqueConnect(w, r, requestID, rule)
	}
	return true
}

// Only the bounded, cleartext ClientHello is parsed. TLS writes go to a sink.
// Stop before choosing a certificate and forward the original bytes untouched.
type opaqueHelloConn struct {
	net.Conn
	reader io.Reader
}

func (c opaqueHelloConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (opaqueHelloConn) Write(p []byte) (int, error)  { return len(p), nil }

func opaqueClientHello(client net.Conn, buffered io.Reader, host string) ([]byte, bool) {
	var prefix bytes.Buffer
	probe := opaqueHelloConn{Conn: client, reader: io.TeeReader(io.LimitReader(buffered, opaqueHelloLimit), &prefix)}
	accepted := false
	tlsProbe := tls.Server(probe, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			accepted = strings.EqualFold(hello.ServerName, host)
			return nil, errOpaqueHello
		},
	})
	_ = tlsProbe.Handshake()
	return prefix.Bytes(), accepted
}

func (h *Handler) relayOpaqueConnect(w http.ResponseWriter, r *http.Request, requestID string, rule config.OpaqueConnectRule) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		logOpaqueConnect(requestID, rule.Category, "proxy_failed")
		http.Error(w, "CONNECT requires a hijackable connection", http.StatusInternalServerError)
		return
	}

	dialCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	// Use only validated DNS answers. Apply the exemptions of this rule, never the
	// wider ones of the inspecting proxy.
	authority := net.JoinHostPort(rule.Host+".", strconv.Itoa(rule.Port))
	var upstream net.Conn
	private, err := rule.PrivateNetworks()
	if err == nil {
		upstream, err = safeDialContext(dialCtx, "tcp", authority, private)
	}
	if err != nil {
		logOpaqueConnect(requestID, rule.Category, "upstream_rejected")
		http.Error(w, "CONNECT upstream unavailable", http.StatusBadGateway)
		return
	}
	defer upstream.Close()

	client, buffered, err := hijacker.Hijack()
	if err != nil {
		logOpaqueConnect(requestID, rule.Category, "proxy_failed")
		return
	}
	defer client.Close()

	deadline := time.Now().Add(opaqueHelloTimeout)
	if client.SetDeadline(deadline) != nil || upstream.SetDeadline(deadline) != nil {
		logOpaqueConnect(requestID, rule.Category, "proxy_failed")
		return
	}
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil || buffered.Flush() != nil {
		logOpaqueConnect(requestID, rule.Category, "proxy_failed")
		return
	}
	prefix, allowed := opaqueClientHello(client, buffered.Reader, rule.Host)
	if !allowed {
		logOpaqueConnect(requestID, rule.Category, "client_hello_rejected")
		return
	}
	if _, err := upstream.Write(prefix); err != nil {
		logOpaqueConnect(requestID, rule.Category, "upstream_failed")
		return
	}
	logOpaqueConnect(requestID, rule.Category, "established")
	relayOpaqueBytes(client, upstream, buffered.Reader)
}

func relayOpaqueBytes(client, upstream net.Conn, buffered io.Reader) {
	conns := []net.Conn{client, upstream}
	for _, conn := range conns {
		conn.SetReadDeadline(time.Now().Add(wsIdleTimeout))
	}
	done := make(chan struct{}, 2)
	relay := func(dst net.Conn, src io.Reader) {
		_, _ = io.Copy(&wsRelayWriter{dst: dst, readFrom: conns, idle: wsIdleTimeout, write: wsWriteTimeout}, src)
		closeWrite(dst)
		done <- struct{}{}
	}
	go relay(upstream, buffered)
	go relay(client, upstream)
	<-done
	drain := time.Now().Add(wsDrainTimeout)
	for _, conn := range conns {
		conn.SetReadDeadline(drain)
	}
	<-done
}
