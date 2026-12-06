package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brexhq/CrabTrap/internal/admin"
)

func TestAuditRedactionIntegration(t *testing.T) {
	secret := strings.Repeat("a", 24)
	body := `{"refresh_token":"` + secret + `","value":"visible"}`
	cleanBody := `{"refresh_token":"[REDACTED]","value":"visible"}`
	event := "data: " + body + "\n\n"
	cleanEvent := "data: " + cleanBody + "\n\n"
	brotliBody := brotliCompress(t, []byte(body))
	for _, tt := range []struct {
		name, contentType, encoding string
		wireBody                    []byte
		wantAudit                   string
	}{
		{"buffered", "application/json", "", []byte(body), cleanBody},
		{"streamed", "text/event-stream", "", []byte(event), cleanEvent},
		{"buffered brotli", "application/json", "br", brotliBody, "[body omitted: br]"},
		{"streamed brotli", "text/event-stream", "br", brotliBody, "[body omitted: br]"},
		{"buffered gzip", "application/json", "gzip", gzipTestBody(t, []byte(body)), cleanBody},
		{"streamed gzip", "text/event-stream", "gzip", gzipTestBody(t, []byte(event)), cleanEvent},
	} {
		t.Run(tt.name, func(t *testing.T) {
			authorization := "Basic " + secret
			cookie := "session=" + secret
			key := "s" + "k-" + secret
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != authorization || r.URL.Query().Get("access_token") != secret ||
					r.URL.Query().Get("token") != secret {
					t.Error("proxy altered the request credentials before forwarding")
				}
				gotBody, err := io.ReadAll(r.Body)
				if err != nil || string(gotBody) != body {
					t.Error("proxy altered the request body before forwarding")
				}
				w.Header().Set("Content-Type", tt.contentType)
				w.Header().Set("Set-Cookie", cookie)
				w.Header().Set("X-Trace", "trace "+key)
				if tt.encoding != "" {
					w.Header().Set("Content-Encoding", tt.encoding)
				}
				w.Write(tt.wireBody)
			}))
			defer upstream.Close()

			auditFile := filepath.Join(t.TempDir(), "audit.jsonl")
			handler := newStreamingTestHandler(t, auditFile)
			req := httptest.NewRequest(http.MethodPost, upstream.URL+"/resource?access_token="+secret+"&token="+secret, strings.NewReader(body))
			req.URL.User = url.UserPassword("fixture-user", secret)
			wantURL := strings.Replace(upstream.URL, "://", "://[REDACTED]@", 1) + "/resource?access_token=[REDACTED]&token=[REDACTED]"
			req.Header.Set("Authorization", authorization)
			req.Header.Set("X-Trace", "trace "+key)
			// Keep the upstream encoding on the wire for compressed test cases.
			req.Header.Set("Accept-Encoding", "gzip, br")

			resp := handler.processRequest(req, "redaction-request", time.Now(), req.Context())
			liveBody, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK || !bytes.Equal(liveBody, tt.wireBody) || resp.Header.Get("Set-Cookie") != cookie {
				t.Fatalf("proxy altered the live response, status %d, read error %v", resp.StatusCode, err)
			}

			rows := handler.auditReader.Query(admin.AuditFilter{Limit: 2})
			if len(rows) != 1 {
				t.Fatalf("audit rows = %d, want 1", len(rows))
			}
			row := rows[0]
			if row.RequestHeaders.Get("Authorization") != "[REDACTED]" || row.ResponseHeaders.Get("Set-Cookie") != "[REDACTED]" ||
				row.RequestHeaders.Get("X-Trace") != "trace [REDACTED]" || row.ResponseHeaders.Get("X-Trace") != "trace [REDACTED]" {
				t.Error("credential or ordinary audit header values were not redacted")
			}
			if row.RequestBody != cleanBody || row.ResponseBody != tt.wantAudit || row.URL != wantURL {
				t.Error("stored audit bodies or URL lack the expected redaction")
			}
			fileData, err := os.ReadFile(auditFile)
			if err != nil {
				t.Fatalf("read audit file: %v", err)
			}
			if bytes.Contains(fileData, []byte(secret)) || !bytes.Contains(fileData, []byte(wantURL)) {
				t.Error("audit file lacks the expected redaction")
			}
		})
	}
}

func TestAuditRedactsForwardDialError(t *testing.T) {
	handler := newStreamingTestHandler(t, filepath.Join(t.TempDir(), "audit.jsonl"))
	dialErr := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("fixture dial failure")}
	handler.client.Transport = &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, dialErr
		},
	}
	req := httptest.NewRequest(http.MethodGet, "http://fixture:pass@127.0.0.1/resource?token=value&view=full", nil)
	resp := handler.processRequest(req, "redaction-dial-failure", time.Now(), req.Context())
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("response status = %d, want 502", resp.StatusCode)
	}

	rows := handler.auditReader.Query(admin.AuditFilter{Limit: 2})
	if len(rows) != 1 {
		t.Fatalf("audit rows = %d, want 1", len(rows))
	}
	wantErr := &url.Error{
		Op:  "Get",
		URL: "http://[REDACTED]@127.0.0.1/resource?token=[REDACTED]&view=full",
		Err: dialErr,
	}
	if rows[0].Error != wantErr.Error() {
		t.Error("stored forward error lacks the expected URL redaction")
	}
}

type auditResponseTransport struct {
	response *http.Response
}

func (transport auditResponseTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return transport.response, nil
}

func TestOverflowResponseAuditOmitsUnsupportedEncoding(t *testing.T) {
	// A transport that supplies more bytes than it advertises reaches the
	// buffered overflow branch rather than the normal streaming branch.
	data := makeLargeBody(maxBufferedBodySize + 8)
	transport := auditResponseTransport{response: &http.Response{
		StatusCode:    http.StatusOK,
		ContentLength: 1,
		Header:        http.Header{"Content-Encoding": {"br"}},
		Body:          io.NopCloser(bytes.NewReader(data)),
	}}
	auditFile := filepath.Join(t.TempDir(), "audit.jsonl")
	handler := newStreamingTestHandler(t, auditFile)
	handler.client.Transport = transport

	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	resp := handler.processRequest(req, "overflow-response", time.Now(), req.Context())
	defer resp.Body.Close()
	rows := handler.auditReader.Query(admin.AuditFilter{Limit: 2})
	if len(rows) != 1 || rows[0].ResponseBody != "[body omitted: br]" {
		t.Fatal("the early audit row recorded the unsupported response encoding")
	}
	liveBody, err := io.ReadAll(resp.Body)
	if err != nil || !bytes.Equal(liveBody, data) {
		t.Fatal("buffer overflow altered the live response body")
	}
}
