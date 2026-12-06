package audit

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/brexhq/CrabTrap/pkg/types"
)

func TestRedactText(t *testing.T) {
	secret := strings.Repeat("a", 24)
	for _, tt := range []struct {
		name, text, want string
	}{
		{"bearer", "bEaReR \t" + secret + "==", redacted},
		{"slack", "xo" + "xb-" + secret, redacted},
		{"slack app", "xa" + "pp-1-" + secret, redacted},
		{"openai", "s" + "k-" + secret, redacted},
		{"openai project", "s" + "k-proj-" + secret, redacted},
		{"openai service account", "s" + "k-svcacct-" + secret, redacted},
		{"openai admin", "s" + "k-admin-" + secret, redacted},
		{"jwt", "ey" + "J" + secret + ".ey" + "J" + secret + "." + secret, redacted},
		{"refresh field", `"refresh_token" : "` + secret + `"`, `"refresh_token" : "[REDACTED]"`},
		{"access field", `"access_token":"` + secret + `"`, `"access_token":"[REDACTED]"`},
		{"escaped client secret", `"client_secret":"first\"` + secret + `\\last"`, `"client_secret":"[REDACTED]"`},
		{"nested access field", `{"data":"{\"access_token\":\"fixture\",\"keep\":true}"}`, `{"data":"{\"access_token\":\"[REDACTED]\",\"keep\":true}"}`},
		{"nested field with escaped value", `{"data":"{\"client_secret\":\"first\\\"middle\\\\last\\n\",\"refresh_token\":\"fixture\"}"}`, `{"data":"{\"client_secret\":\"[REDACTED]\",\"refresh_token\":\"[REDACTED]\"}"}`},
		{"refresh param", "refresh_token=" + secret + "&other=yes", "refresh_token=[REDACTED]&other=yes"},
		{"access param", "access_token=" + secret + "&other=yes", "access_token=[REDACTED]&other=yes"},
		{"client secret param", "client_secret=" + secret + "&other=yes", "client_secret=[REDACTED]&other=yes"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const prefix, suffix = "before ", " after"
			if got := RedactText(prefix + tt.text + suffix); got != prefix+tt.want+suffix {
				t.Errorf("redaction did not preserve surrounding text or mask the fixture")
			}
		})
	}
}

func TestRedactTextLeavesPlainText(t *testing.T) {
	text := "event: message\ndata: {\"message\":\"hello\"}\n\n"
	if got := RedactText(text); got != text {
		t.Errorf("plain SSE changed to %q", got)
	}
}

func TestRedactTextIdempotent(t *testing.T) {
	text := `{"access_token":"Bearer ` + strings.Repeat("a", 24) + `"} /?client_secret=value&view=full`
	once := RedactText(text)
	if twice := RedactText(once); twice != once {
		t.Error("a second pass changed the redacted text")
	}
}

func TestRedactHeaders(t *testing.T) {
	headers := http.Header{
		"AUTHORIZATION":       {"Basic fixture", "another value"},
		"Proxy-Authorization": {"Basic fixture"},
		"cookie":              {"session=unmatched"},
		"Set-Cookie":          {"session=unmatched"},
		"X-Api-Key":           {"unmatched"},
		"X-Auth-Token":        {"unmatched"},
		"API-KEY":             {"unmatched"},
		"X-Session-Token":     {"unmatched"},
		"X-Client-Secret":     {"unmatched"},
		"Custom-Api-Key":      {"unmatched"},
		"Custom-ApiKey":       {"unmatched"},
		"Client-Password":     {"unmatched"},
		"X-Trace":             {"before Bearer " + strings.Repeat("a", 24), "ordinary text"},
		"Content-Type":        {"application/json"},
	}
	original := headers.Clone()
	clean := RedactHeaders(headers)
	for key, values := range headers {
		switch key {
		case "X-Trace":
			if !reflect.DeepEqual(clean[key], []string{"before [REDACTED]", "ordinary text"}) {
				t.Error("ordinary header values were not selectively redacted")
			}
		case "Content-Type":
			if !reflect.DeepEqual(clean[key], values) {
				t.Error("ordinary content type was altered")
			}
		default:
			if len(clean[key]) != len(values) {
				t.Errorf("%s value count changed", key)
			}
			for _, value := range clean[key] {
				if value != redacted {
					t.Errorf("%s was not fully redacted", key)
				}
			}
		}
	}
	clean["Content-Type"][0] = "modified"
	if !reflect.DeepEqual(headers, original) {
		t.Error("redaction modified the live header map or one of its values")
	}
	if got := RedactHeaders(nil); got != nil {
		t.Error("nil headers should stay nil")
	}
}

func TestRedactEntryURL(t *testing.T) {
	for _, tt := range []struct {
		name, url, want string
	}{
		{"userinfo", "https://user:pass%40word@192.0.2.10:8443/resource", "https://[REDACTED]@192.0.2.10:8443/resource"},
		{"query parameters", "/resource?API_KEY=one&apikey=two&ToKeN=three&password=four&secret=five&token=six&csrf_token=visible#section",
			"/resource?API_KEY=[REDACTED]&apikey=[REDACTED]&ToKeN=[REDACTED]&password=[REDACTED]&secret=[REDACTED]&token=[REDACTED]&csrf_token=visible#section"},
		{"encoded query name", "/resource?%74oken=one%26two&other=keep%20me", "/resource?%74oken=[REDACTED]&other=keep%20me"},
		{"no credentials", "https://192.0.2.10/user@resource?csrf_token=visible&next=?token=visible#?secret=visible",
			"https://192.0.2.10/user@resource?csrf_token=visible&next=?token=visible#?secret=visible"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			entry := types.AuditEntry{URL: tt.url}
			RedactEntry(&entry)
			if entry.URL != tt.want {
				t.Error("URL redaction did not mask only the expected credentials")
			}
			RedactEntry(&entry)
			if entry.URL != tt.want {
				t.Error("a second pass changed the redacted URL")
			}
		})
	}
}

func TestRedactEntry(t *testing.T) {
	credential := "Bearer " + strings.Repeat("a", 24)
	entry := types.AuditEntry{
		URL: "/resource?access_token=fixture", Error: "error " + credential,
		RequestBody: credential, ResponseBody: credential, LLMReason: credential,
		RequestHeaders:  http.Header{"Authorization": {"Basic fixture"}},
		ResponseHeaders: http.Header{"Set-Cookie": {"session=fixture"}},
	}
	RedactEntry(&entry)
	if entry.URL != "/resource?access_token=[REDACTED]" || entry.Error != "error [REDACTED]" ||
		entry.RequestBody != redacted || entry.ResponseBody != redacted || entry.LLMReason != redacted ||
		entry.RequestHeaders.Get("Authorization") != redacted || entry.ResponseHeaders.Get("Set-Cookie") != redacted {
		t.Error("audit entry retained a secret")
	}
}
