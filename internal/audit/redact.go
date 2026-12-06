package audit

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/brexhq/CrabTrap/pkg/types"
)

const redacted = "[REDACTED]"

var credentialHeaders = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
	"x-api-key":           true,
	"x-auth-token":        true,
	"api-key":             true,
}

var credentialHeaderFragments = [...]string{"token", "secret", "api-key", "apikey", "password"}

type secretPattern struct {
	expression  *regexp.Regexp
	replacement string
	markers     []string
	foldCase    bool
}

var tokenFieldMarkers = []string{"refresh_token", "access_token", "client_secret"}
var urlUserinfo = regexp.MustCompile(`^((?:[A-Za-z][A-Za-z0-9+.-]*:)?//)[^/?#]+@`)
var embeddedURL = regexp.MustCompile(`['(]?(?:[A-Za-z][A-Za-z0-9+.-]*:)?/[^\s"<>\\\x60]+`)

// Match named fields before standalone secrets so the complete value is
// removed even when it contains another pinned pattern.
var secretPatterns = [...]secretPattern{
	// A value escape starts with one backslash in plain JSON and two in nested JSON.
	{regexp.MustCompile(`(\\?"(?:refresh_token|access_token|client_secret)\\?"\s*:\s*)` +
		`(?:(?P<plain>")(?:[^"\\]|\\.)*"|(?P<nested>\\")(?:[^"\\]|\\\\(?:[^"\\]|\\"|\\\\))*\\")`),
		`${1}${plain}${nested}` + redacted + `${plain}${nested}`, tokenFieldMarkers, false},
	{regexp.MustCompile(`\b(refresh_token|access_token|client_secret)=[^&\s"]+`), "${1}=" + redacted, tokenFieldMarkers, false},
	{regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/-]+=*`), redacted, []string{"bearer"}, true},
	{regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}`), redacted, []string{"xox"}, false},
	{regexp.MustCompile(`\bxapp-\d-[A-Za-z0-9-]{10,}`), redacted, []string{"xapp-"}, false},
	{regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}`), redacted, []string{"sk-"}, false},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), redacted, []string{"eyJ"}, false},
}

// mayMatch skips a regex search when its required literal is absent.
func (pattern secretPattern) mayMatch(text string) bool {
	if pattern.foldCase {
		text = strings.ToLower(text)
	}
	for _, marker := range pattern.markers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// IsCredentialHeader reports whether audit output should mask all values of a header.
func IsCredentialHeader(name string) bool {
	name = strings.ToLower(name)
	if credentialHeaders[name] {
		return true
	}
	for _, fragment := range credentialHeaderFragments {
		if strings.Contains(name, fragment) {
			return true
		}
	}
	return false
}

// RedactHeaders copies the headers and masks credentials and pinned secret patterns.
func RedactHeaders(headers http.Header) http.Header {
	clean := headers.Clone()
	for name, values := range clean {
		isCredential := IsCredentialHeader(name)
		name = strings.ToLower(name)
		isURL := name == "location" || name == "referer" || name == "content-location"
		for i, value := range values {
			switch {
			case isCredential:
				values[i] = redacted
			case isURL:
				values[i] = RedactURL(value)
			default:
				values[i] = RedactText(value)
			}
		}
	}
	return clean
}

// RedactText masks credentials in embedded URLs and pinned secret patterns.
func RedactText(text string) string {
	if strings.Contains(text, "/") && strings.ContainsAny(text, "?@") {
		text = embeddedURL.ReplaceAllStringFunc(text, redactEmbeddedURL)
	}
	for _, pattern := range secretPatterns {
		if pattern.mayMatch(text) && pattern.expression.MatchString(text) {
			text = pattern.expression.ReplaceAllString(text, pattern.replacement)
		}
	}
	return text
}

func redactEmbeddedURL(rawURL string) string {
	// Preserve prose delimiters while allowing them inside URLs.
	var open, close string
	switch rawURL[0] {
	case '(':
		open, close = "(", ")"
	case '\'':
		open, close = "'", "'"
	}
	rawURL = strings.TrimPrefix(rawURL, open)
	rawURL, closed := strings.CutSuffix(rawURL, close)
	if !closed {
		close = ""
	}
	return open + redactURLCredentials(rawURL) + close
}

// RedactURL masks URL credentials and pinned secret patterns for logging.
func RedactURL(rawURL string) string {
	return RedactText(redactURLCredentials(rawURL))
}

// Work on the raw URL so malformed escapes in parse errors can still be masked.
func redactURLCredentials(rawURL string) string {
	rawURL = urlUserinfo.ReplaceAllString(rawURL, "${1}"+redacted+"@")
	queryEnd := strings.IndexByte(rawURL, '#')
	if queryEnd < 0 {
		queryEnd = len(rawURL)
	}
	base, query, hasQuery := strings.Cut(rawURL[:queryEnd], "?")
	if !hasQuery {
		return rawURL
	}

	// Keep the original query order, spelling, and encoding.
	parameters := strings.Split(query, "&")
	for i, parameter := range parameters {
		key, _, hasValue := strings.Cut(parameter, "=")
		if !hasValue {
			continue
		}
		name, err := url.QueryUnescape(key)
		if err != nil {
			continue
		}
		switch strings.ToLower(name) {
		case "api_key", "apikey", "token", "password", "secret":
			parameters[i] = key + "=" + redacted
		}
	}
	return base + "?" + strings.Join(parameters, "&") + rawURL[queryEnd:]
}

// RedactEntry sanitizes an audit copy before it is persisted or broadcast.
func RedactEntry(entry *types.AuditEntry) {
	entry.RequestHeaders = RedactHeaders(entry.RequestHeaders)
	entry.ResponseHeaders = RedactHeaders(entry.ResponseHeaders)
	entry.RequestBody = RedactText(entry.RequestBody)
	entry.ResponseBody = RedactText(entry.ResponseBody)
	entry.URL = RedactURL(entry.URL)
	entry.Error = RedactText(entry.Error)
	entry.LLMReason = RedactText(entry.LLMReason)
}
