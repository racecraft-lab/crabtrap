package approval

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brexhq/CrabTrap/internal/audit"
	"github.com/brexhq/CrabTrap/internal/judge"
	"github.com/brexhq/CrabTrap/pkg/types"
)

// contextKey is an unexported type for context keys in this package.
type contextKey string

// ContextKeyUserID is the context key used to pass the gateway user ID into CheckApproval.
const ContextKeyUserID contextKey = "user_id"

// ContextKeyLLMPolicy is the context key used to pass the per-user LLMPolicy into CheckApproval.
const ContextKeyLLMPolicy contextKey = "llm_policy"

// ContextKeyOriginalHeaders carries the request headers for the LLM judge evaluation.
const ContextKeyOriginalHeaders contextKey = "original_headers"

// ContextKeyOriginalBody carries the request body for the LLM judge evaluation.
const ContextKeyOriginalBody contextKey = "original_body"

// ContextKeyBufferedBody carries the raw request body bytes already buffered by
// the proxy. When present, CheckApproval must not read req.Body again because
// large uploads may still have an unread streaming tail attached to req.Body.
const ContextKeyBufferedBody contextKey = "buffered_body"

// DecisionObserver is notified about the final approval decision and the
// end-to-end pipeline latency. Implementations must be safe for concurrent
// use. The hook is optional: a nil observer disables recording. Kept as a
// small interface to avoid a dependency on internal/metrics from the approval
// package.
//
// Fires only on successful (non-error) returns from CheckApproval; malformed
// requests that error out before a decision is reached are excluded from both
// counter and histogram.
type DecisionObserver interface {
	OnApprovalDecision(outcome, mode string)
	OnApprovalLatency(mode, outcome string, d time.Duration)
}

// Manager orchestrates the approval decision flow
type Manager struct {
	judge        judge.Evaluator // nil if LLM mode disabled
	mode         string          // "llm" | "passthrough" | "rules"
	fallbackMode string          // "deny" | "passthrough"

	observer DecisionObserver
}

// NewManager creates a new approval manager.
func NewManager() *Manager {
	return &Manager{
		mode: "llm",
	}
}

// SetMode configures the approval mode used by CheckApproval.
func (m *Manager) SetMode(mode string) {
	if mode == "" {
		mode = "llm"
	}
	m.mode = mode
}

// SetJudge configures the request evaluator (LLM judge, Jev cascade evaluator, etc.)
// and switches the manager to the given mode. A nil pointer (e.g. a nil
// *judge.LLMJudge) is treated as no judge, so requests use the fallback
// instead of panicking.
func (m *Manager) SetJudge(j judge.Evaluator, mode, fallbackMode string) {
	if j != nil {
		if v := reflect.ValueOf(j); v.Kind() == reflect.Pointer && v.IsNil() {
			j = nil
		}
	}
	m.judge = j
	m.SetMode(mode)
	m.fallbackMode = fallbackMode
}

// SetObserver attaches an optional observer that receives each decision. Must
// be called before the manager starts handling traffic; not intended for
// concurrent reconfiguration.
func (m *Manager) SetObserver(obs DecisionObserver) {
	m.observer = obs
}

// CheckApproval checks if a request should be allowed.
// In "llm" mode a request that misses static rules can be evaluated by the judge.
// In "passthrough" mode every request is auto-approved.
// In "rules" mode static rules decide and requests without a match are denied.
func (m *Manager) CheckApproval(ctx context.Context, req *http.Request, requestID string, apiInfo *types.APIInfo) (types.ApprovalDecision, []byte, error) {
	start := time.Now()
	decision, body, err := m.checkApproval(ctx, req, requestID, apiInfo)
	if m.observer != nil && err == nil {
		outcome := string(decision.Decision)
		m.observer.OnApprovalDecision(outcome, m.mode)
		m.observer.OnApprovalLatency(m.mode, outcome, time.Since(start))
	}
	return decision, body, err
}

func (m *Manager) checkApproval(ctx context.Context, req *http.Request, requestID string, apiInfo *types.APIInfo) (types.ApprovalDecision, []byte, error) {
	if m.mode == "passthrough" {
		return types.ApprovalDecision{
			Decision:   types.DecisionAllow,
			ApprovedBy: "passthrough",
			Channel:    "passthrough",
			Reason:     "passthrough mode",
		}, nil, nil
	}
	if m.mode == "rules" {
		return checkApprovalRules(ctx, req)
	}
	if m.judge != nil {
		return m.checkApprovalLLM(ctx, req, requestID, apiInfo)
	}
	return types.ApprovalDecision{
		Decision:   types.DecisionDeny,
		ApprovedBy: "system",
		Channel:    "system",
		Reason:     "llm judge not configured",
	}, nil, nil
}

func checkApprovalRules(ctx context.Context, req *http.Request) (types.ApprovalDecision, []byte, error) {
	body, err := requestBodyForApproval(ctx, req)
	if err != nil {
		return types.ApprovalDecision{}, nil, err
	}

	policy, _ := ctx.Value(ContextKeyLLMPolicy).(*types.LLMPolicy)
	if decision, matched := matchStaticRules(policy, req, true); matched {
		return staticRuleDecision(decision, policy.ID, "static-rule", "rules"), body, nil
	}
	return types.ApprovalDecision{
		Decision:   types.DecisionDeny,
		ApprovedBy: "rules",
		Channel:    "rules",
		Reason:     "no static rule matched",
	}, body, nil
}

// checkApprovalLLM evaluates the request with the LLM judge.
func (m *Manager) checkApprovalLLM(ctx context.Context, req *http.Request, requestID string, apiInfo *types.APIInfo) (types.ApprovalDecision, []byte, error) {
	body, err := requestBodyForApproval(ctx, req)
	if err != nil {
		return types.ApprovalDecision{}, nil, err
	}

	// Retrieve LLM policy from context (set by the proxy handler per-user).
	policy, _ := ctx.Value(ContextKeyLLMPolicy).(*types.LLMPolicy)

	if decision, matched := matchStaticRules(policy, req, false); matched {
		return staticRuleDecision(decision, policy.ID, "llm-static-rule", "llm"), body, nil
	}

	if policy == nil || policy.Prompt == "" {
		slog.Debug("LLM mode: no policy in context, using fallback", "request_id", requestID, "fallback", m.fallbackMode)
		return m.llmFallback(ctx, req, requestID, apiInfo, body)
	}

	// Use the original headers/body for LLM evaluation so proxy-internal mutations are not leaked to the judge.
	evalHeaders, _ := ctx.Value(ContextKeyOriginalHeaders).(http.Header)
	if evalHeaders == nil {
		evalHeaders = req.Header
	}
	evalBody, _ := ctx.Value(ContextKeyOriginalBody).([]byte)
	if evalBody == nil {
		evalBody = body
	}

	result, judgeErr := m.judge.Evaluate(ctx, req.Method, req.URL.String(), evalHeaders, string(evalBody), *policy)
	if judgeErr != nil {
		slog.Error("LLM judge error, using fallback", "request_id", requestID, "error", judgeErr, "fallback", m.fallbackMode)
		ad, b, err := m.llmFallback(ctx, req, requestID, apiInfo, body)
		ad.LLMPolicyID = policy.ID
		if result.Model != "" {
			ad.LLMResponse = judgeResultToLLMResponse(result, judgeErr)
		}
		return ad, b, err
	}

	llmResp := judgeResultToLLMResponse(result, nil)
	approvedBy := result.DecidedBy
	if approvedBy == "" {
		approvedBy = "llm"
	}
	switch result.Decision {
	case types.DecisionAllow:
		return types.ApprovalDecision{
			Decision:    types.DecisionAllow,
			ApprovedBy:  approvedBy,
			Channel:     "llm",
			Reason:      result.Reason,
			LLMPolicyID: policy.ID,
			LLMResponse: llmResp,
		}, body, nil
	case types.DecisionDeny:
		return types.ApprovalDecision{
			Decision:    types.DecisionDeny,
			ApprovedBy:  approvedBy,
			Channel:     "llm",
			Reason:      result.Reason,
			LLMPolicyID: policy.ID,
			LLMResponse: llmResp,
		}, body, nil
	default:
		slog.Warn("LLM judge returned unexpected decision, using fallback", "request_id", requestID, "decision", result.Decision, "fallback", m.fallbackMode)
		ad, b, err := m.llmFallback(ctx, req, requestID, apiInfo, body)
		ad.LLMPolicyID = policy.ID
		ad.LLMResponse = llmResp
		return ad, b, err
	}
}

// requestBodyForApproval returns request bytes for policy checks and for callers
// that need to replay the request upstream. If the proxy already buffered the
// request prefix, use that copy and leave req.Body untouched so large uploads
// can continue streaming after approval.
func requestBodyForApproval(ctx context.Context, req *http.Request) ([]byte, error) {
	if body, ok := ctx.Value(ContextKeyBufferedBody).([]byte); ok {
		return body, nil
	}

	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(req.Body)
		if err != nil {
			return nil, fmt.Errorf("failed to read request body: %w", err)
		}
		req.Body.Close()
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	return body, nil
}

// llmFallback handles the case where the LLM judge is unavailable or returns no valid decision.
func (m *Manager) llmFallback(ctx context.Context, req *http.Request, requestID string, apiInfo *types.APIInfo, body []byte) (types.ApprovalDecision, []byte, error) {
	if m.fallbackMode == "passthrough" {
		slog.Warn("SECURITY EVALUATION SKIPPED: LLM judge unavailable, request auto-approved via passthrough fallback", "request_id", requestID, "method", req.Method, "url", audit.RedactURL(req.URL.String()))
		return types.ApprovalDecision{
			Decision:   types.DecisionAllow,
			ApprovedBy: "llm-fallback",
			Channel:    "llm",
			Reason:     "llm judge unavailable, passthrough",
		}, body, nil
	}

	// Default: deny the request when the LLM judge is unavailable.
	return types.ApprovalDecision{
		Decision:   types.DecisionDeny,
		ApprovedBy: "llm-fallback",
		Channel:    "llm",
		Reason:     "llm judge unavailable",
	}, body, nil
}

// UsesLLM reports whether approvals are currently routed through the LLM judge.
func (m *Manager) UsesLLM() bool {
	return m.mode == "llm" && m.judge != nil
}

// UsesPassthrough reports whether approvals are bypassed by configuration.
func (m *Manager) UsesPassthrough() bool {
	return m.mode == "passthrough"
}

// matchStaticRules selects a matching deny rule ahead of any matching allow rule.
// Legacy LLM mode treats any matching non-deny action as allow.
func matchStaticRules(policy *types.LLMPolicy, req *http.Request, requireExplicitAllow bool) (types.DecisionType, bool) {
	if policy == nil {
		return "", false
	}
	var decision types.DecisionType
	for _, rule := range policy.StaticRules {
		if !staticRuleMatches(rule, req) {
			continue
		}
		if rule.Action == "deny" {
			return types.DecisionDeny, true
		}
		if rule.Action == "allow" || !requireExplicitAllow {
			decision = types.DecisionAllow
		}
	}
	return decision, decision != ""
}

func staticRuleDecision(decision types.DecisionType, policyID, approvedBy, channel string) types.ApprovalDecision {
	return types.ApprovalDecision{
		Decision:    decision,
		ApprovedBy:  approvedBy,
		Channel:     channel,
		Reason:      "matched static " + strings.ToLower(string(decision)) + " rule",
		LLMPolicyID: policyID,
	}
}

// staticRuleMatches reports whether the given rule matches req.
func staticRuleMatches(rule types.StaticRule, req *http.Request) bool {
	if req == nil || req.URL == nil {
		return false
	}
	return staticRuleMatchesURL(rule, req.Method, req.URL.String(), req.URL)
}

// staticRuleMatchesURL evaluates rule against a request method and URL.
// Allow rules use only the strict parsed matcher (case-sensitive request
// method, no userinfo, ASCII-only host folding, exact trailing dot), so a
// pattern without a host or with a wildcard port intentionally never matches
// as an allow rule. Deny rules match when either the original broad string
// matcher or the strict parsed matcher (ignoring userinfo, request-host
// trailing dots, and Unicode host case differences) matches, so no deny rule
// loses coverage and unparseable URLs (reqURL == nil) can still be denied.
func staticRuleMatchesURL(rule types.StaticRule, method, rawURL string, reqURL *url.URL) bool {
	isDeny := rule.Action == "deny"
	if !staticMethodMatches(rule.Methods, method, isDeny) {
		return false
	}
	if isDeny && broadURLMatches(rawURL, rule.URLPattern, rule.MatchType) {
		return true
	}
	return staticURLMatchesParsed(reqURL, rule.URLPattern, rule.MatchType, isDeny)
}

func staticMethodMatches(ruleMethods []string, reqMethod string, isDeny bool) bool {
	if len(ruleMethods) == 0 {
		return true
	}
	for _, m := range ruleMethods {
		if isDeny {
			// Both comparisons existed before (proxy and eval); keep every match.
			//lint:ignore SA6005 ToUpper equates a few letters that EqualFold does not
			if strings.EqualFold(m, reqMethod) || strings.ToUpper(m) == strings.ToUpper(reqMethod) {
				return true
			}
		} else if isASCII(m) && reqMethod == strings.ToUpper(m) {
			return true
		}
	}
	return false
}

// MatchesStaticRules returns whether the given method+URL matches any static rule,
// and if so, the action of the winning rule ("allow" or "deny"). Deny takes priority.
// Used by the eval runner to mirror production static-rule behaviour.
// If rawURL does not parse, allow rules never match, while deny rules can still
// match through the broad string matcher.
func MatchesStaticRules(method, rawURL string, rules []types.StaticRule) (matched bool, action string) {
	reqURL, err := url.Parse(rawURL)
	if err != nil {
		reqURL = nil
	}
	var hasAllow, hasDeny bool
	for _, rule := range rules {
		if staticRuleMatchesURL(rule, method, rawURL, reqURL) {
			if rule.Action == "deny" {
				hasDeny = true
			} else {
				hasAllow = true
			}
		}
	}
	if hasDeny {
		return true, "deny"
	}
	if hasAllow {
		return true, "allow"
	}
	return false, ""
}

// ValidateStaticRules returns an error if any rule is invalid.
func ValidateStaticRules(rules []types.StaticRule) error {
	for i, rule := range rules {
		if rule.URLPattern == "" {
			return fmt.Errorf("rule %d: url_pattern must not be empty", i)
		}
		switch rule.MatchType {
		case "prefix", "exact", "glob", "":
			// ok — "" defaults to prefix
		default:
			return fmt.Errorf("rule %d: invalid match_type %q: must be prefix, exact, or glob", i, rule.MatchType)
		}
		if rule.MatchType == "glob" {
			// Split scheme and authority with parseRulePattern so validation
			// and matching agree on where the authority ends (e.g. a "://"
			// inside a query does not skip the authority wildcard check).
			pat, _ := parseRulePattern(rule.URLPattern)
			pattern := pat.authority + pat.tail

			// Compile-check the pattern (operates on scheme-stripped form for correct semantics)
			if _, err := globToRegexp(pattern); err != nil {
				return fmt.Errorf("rule %d: invalid glob pattern %q: %w", i, rule.URLPattern, err)
			}

			// Reject glob patterns with unsafe wildcards in the authority portion.
			// - "*." at position 0 is OK (multi-label subdomain form, e.g. "*.github.com/*")
			// - "*." at any other position is UNSAFE (e.g. "api.*.com/*" matches "api.github.com.evil.com")
			// - Bare "*" anywhere in authority is UNSAFE (e.g. "api.github.com*/*")
			authority := pat.authority
			for pos := 0; pos < len(authority); pos++ {
				if authority[pos] == '*' {
					if pos+1 < len(authority) && authority[pos+1] == '.' {
						// This is a "*." form. Only safe at position 0.
						if pos == 0 {
							continue // leading "*." is the safe subdomain wildcard
						}
						return fmt.Errorf("rule %d: glob pattern %q has '*.' at position %d in the authority; '*.' is only safe at the start (use '*.domain.com/*', not 'api.*.com/*')", i, rule.URLPattern, pos)
					}
					// Bare "*" (not followed by ".") in authority
					return fmt.Errorf("rule %d: glob pattern %q has a bare '*' at position %d in the authority that can cross host boundaries; use '*.domain.com/*' for subdomains or 'domain.com/*' for paths", i, rule.URLPattern, pos)
				}
			}
		}
		switch rule.Action {
		case "allow", "deny", "":
			// ok — "" defaults to allow
		default:
			return fmt.Errorf("rule %d: invalid action %q: must be allow or deny", i, rule.Action)
		}
	}
	return nil
}

// globRegexpCacheMaxSize is the maximum number of compiled regexps to cache.
// In practice the number of distinct glob patterns is small (set by admins),
// so 1024 is generous. When the cap is reached the entire cache is cleared
// — this is simpler than LRU and acceptable because a miss only costs one
// regexp.Compile call.
const globRegexpCacheMaxSize = 1024

// globCache is a bounded cache of compiled regexps keyed by glob pattern.
// Policies are immutable (only forked, never edited) so entries never need
// selective invalidation; the only eviction event is hitting the size cap.
var globCache = struct {
	sync.RWMutex
	m map[string]*regexp.Regexp
}{m: make(map[string]*regexp.Regexp)}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isURLDelim(b byte) bool {
	return b == '/' || b == '?' || b == '#'
}

func hasPrefixAtBoundary(s, prefix string) bool {
	if prefix == "" {
		return s == "" || isURLDelim(s[0])
	}
	if !strings.HasPrefix(s, prefix) {
		return false
	}
	if isURLDelim(prefix[len(prefix)-1]) {
		return true
	}
	rem := s[len(prefix):]
	return rem == "" || isURLDelim(rem[0])
}

// stripDefaultPort returns "" when port is the well-known default port for
// scheme (:443 for https, :80 for http), and port unchanged otherwise.
func stripDefaultPort(scheme, port string) string {
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		return ""
	}
	return port
}

// splitAuthorityHostPort splits a host[:port] authority (without userinfo)
// into host (with IPv6 brackets removed), port, and whether it was a bracketed
// IPv6 literal. Valid IPv6 literals are canonicalized so equivalent encodings
// compare equal.
func splitAuthorityHostPort(authority string) (host, port string, isIPv6, ok bool) {
	if authority == "" {
		return "", "", false, false
	}
	for i := 0; i < len(authority); i++ {
		c := authority[i]
		if c <= 0x20 || c == 0x7f || c == '@' || c == '/' || c == '?' || c == '#' || c == '\\' {
			return "", "", false, false
		}
	}

	if authority[0] == '[' {
		closeIdx := strings.IndexByte(authority, ']')
		if closeIdx < 2 {
			return "", "", false, false
		}
		host = authority[1:closeIdx]
		if strings.ContainsAny(host, "[]") {
			return "", "", false, false
		}
		rem := authority[closeIdx+1:]
		if rem != "" {
			if rem[0] != ':' {
				return "", "", false, false
			}
			port = rem[1:]
		}
		isIPv6 = true
	} else {
		if strings.ContainsAny(authority, "[]") {
			return "", "", false, false
		}
		var hasColon bool
		host, port, hasColon = strings.Cut(authority, ":")
		if host == "" || (hasColon && strings.Contains(port, ":")) {
			return "", "", false, false
		}
	}
	if port != "" && !isDigits(port) {
		return "", "", false, false
	}
	if isIPv6 {
		if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
			host = addr.String()
		}
	}
	return host, port, isIPv6, true
}

type parsedPattern struct {
	scheme       string
	hasAuthority bool
	authority    string
	host         string
	port         string
	isIPv6       bool
	tail         string
}

func parseRulePattern(pattern string) (parsedPattern, bool) {
	if pattern == "" {
		return parsedPattern{}, false
	}

	var p parsedPattern
	rest := pattern
	schemeValid := true
	if i := strings.Index(pattern, "://"); i >= 0 {
		firstDelim := strings.IndexAny(pattern, "/?#")
		if firstDelim < 0 || i < firstDelim {
			scheme := pattern[:i]
			if i > 0 && isASCII(scheme) {
				p.scheme = strings.ToLower(scheme)
			} else {
				schemeValid = false
			}
			rest = pattern[i+len("://"):]
			p.hasAuthority = true
		}
	}
	if !p.hasAuthority {
		if isURLDelim(pattern[0]) {
			p.tail = pattern
			return p, true
		}
		p.hasAuthority = true
	}

	if authorityEnd := strings.IndexAny(rest, "/?#"); authorityEnd < 0 {
		p.authority = rest
	} else {
		p.authority = rest[:authorityEnd]
		p.tail = rest[authorityEnd:]
	}

	if !schemeValid {
		return p, false
	}
	host, port, isIPv6, ok := splitAuthorityHostPort(p.authority)
	if !ok {
		return p, false
	}
	p.host = host
	p.port = stripDefaultPort(p.scheme, port)
	p.isIPv6 = isIPv6
	return p, true
}

// normalizeTail brings a path-query-fragment string to one spelling for allow
// rules. It decodes percent-escapes once. A byte whose escape changes the
// target ("/a%3Fb" is not "/a?b", "?a=1%26b" is not "?a=1&b"), a "*" and every
// non-ASCII byte become one private-use rune each. No rule text can equal such
// a rune by accident, and a glob cannot match a part of it. In a glob pattern a
// plain "*" stays the wildcard.
func normalizeTail(s string, isGlobPattern, isDeny bool) string {
	const inPath, inName, inOther = "%*/?#;\\", "%*&+#;=", "%*&+#;=/?\\"
	opaque := func(b byte) rune { return 0xE000 + rune(b) }
	var sb strings.Builder
	keep, inQuery := inPath, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				i += 2
				if v >= 0x80 || strings.IndexByte(keep, byte(v)) >= 0 {
					sb.WriteRune(opaque(byte(v)))
				} else {
					sb.WriteByte(byte(v))
				}
				continue
			}
		}
		switch {
		case c == '%' && keep != inPath && !isDeny: // malformed in a query: an allow rule needs the same spelling
			sb.WriteRune(0xE100)
			continue
		case c >= 0x80 || c == '%' || (c == '*' && !isGlobPattern): // a stray "%" means "%25"
			sb.WriteRune(opaque(c))
			continue
		case c == '#':
			keep, inQuery = inOther, false
		case (keep == inPath && c == '?') || (inQuery && (c == '&' || c == ';')):
			keep, inQuery = inName, true
		case inQuery && c == '=':
			keep = "%*&+#;" // "=" is plain text inside a query value
		}
		sb.WriteByte(c)
	}
	return sb.String()
}

func requestTail(u *url.URL, isDeny bool) string {
	tail := u.EscapedPath()
	if u.ForceQuery || u.RawQuery != "" {
		tail += "?" + u.RawQuery
	}
	if u.Fragment != "" {
		tail += "#" + u.EscapedFragment()
	}
	return normalizeTail(tail, false, isDeny)
}

func globComponentMatches(value, pattern string) bool {
	if !strings.Contains(pattern, "*") {
		return value == pattern
	}
	re, err := globToRegexp(pattern)
	if err != nil {
		return false
	}
	return re.MatchString(value)
}

// stripDefaultPortRaw removes the default port from a URL string so that
// "https://example.com:443/path" and "https://example.com/path" are treated
// identically. Only the two well-known defaults are stripped: :443 for https
// and :80 for http. This prevents false-negative rule matches when an HTTP
// client includes the redundant default port in the Host header.
func stripDefaultPortRaw(rawURL string) string {
	// Fast path: no port present at all.
	if !strings.Contains(rawURL, "://") {
		return rawURL
	}
	if strings.HasPrefix(rawURL, "https://") {
		// Remove :443 immediately after the host and before / or end-of-string.
		const prefix = "https://"
		rest := rawURL[len(prefix):]
		if i := strings.Index(rest, ":443"); i >= 0 {
			after := rest[i+4:]
			if after == "" || after[0] == '/' || after[0] == '?' || after[0] == '#' {
				return prefix + rest[:i] + after
			}
		}
	} else if strings.HasPrefix(rawURL, "http://") {
		const prefix = "http://"
		rest := rawURL[len(prefix):]
		if i := strings.Index(rest, ":80"); i >= 0 {
			after := rest[i+3:]
			if after == "" || after[0] == '/' || after[0] == '?' || after[0] == '#' {
				return prefix + rest[:i] + after
			}
		}
	}
	return rawURL
}

// lowerAuthority lowercases the scheme and host of a URL or URL-like pattern
// while leaving the path, query, and fragment untouched. Host names and
// schemes are case-insensitive, but paths and query strings are not, so only
// the authority may be folded. Any userinfo before "@" is preserved as-is.
// A bare pattern with no scheme (e.g. "example.com/*") is treated as
// starting with its authority.
func lowerAuthority(s string) string {
	schemeEnd := 0
	if i := strings.Index(s, "://"); i >= 0 {
		schemeEnd = i + len("://")
	}
	rest := s[schemeEnd:]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority := rest[:end]
	host := authority
	userinfo := ""
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo = authority[:at+1]
		host = authority[at+1:]
	}
	return strings.ToLower(s[:schemeEnd]) + userinfo + strings.ToLower(host) + rest[end:]
}

// broadURLMatches is the original string matcher, kept unchanged for deny rules
// so that no existing deny rule loses coverage. Allow rules never use it.
func broadURLMatches(urlStr, pattern, matchType string) bool {
	// Decode percent-encoding so that e.g. "/%61dmin" matches a rule for "/admin".
	// Use a single-pass decode only — do NOT decode recursively to prevent
	// double-encoding bypasses (e.g. "%2561" must decode to "%61", not "a").
	decoded, err := url.PathUnescape(urlStr)
	if err != nil {
		decoded = urlStr // fall back to raw string on decode error
	}

	// Host names are case-insensitive (RFC 4343), so fold the scheme and host
	// of both the URL and the pattern to lower case before comparing. Without
	// this a rule for "api.example.com" does not match a request to
	// "API.Example.com" even though both reach the same server. Only the
	// authority is folded; the path and query are left as-is because those
	// are case-sensitive.
	//
	// This runs before stripDefaultPortRaw because that function matches the
	// scheme case-sensitively, so an uppercase scheme would otherwise keep
	// its redundant default port.
	decoded = lowerAuthority(decoded)
	normalizedPattern := lowerAuthority(pattern)

	// Normalize away default ports so that e.g. "https://host:443/path"
	// matches a rule written as "https://host/path" and vice-versa.
	decoded = stripDefaultPortRaw(decoded)
	normalizedPattern = stripDefaultPortRaw(normalizedPattern)

	switch matchType {
	case "exact":
		return decoded == normalizedPattern
	case "glob":
		// Strip scheme (e.g. "https://") from both the URL and the pattern so
		// that patterns authored with or without a scheme behave identically.
		// The URL string reconstructed by the proxy always carries a scheme;
		// user-authored patterns may or may not.
		stripped := decoded
		if i := strings.Index(decoded, "://"); i >= 0 {
			stripped = decoded[i+3:]
		}
		patternForGlob := normalizedPattern
		if i := strings.Index(normalizedPattern, "://"); i >= 0 {
			patternForGlob = normalizedPattern[i+3:]
		}
		re, err := globToRegexp(patternForGlob)
		if err != nil {
			return false
		}
		return re.MatchString(stripped)
	default: // "prefix" and anything unrecognised
		if !strings.HasPrefix(decoded, normalizedPattern) {
			return false
		}
		// Require the match to end on an authority/path boundary so a rule for
		// "https://api.github.com" cannot match "https://api.github.com.evil.example"
		// or "https://api.github.com@evil.example". This prevents host-boundary bypass
		// where a static allow short-circuits the LLM judge.
		//
		// If the pattern already ends with an authority terminator ('/', '?', '#'),
		// then we're already past the authority boundary and any remainder is valid.
		// Otherwise, the remainder must be empty or start with an authority terminator.
		if len(normalizedPattern) > 0 {
			lastChar := normalizedPattern[len(normalizedPattern)-1]
			if lastChar == '/' || lastChar == '?' || lastChar == '#' {
				return true // pattern already past authority boundary
			}
		}
		rem := decoded[len(normalizedPattern):]
		return rem == "" || rem[0] == '/' || rem[0] == '?' || rem[0] == '#'
	}
}

// staticURLMatchesParsed matches a parsed URL against pattern using strict
// component semantics. Allow rules (isDeny == false) reject userinfo, non-ASCII
// hosts, trailing-dot host mismatches, patterns without a host (e.g. "https://"),
// and wildcard ports. For deny rules (isDeny == true), userinfo is ignored, a
// trailing dot on the request host is ignored, and host matching folds Unicode
// case lookalikes.
func staticURLMatchesParsed(u *url.URL, pattern, matchType string, isDeny bool) bool {
	if u == nil || u.Opaque != "" {
		return false
	}
	// Requests with userinfo never match allow rules. For deny rules, ignore
	// userinfo so credentials in the URL cannot dodge a deny rule targeting the
	// actual destination host.
	if !isDeny && u.User != nil {
		return false
	}

	pat, ok := parseRulePattern(pattern)
	if !ok {
		return false
	}

	if !isASCII(u.Scheme) {
		return false
	}
	reqScheme := strings.ToLower(u.Scheme)
	reqHasAuthority := u.Host != ""
	if reqHasAuthority != pat.hasAuthority {
		return false
	}

	var reqHost, reqPort string
	var reqIsIPv6 bool
	if reqHasAuthority {
		reqHost, reqPort, reqIsIPv6, ok = splitAuthorityHostPort(u.Host)
		if !ok {
			return false
		}
		reqPort = stripDefaultPort(reqScheme, reqPort)
	}

	var patHost string
	if pat.hasAuthority {
		if reqIsIPv6 != pat.isIPv6 {
			return false
		}
		if isDeny {
			if reqIsIPv6 {
				reqHost = strings.ToLower(reqHost)
				patHost = strings.ToLower(pat.host)
			} else {
				// Unicode case folding catches lookalikes such as Kelvin sign (U+212A -> k)
				// and long s (U+017F -> s) that IDNA/UTS46 maps to ASCII, and trimming a
				// single trailing dot on the request host prevents FQDN-form deny evasion.
				reqHost = strings.TrimSuffix(strings.ToLower(strings.ToUpper(reqHost)), ".")
				patHost = strings.ToLower(strings.ToUpper(pat.host))
			}
		} else {
			// Without an IDNA dependency, non-ASCII request hosts never match
			// allow rules; ASCII hosts use ASCII case folding only.
			if !isASCII(reqHost) || !isASCII(pat.host) {
				return false
			}
			reqHost = strings.ToLower(reqHost)
			patHost = strings.ToLower(pat.host)
		}
	}

	reqTail, patTail := requestTail(u, isDeny), normalizeTail(pat.tail, matchType == "glob", isDeny)

	if matchType == "glob" {
		if pat.hasAuthority && (reqPort != pat.port || !globComponentMatches(reqHost, patHost)) {
			return false
		}
		return globComponentMatches(reqTail, patTail)
	}
	if reqScheme != pat.scheme {
		return false
	}
	if pat.hasAuthority && (reqHost != patHost || reqPort != pat.port) {
		return false
	}
	if matchType == "exact" {
		return reqTail == patTail
	}
	return hasPrefixAtBoundary(reqTail, patTail)
}

// globToRegexp converts a glob pattern to a compiled regexp, caching the result.
// Three special rules apply:
//   - "*." matches any number of subdomain labels (including none), so "*.example.com"
//     also matches "example.com", "api.example.com", and "sub.api.example.com"
//   - "*" in the authority (before the first "/") is boundary-safe: it compiles to [^./:]*
//     so that "api.github.com*" cannot match "api.github.com.evil.example"
//   - "*" in the path/query (after the first "/") matches any sequence including "/"
func globToRegexp(pattern string) (*regexp.Regexp, error) {
	// Fast path: read lock only.
	globCache.RLock()
	if re, ok := globCache.m[pattern]; ok {
		globCache.RUnlock()
		return re, nil
	}
	globCache.RUnlock()

	// Slow path: compile the regexp, then store under write lock.
	var sb strings.Builder
	sb.WriteString("^")
	runes := []rune(pattern)
	inAuthority := true        // tracks whether we're in the authority (before first '/')
	atAuthorityStart := true   // true only for the very first character(s) of authority
	for i := 0; i < len(runes); i++ {
		c := runes[i]
		switch {
		case c == '/' || c == '?' || c == '#':
			// These characters mark the end of the authority portion.
			// Everything after is path, query, or fragment.
			inAuthority = false
			atAuthorityStart = false
			if strings.ContainsRune(`?`, c) {
				// '?' is a regex metacharacter, escape it
				sb.WriteRune('\\')
			}
			sb.WriteRune(c)
		case c == '*' && i+1 < len(runes) && runes[i+1] == '.':
			// "*." is the multi-label subdomain wildcard, but ONLY when at the START
			// of the authority (position 0). At position 0, "*.example.com" safely
			// matches "api.example.com" and "sub.api.example.com" but not
			// "api.example.com.evil.com". At any other position, "*." would allow
			// "api.*.com" to match "api.github.com.evil.com" if an attacker owns
			// evil.com and registers that subdomain.
			if inAuthority && atAuthorityStart {
				// Leading "*." → optional one-or-more subdomain labels.
				// [^./]+ excludes slashes so query-string injection like
				// evil.com/?x=api.google.com/y cannot match *.google.com/*.
				sb.WriteString(`(([^./]+\.)+)?`)
				i++ // skip the '.'
				// After the optional subdomain(s), we're positioned at the start of
				// the base domain. We're no longer at the authority start for purposes
				// of allowing another "*.".
				atAuthorityStart = false
			} else if inAuthority {
				// Mid-authority "*." is UNSAFE and should never match (validation rejects
				// it, but for defense-in-depth we compile it to match nothing useful).
				// Patterns like "api.*.com" or "*.*.com" can be abused to match across
				// domain boundaries via backtracking. Compile as just "\." (literal dot,
				// discarding the *), which makes "api.*.com" match "api..com" (double
				// dot), effectively matching nothing.
				sb.WriteString(`\.`)
				i++ // skip the '.'
				atAuthorityStart = false
			} else {
				// Path-position "*.": * matches anything, . is literal.
				sb.WriteString(`.*\.`)
				i++ // skip the '.'
			}
		case c == '*':
			if inAuthority {
				// In authority: bare * must not cross domain boundaries. Use [^./:]*
				// to exclude dots (domain separators), slashes (authority terminator),
				// and colons (port delimiter). This prevents "api.github.com*" from
				// matching "api.github.com.evil.example".
				sb.WriteString(`[^./:]*`)
				atAuthorityStart = false
			} else {
				// In path/query/fragment: * can match any sequence including '/'.
				sb.WriteString(`.*`)
			}
		case strings.ContainsRune(`\.+?()[]{}^$|`, c):
			sb.WriteRune('\\')
			sb.WriteRune(c)
			atAuthorityStart = false
		default:
			sb.WriteRune(c)
			atAuthorityStart = false
		}
	}
	sb.WriteString("$")
	re, err := regexp.Compile(sb.String())
	if err != nil {
		return nil, err
	}

	globCache.Lock()
	// Re-check: another goroutine may have inserted while we compiled.
	if existing, ok := globCache.m[pattern]; ok {
		globCache.Unlock()
		return existing, nil
	}
	// Evict all entries when the cache is full. This is simple, correct,
	// and sufficient because glob patterns change rarely (admin-only).
	if len(globCache.m) >= globRegexpCacheMaxSize {
		globCache.m = make(map[string]*regexp.Regexp)
	}
	globCache.m[pattern] = re
	globCache.Unlock()
	return re, nil
}


// judgeResultToLLMResponse converts a JudgeResult to a types.LLMResponse.
func judgeResultToLLMResponse(r judge.JudgeResult, err error) *types.LLMResponse {
	lr := &types.LLMResponse{
		Model:        r.Model,
		DurationMs:   r.DurationMs,
		InputTokens:  r.InputTokens,
		OutputTokens: r.OutputTokens,
		RawOutput:    r.RawOutput,
	}
	if err != nil {
		lr.Result = "error"
		if lr.RawOutput == "" {
			lr.RawOutput = err.Error()
		}
	} else {
		lr.Result = "success"
		lr.Decision = string(r.Decision)
		lr.Reason = r.Reason
	}
	return lr
}
