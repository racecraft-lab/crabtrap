package approval

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/brexhq/CrabTrap/internal/judge"
	"github.com/brexhq/CrabTrap/internal/llm"
	"github.com/brexhq/CrabTrap/pkg/types"
)

func newLLMManager(t *testing.T, j *judge.LLMJudge, fallback string) *Manager {
	t.Helper()
	m := NewManager()
	m.SetJudge(j, "llm", fallback)
	return m
}

func allowJudge() *judge.LLMJudge {
	return judge.NewLLMJudge(&llm.TestAdapter{Fn: func(req llm.Request) (llm.Response, error) {
		return llm.Response{Text: `{"decision":"ALLOW","reason":"looks fine"}`}, nil
	}})
}

func denyJudge() *judge.LLMJudge {
	return judge.NewLLMJudge(&llm.TestAdapter{Fn: func(req llm.Request) (llm.Response, error) {
		return llm.Response{Text: `{"decision":"DENY","reason":"not permitted"}`}, nil
	}})
}

func errorJudge(err error) *judge.LLMJudge {
	return judge.NewLLMJudge(&llm.TestAdapter{Fn: func(req llm.Request) (llm.Response, error) {
		return llm.Response{}, err
	}})
}

func countingJudge(decision string, count *int) *judge.LLMJudge {
	return judge.NewLLMJudge(&llm.TestAdapter{Fn: func(req llm.Request) (llm.Response, error) {
		*count++
		return llm.Response{Text: `{"decision":"` + decision + `","reason":"ok"}`}, nil
	}})
}

func policyCtx(prompt string) context.Context {
	return context.WithValue(context.Background(), ContextKeyLLMPolicy, &types.LLMPolicy{Prompt: prompt})
}

func policyCtxWithID(id, prompt string) context.Context {
	return context.WithValue(context.Background(), ContextKeyLLMPolicy, &types.LLMPolicy{ID: id, Prompt: prompt})
}

func TestLLMJudgeAllow(t *testing.T) {
	manager := newLLMManager(t, allowJudge(), "deny")

	req, _ := http.NewRequest("GET", "https://api.example.com/repos", nil)
	ctx := policyCtx("Allow read-only GitHub access")

	decision, _, err := manager.CheckApproval(ctx, req, "req_llm_allow", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Decision != types.DecisionAllow {
		t.Errorf("expected ALLOW, got %v", decision.Decision)
	}
	if decision.Channel != "llm" {
		t.Errorf("expected channel=llm, got %q", decision.Channel)
	}
	if decision.ApprovedBy != "llm" {
		t.Errorf("expected approvedBy=llm, got %q", decision.ApprovedBy)
	}
}

func TestLLMJudgeDeny(t *testing.T) {
	manager := newLLMManager(t, denyJudge(), "deny")

	req, _ := http.NewRequest("POST", "https://api.example.com/repos", bytes.NewReader([]byte(`{}`)))
	ctx := policyCtx("Allow read-only GitHub access")

	decision, _, err := manager.CheckApproval(ctx, req, "req_llm_deny", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Decision != types.DecisionDeny {
		t.Errorf("expected DENY, got %v", decision.Decision)
	}
	if decision.Channel != "llm" {
		t.Errorf("expected channel=llm, got %q", decision.Channel)
	}
}

func TestLLMJudgeNoCaching(t *testing.T) {
	callCount := 0
	manager := newLLMManager(t, countingJudge("ALLOW", &callCount), "deny")

	ctx := policyCtx("test policy")
	body := []byte(`{"action":"read"}`)

	for i := 0; i < 3; i++ {
		req, _ := http.NewRequest("POST", "https://api.example.com/data", bytes.NewReader(body))
		decision, _, err := manager.CheckApproval(ctx, req, "req_nocache", nil)
		if err != nil {
			t.Fatalf("unexpected error on call %d: %v", i, err)
		}
		if decision.Decision != types.DecisionAllow {
			t.Errorf("call %d: expected ALLOW, got %v", i, decision.Decision)
		}
	}

	// LLM should be called every time (no caching)
	if callCount != 3 {
		t.Errorf("expected judge called 3 times (no caching), got %d", callCount)
	}
}

func TestLLMJudgeFallbackDenyOnError(t *testing.T) {
	manager := newLLMManager(t, errorJudge(errors.New("network error")), "deny")

	req, _ := http.NewRequest("POST", "https://api.example.com/data", bytes.NewReader([]byte(`{}`)))
	ctx := policyCtx("test policy")

	decision, _, err := manager.CheckApproval(ctx, req, "req_fallback_deny", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Decision != types.DecisionDeny {
		t.Errorf("expected DENY on error with fallback=deny, got %v", decision.Decision)
	}
}

func TestLLMJudgeFallbackPassthroughOnError(t *testing.T) {
	manager := newLLMManager(t, errorJudge(errors.New("network error")), "passthrough")

	req, _ := http.NewRequest("POST", "https://api.example.com/data", bytes.NewReader([]byte(`{}`)))
	ctx := policyCtx("test policy")

	decision, _, err := manager.CheckApproval(ctx, req, "req_fallback_passthrough", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Decision != types.DecisionAllow {
		t.Errorf("expected ALLOW on error with fallback=passthrough, got %v", decision.Decision)
	}
	if decision.ApprovedBy != "llm-fallback" {
		t.Errorf("expected approvedBy=llm-fallback, got %q", decision.ApprovedBy)
	}
}

func TestLLMJudgeNoPromptFallbackDeny(t *testing.T) {
	manager := newLLMManager(t, allowJudge(), "deny")

	req, _ := http.NewRequest("POST", "https://api.example.com/data", bytes.NewReader([]byte(`{}`)))
	// No policy in context

	decision, _, err := manager.CheckApproval(context.Background(), req, "req_no_prompt", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Decision != types.DecisionDeny {
		t.Errorf("expected DENY when no policy and fallback=deny, got %v", decision.Decision)
	}
}

func TestLLMJudgeNoPromptFallbackPassthrough(t *testing.T) {
	manager := newLLMManager(t, allowJudge(), "passthrough")

	req, _ := http.NewRequest("POST", "https://api.example.com/data", bytes.NewReader([]byte(`{}`)))

	decision, _, err := manager.CheckApproval(context.Background(), req, "req_no_prompt_passthrough", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Decision != types.DecisionAllow {
		t.Errorf("expected ALLOW when no policy and fallback=passthrough, got %v", decision.Decision)
	}
	if decision.ApprovedBy != "llm-fallback" {
		t.Errorf("expected approvedBy=llm-fallback, got %q", decision.ApprovedBy)
	}
}

func TestLLMJudgeGETAlsoEvaluated(t *testing.T) {
	callCount := 0
	manager := newLLMManager(t, countingJudge("ALLOW", &callCount), "deny")

	ctx := policyCtx("Allow GET")
	req, _ := http.NewRequest("GET", "https://api.example.com/repos", nil)

	decision, _, err := manager.CheckApproval(ctx, req, "req_get_llm", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Channel != "llm" {
		t.Errorf("expected GET to go through LLM judge, got channel=%q", decision.Channel)
	}
	if callCount != 1 {
		t.Errorf("expected judge called once for GET, got %d", callCount)
	}
}

func TestLLMJudgeFallbackDenyOnError_SetsLLMPolicyID(t *testing.T) {
	manager := newLLMManager(t, errorJudge(errors.New("network error")), "deny")

	req, _ := http.NewRequest("POST", "https://api.example.com/data", bytes.NewReader([]byte(`{}`)))
	ctx := policyCtxWithID("llmpol_test123", "test policy")

	decision, _, err := manager.CheckApproval(ctx, req, "req_fallback_policy_id", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.LLMPolicyID != "llmpol_test123" {
		t.Errorf("LLMPolicyID: want %q, got %q", "llmpol_test123", decision.LLMPolicyID)
	}
}

func TestLLMJudgeFallbackPassthroughOnError_SetsLLMPolicyID(t *testing.T) {
	manager := newLLMManager(t, errorJudge(errors.New("network error")), "passthrough")

	req, _ := http.NewRequest("GET", "https://api.example.com/data", nil)
	ctx := policyCtxWithID("llmpol_test456", "test policy")

	decision, _, err := manager.CheckApproval(ctx, req, "req_fallback_passthrough_policy_id", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.LLMPolicyID != "llmpol_test456" {
		t.Errorf("LLMPolicyID: want %q, got %q", "llmpol_test456", decision.LLMPolicyID)
	}
}

// ---- Passthrough rule tests ----

func policyCtxWithRules(id, prompt string, rules []types.StaticRule) context.Context {
	return context.WithValue(context.Background(), ContextKeyLLMPolicy, &types.LLMPolicy{
		ID:          id,
		Prompt:      prompt,
		StaticRules: rules,
	})
}

func TestStaticRule_AllowMatchingRequestSkipsJudge(t *testing.T) {
	callCount := 0
	manager := newLLMManager(t, countingJudge("ALLOW", &callCount), "deny")

	rules := []types.StaticRule{{Methods: []string{"GET"}, URLPattern: "https://api.example.com/", MatchType: "prefix", Action: "allow"}}
	ctx := policyCtxWithRules("llmpol_pt1", "test", rules)
	req, _ := http.NewRequest("GET", "https://api.example.com/repos", nil)

	decision, _, err := manager.CheckApproval(ctx, req, "req_pt_skip", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Decision != types.DecisionAllow {
		t.Errorf("expected ALLOW, got %v", decision.Decision)
	}
	if decision.Channel != "llm" {
		t.Errorf("expected channel=llm, got %q", decision.Channel)
	}
	if decision.ApprovedBy != "llm-static-rule" {
		t.Errorf("expected approvedBy=llm-static-rule, got %q", decision.ApprovedBy)
	}
	if decision.LLMPolicyID != "llmpol_pt1" {
		t.Errorf("LLMPolicyID: want %q, got %q", "llmpol_pt1", decision.LLMPolicyID)
	}
	if callCount != 0 {
		t.Errorf("expected judge not called, got %d calls", callCount)
	}
}

func TestStaticRule_DenyMatchingRequestBlocksWithoutJudge(t *testing.T) {
	callCount := 0
	manager := newLLMManager(t, countingJudge("ALLOW", &callCount), "deny")

	rules := []types.StaticRule{{Methods: []string{"DELETE"}, URLPattern: "https://api.example.com/", MatchType: "prefix", Action: "deny"}}
	ctx := policyCtxWithRules("llmpol_deny1", "test", rules)
	req, _ := http.NewRequest("DELETE", "https://api.example.com/repos/1", nil)

	decision, _, err := manager.CheckApproval(ctx, req, "req_deny_skip", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Decision != types.DecisionDeny {
		t.Errorf("expected DENY, got %v", decision.Decision)
	}
	if decision.ApprovedBy != "llm-static-rule" {
		t.Errorf("expected approvedBy=llm-static-rule, got %q", decision.ApprovedBy)
	}
	if callCount != 0 {
		t.Errorf("expected judge not called, got %d calls", callCount)
	}
}

func TestStaticRule_DenyWinsOverAllow(t *testing.T) {
	callCount := 0
	manager := newLLMManager(t, countingJudge("ALLOW", &callCount), "deny")

	// Both rules match — deny must win
	rules := []types.StaticRule{
		{Methods: []string{"GET"}, URLPattern: "https://api.example.com/", MatchType: "prefix", Action: "allow"},
		{Methods: []string{"GET"}, URLPattern: "https://api.example.com/danger", MatchType: "prefix", Action: "deny"},
	}
	ctx := policyCtxWithRules("llmpol_deny2", "test", rules)
	req, _ := http.NewRequest("GET", "https://api.example.com/danger/sensitive", nil)

	decision, _, err := manager.CheckApproval(ctx, req, "req_deny_wins", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Decision != types.DecisionDeny {
		t.Errorf("expected DENY (deny takes priority), got %v", decision.Decision)
	}
	if callCount != 0 {
		t.Errorf("expected judge not called, got %d calls", callCount)
	}
}

func TestStaticRule_NonMatchingMethodGoesToJudge(t *testing.T) {
	callCount := 0
	manager := newLLMManager(t, countingJudge("ALLOW", &callCount), "deny")

	// Rule only matches GET; request is POST
	rules := []types.StaticRule{{Methods: []string{"GET"}, URLPattern: "https://api.example.com/", MatchType: "prefix"}}
	ctx := policyCtxWithRules("llmpol_pt2", "test", rules)
	req, _ := http.NewRequest("POST", "https://api.example.com/repos", bytes.NewReader([]byte(`{}`)))

	decision, _, err := manager.CheckApproval(ctx, req, "req_pt_method_miss", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Channel != "llm" {
		t.Errorf("expected channel=llm (judge ran), got %q", decision.Channel)
	}
	if callCount != 1 {
		t.Errorf("expected judge called once, got %d", callCount)
	}
}

func TestStaticRule_NonMatchingURLGoesToJudge(t *testing.T) {
	callCount := 0
	manager := newLLMManager(t, countingJudge("ALLOW", &callCount), "deny")

	rules := []types.StaticRule{{Methods: []string{"GET"}, URLPattern: "https://api.example.com/", MatchType: "prefix"}}
	ctx := policyCtxWithRules("llmpol_pt3", "test", rules)
	req, _ := http.NewRequest("GET", "https://other.example.com/repos", nil)

	decision, _, err := manager.CheckApproval(ctx, req, "req_pt_url_miss", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Channel != "llm" {
		t.Errorf("expected channel=llm (judge ran), got %q", decision.Channel)
	}
	if callCount != 1 {
		t.Errorf("expected judge called once, got %d", callCount)
	}
}

func TestStaticRule_EmptyMethodsMatchesAll(t *testing.T) {
	callCount := 0
	manager := newLLMManager(t, countingJudge("ALLOW", &callCount), "deny")

	rules := []types.StaticRule{{Methods: []string{}, URLPattern: "https://api.example.com/", MatchType: "prefix"}}
	ctx := policyCtxWithRules("llmpol_pt4", "test", rules)

	for _, method := range []string{"GET", "POST", "DELETE", "PATCH"} {
		req, _ := http.NewRequest(method, "https://api.example.com/data", bytes.NewReader([]byte(`{}`)))
		decision, _, err := manager.CheckApproval(ctx, req, "req_pt_allmethods_"+method, nil)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", method, err)
		}
		if decision.Channel != "llm" {
			t.Errorf("%s: expected channel=llm, got %q", method, decision.Channel)
		}
		if decision.ApprovedBy != "llm-static-rule" {
			t.Errorf("%s: expected approvedBy=llm-static-rule, got %q", method, decision.ApprovedBy)
		}
	}
	if callCount != 0 {
		t.Errorf("expected judge never called, got %d calls", callCount)
	}
}

func TestValidateStaticRules(t *testing.T) {
	cases := []struct {
		name    string
		rules   []types.StaticRule
		wantErr bool
	}{
		{
			name:    "valid allow prefix rule",
			rules:   []types.StaticRule{{Methods: []string{"GET"}, URLPattern: "https://api.example.com/", MatchType: "prefix", Action: "allow"}},
			wantErr: false,
		},
		{
			name:    "valid deny rule",
			rules:   []types.StaticRule{{URLPattern: "https://dangerous.example.com/", MatchType: "prefix", Action: "deny"}},
			wantErr: false,
		},
		{
			name:    "valid glob rule",
			rules:   []types.StaticRule{{URLPattern: "*.example.com/*", MatchType: "glob"}},
			wantErr: false,
		},
		{
			name:    "empty match_type defaults to prefix — valid",
			rules:   []types.StaticRule{{URLPattern: "https://api.example.com/"}},
			wantErr: false,
		},
		{
			name:    "empty action defaults to allow — valid",
			rules:   []types.StaticRule{{URLPattern: "https://api.example.com/", Action: ""}},
			wantErr: false,
		},
		{
			name:    "empty url_pattern rejected",
			rules:   []types.StaticRule{{URLPattern: "", MatchType: "prefix"}},
			wantErr: true,
		},
		{
			name:    "unknown match_type rejected",
			rules:   []types.StaticRule{{URLPattern: "https://api.example.com/", MatchType: "prefixx"}},
			wantErr: true,
		},
		{
			name:    "unknown action rejected",
			rules:   []types.StaticRule{{URLPattern: "https://api.example.com/", Action: "maybe"}},
			wantErr: true,
		},
		{
			name:    "glob with trailing /* is valid",
			rules:   []types.StaticRule{{URLPattern: "https://api.github.com/*", MatchType: "glob"}},
			wantErr: false,
		},
		{
			name:    "glob with bare trailing * rejected (host boundary bypass)",
			rules:   []types.StaticRule{{URLPattern: "https://api.github.com*", MatchType: "glob"}},
			wantErr: true,
		},
		{
			name:    "glob with non-trailing * in authority rejected (reviewer's finding)",
			rules:   []types.StaticRule{{URLPattern: "https://api.github.com*/*", MatchType: "glob"}},
			wantErr: true,
		},
		{
			name:    "glob with * at start of authority rejected",
			rules:   []types.StaticRule{{URLPattern: "*github.com/*", MatchType: "glob"}},
			wantErr: true,
		},
		{
			name:    "glob *.domain/* is valid (safe subdomain form)",
			rules:   []types.StaticRule{{URLPattern: "*.github.com/*", MatchType: "glob"}},
			wantErr: false,
		},
		{
			name:    "glob with query trailing ?* is valid",
			rules:   []types.StaticRule{{URLPattern: "https://api.example.com/?*", MatchType: "glob"}},
			wantErr: false,
		},
		{
			name:    "glob with mid-path * is valid",
			rules:   []types.StaticRule{{URLPattern: "https://api.example.com/repos/*/issues", MatchType: "glob"}},
			wantErr: false,
		},
		{
			name:    "glob with mid-authority *. rejected (critic round 2)",
			rules:   []types.StaticRule{{URLPattern: "api.*.com/*", MatchType: "glob"}},
			wantErr: true,
		},
		{
			name:    "glob with mid-authority *. rejected case 2",
			rules:   []types.StaticRule{{URLPattern: "github.*.io/*", MatchType: "glob"}},
			wantErr: true,
		},
		{
			name:    "glob with double leading *. rejected",
			rules:   []types.StaticRule{{URLPattern: "*.*.com/*", MatchType: "glob"}},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateStaticRules(tc.rules)
			if tc.wantErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

// staticURLMatches runs the strict matcher that allow rules use.
func staticURLMatches(urlStr, pattern, matchType string) bool {
	u, err := url.Parse(urlStr)
	return err == nil && staticURLMatchesParsed(u, pattern, matchType, false)
}

func TestStaticURLMatches(t *testing.T) {
	cases := []struct {
		urlStr    string
		pattern   string
		matchType string
		want      bool
	}{
		// prefix (default)
		{"https://api.example.com/repos", "https://api.example.com/", "prefix", true},
		{"https://api.example.com/repos", "https://other.com/", "prefix", false},
		{"https://api.example.com/repos", "https://api.example.com/repos", "", true}, // exact prefix
		// exact
		{"https://api.example.com/repos", "https://api.example.com/repos", "exact", true},
		{"https://api.example.com/repos/123", "https://api.example.com/repos", "exact", false},
		// glob — scheme is stripped; * matches any chars including /
		{"https://api.example.com/repos", "api.example.com/repos", "glob", true},
		{"https://api.example.com/repos/123", "api.example.com/repos/*", "glob", true},
		{"https://api.example.com/repos/123/comments", "api.example.com/repos/*", "glob", true}, // * crosses /
		{"https://other.example.com/repos", "api.example.com/repos", "glob", false},
		// wildcard subdomain: "*." matches any number of subdomain labels (including none)
		{"https://api.google.com/something", "*.google.com/*", "glob", true},
		{"https://www.google.com/search", "*.google.com/*", "glob", true},
		{"https://api.google.com/v1/users", "*.google.com/*", "glob", true},          // * crosses /
		{"https://google.com/search", "*.google.com/*", "glob", true},                // bare domain — subdomain is optional
		{"https://sub.api.google.com/search", "*.google.com/*", "glob", true},        // multi-level subdomain
		{"https://evil.notgoogle.com/search",                    "*.google.com/*", "glob", false}, // suffix mismatch
		// injection attacks: domain embedded in query string or path must not match
		{"https://evil.com/?foo=https://api.google.com/sensitive", "*.google.com/*", "glob", false},
		{"https://evil.com/redirect/api.google.com/sensitive",     "*.google.com/*", "glob", false},
		// mid-pattern wildcard
		{"https://api.example.com/repos/123/comments",       "api.example.com/repos/*/comments", "glob", true},
		{"https://api.example.com/repos/123/extra/comments", "api.example.com/repos/*/comments", "glob", true},  // * crosses /
		{"https://api.example.com/repos/comments",           "api.example.com/repos/*/comments", "glob", false}, // empty segment — * requires at least one char
		{"https://api.example.com/repos/123/comments/extra", "api.example.com/repos/*/comments", "glob", false}, // trailing extra
		// glob with scheme in the pattern — scheme stripped symmetrically so it still matches
		{"https://api.github.com/repos/owner/repo/readme", "https://api.github.com/repos/*/*/readme", "glob", true},
		{"https://api.github.com/repos/owner/repo/readme", "http://api.github.com/repos/*/*/readme", "glob", true}, // scheme in pattern is ignored
		// default port normalisation — :443 for https, :80 for http
		{"https://brex.okta.com:443/.well-known/openid-configuration", "https://brex.okta.com/", "prefix", true},
		{"https://brex.okta.com/.well-known/openid-configuration", "https://brex.okta.com:443/", "prefix", true},
		{"https://brex.okta.com:443/path", "https://brex.okta.com:443/path", "exact", true},
		{"https://brex.okta.com:443/path", "https://brex.okta.com/path", "exact", true},
		{"https://brex.okta.com/path", "https://brex.okta.com:443/path", "exact", true},
		{"http://example.com:80/foo", "http://example.com/", "prefix", true},
		{"http://example.com/foo", "http://example.com:80/", "prefix", true},
		// non-default ports must NOT be stripped
		{"https://example.com:8443/foo", "https://example.com/", "prefix", false},
		{"http://example.com:8080/foo", "http://example.com/", "prefix", false},
		{"https://example.com:443/foo", "*.example.com/*", "glob", true},
		{"http://example.com:80/foo", "example.com/*", "glob", true},
		// host matching is case-insensitive; scheme and host fold, path does not
		{"https://EXAMPLE.COM/repos", "https://example.com/", "prefix", true},
		{"HTTPS://Example.Com/repos", "https://example.com/repos", "exact", true},
		{"https://API.Example.com/x", "*.example.com/*", "glob", true},
		{"https://example.com/Repos", "https://example.com/repos", "exact", false}, // path case is preserved
		// an uppercase scheme must still have its default port stripped, so the
		// case fold has to happen before stripDefaultPort inspects the scheme
		{"https://api.example.com/v1", "HTTPS://api.example.com:443/v1", "exact", true},
		{"http://api.example.com/v1", "HTTP://api.example.com:80/v1", "exact", true},
		// host-boundary bypass: prefix must stop at authority boundary
		{"https://api.github.com.evil.example/steal", "https://api.github.com", "prefix", false},
		{"https://api.github.com.evil.example/", "https://api.github.com", "prefix", false},
		{"https://api.github.com.evil.example/", "https://api.github.com/", "prefix", false},
		{"https://api.github.com@evil.example/", "https://api.github.com", "prefix", false}, // userinfo variant
		// positive controls: legitimate prefixes must still match
		{"https://api.github.com/repos", "https://api.github.com", "prefix", true},
		{"https://api.github.com/", "https://api.github.com", "prefix", true},
		{"https://api.github.com?query", "https://api.github.com", "prefix", true},
		{"https://api.github.com#fragment", "https://api.github.com", "prefix", true},
		// glob authority-position * is now boundary-safe (reviewer round 1 finding fixed)
		{"https://api.github.com.evil.example/steal", "api.github.com*/*", "glob", false}, // bare * can't cross domain (scheme-stripped)
		{"https://api.github.com/repos/owner", "api.github.com*/*", "glob", true},         // same-host match works (scheme-stripped)
		{"https://api.github.com.evil.example/x", "*github.com/*", "glob", false},         // leading bare * can't cross
		// glob mid-path * still works (can cross /)
		{"https://api.example.com/repos/owner/repo/issues", "api.example.com/repos/*/issues", "glob", true},
		{"https://api.example.com/repos/owner/repo/pulls", "api.example.com/repos/*/issues", "glob", false},
		// glob trailing * in path still works
		{"https://api.example.com/repos/owner/readme.md", "api.example.com/repos/*/issues*", "glob", false},
		{"https://api.example.com/repos/owner/issues-list", "api.example.com/repos/*/issues*", "glob", true},
		// mid-authority *. is now blocked (critic round 2 finding fixed)
		// These patterns are rejected by validation, but for defense-in-depth the
		// match-time code compiles them to never match anything useful.
		{"https://api.github.com.evil.com/x", "api.*.com/*", "glob", false},     // mid-authority *. blocked (no bypass)
		{"https://api.internal.com/x", "api.*.com/*", "glob", false},            // mid-authority *. blocked (pattern is unsafe)
		{"https://github.com.evil.io/x", "github.*.io/*", "glob", false},        // mid-authority *. blocked
		{"https://a.b.com.evil.com/x", "*.*.com/*", "glob", false},              // double *. blocked (2nd is mid-authority)
		// leading *. subdomain wildcard still works (multi-label matching)
		{"https://a.b.github.com/x", "*.github.com/*", "glob", true},            // multi-level subdomain matches
		{"https://api.github.com/x", "*.github.com/*", "glob", true},            // single-level subdomain matches
		{"https://github.com/x", "*.github.com/*", "glob", true},                // bare domain matches (optional subdomain)
	}

	for _, tc := range cases {
		got := staticURLMatches(tc.urlStr, tc.pattern, tc.matchType)
		if got != tc.want {
			t.Errorf("staticURLMatches(%q, %q, %q) = %v, want %v",
				tc.urlStr, tc.pattern, tc.matchType, got, tc.want)
		}
	}
}

func TestStaticRuleMatcherSecurity(t *testing.T) {
	cases := []struct {
		name   string
		method string
		rawURL string
		rule   types.StaticRule
		want   bool
	}{
		// --- Weakness 1: userinfo / host-boundary separation ---
		// exact
		{
			name:   "exact allow rejects escaped userinfo targeting evil host",
			method: "GET",
			rawURL: "https://api.example.com%2F@evil.test/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/@evil.test/v1", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact allow rejects plain userinfo on matching host",
			method: "GET",
			rawURL: "https://user:pass@api.example.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/v1", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact deny still matches escaped userinfo targeting denied host",
			method: "GET",
			rawURL: "https://api.example.com%2F@evil.test/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://evil.test/v1", MatchType: "exact", Action: "deny"},
			want:   true,
		},
		{
			name:   "exact deny still matches plain userinfo on denied host",
			method: "GET",
			rawURL: "https://user:pass@evil.test/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://evil.test/v1", MatchType: "exact", Action: "deny"},
			want:   true,
		},
		// prefix
		{
			name:   "prefix allow rejects escaped userinfo decoding to allowed prefix",
			method: "GET",
			rawURL: "https://api.example.com%2F@evil.test/steal",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/", MatchType: "prefix", Action: "allow"},
			want:   false,
		},
		{
			name:   "prefix allow rejects escaped userinfo against host-only prefix",
			method: "GET",
			rawURL: "https://api.example.com%2F@evil.test/steal",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com", MatchType: "prefix", Action: "allow"},
			want:   false,
		},
		{
			name:   "prefix allow rejects host suffix crossing host boundary",
			method: "GET",
			rawURL: "https://api.example.com.evil.test/",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com", MatchType: "prefix", Action: "allow"},
			want:   false,
		},
		{
			name:   "prefix allow rejects plain userinfo on matching host",
			method: "GET",
			rawURL: "https://user@api.example.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/", MatchType: "prefix", Action: "allow"},
			want:   false,
		},
		{
			name:   "prefix deny still matches escaped userinfo targeting denied host",
			method: "GET",
			rawURL: "https://api.example.com%2F@evil.test/steal",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://evil.test/", MatchType: "prefix", Action: "deny"},
			want:   true,
		},
		{
			name:   "prefix deny still matches plain userinfo on denied host",
			method: "GET",
			rawURL: "https://user@evil.test/steal",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://evil.test/", MatchType: "prefix", Action: "deny"},
			want:   true,
		},
		{
			name:   "prefix deny still catches percent-encoded path",
			method: "GET",
			rawURL: "https://api.example.com/%61dmin/users",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/admin", MatchType: "prefix", Action: "deny"},
			want:   true,
		},
		// glob
		{
			name:   "glob allow rejects escaped userinfo decoding to allowed host",
			method: "GET",
			rawURL: "https://api.example.com%2F@evil.test/steal",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "api.example.com/*", MatchType: "glob", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob allow rejects escaped userinfo against wildcard host",
			method: "GET",
			rawURL: "https://api.example.com%2F@evil.test/steal",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "*.example.com/*", MatchType: "glob", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob allow rejects host suffix crossing host boundary",
			method: "GET",
			rawURL: "https://api.example.com.evil.test/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "*.example.com/*", MatchType: "glob", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob allow rejects plain userinfo on matching host",
			method: "GET",
			rawURL: "https://user@api.example.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "api.example.com/*", MatchType: "glob", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob deny still matches escaped userinfo targeting denied host",
			method: "GET",
			rawURL: "https://api.example.com%2F@evil.test/steal",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "evil.test/*", MatchType: "glob", Action: "deny"},
			want:   true,
		},
		{
			name:   "glob deny still matches plain userinfo on denied wildcard host",
			method: "GET",
			rawURL: "https://user@sub.evil.test/steal",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "*.evil.test/*", MatchType: "glob", Action: "deny"},
			want:   true,
		},
		{
			name:   "glob deny still catches percent-encoded path",
			method: "GET",
			rawURL: "https://api.example.com/%61dmin/users",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "api.example.com/admin/*", MatchType: "glob", Action: "deny"},
			want:   true,
		},

		// --- Weakness 2: HTTP method case sensitivity ---
		{
			name:   "exact allow rejects lowercase request method",
			method: "get",
			rawURL: "https://api.example.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/v1", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact allow normalizes lowercase operator rule method to upper",
			method: "GET",
			rawURL: "https://api.example.com/v1",
			rule:   types.StaticRule{Methods: []string{"get"}, URLPattern: "https://api.example.com/v1", MatchType: "exact", Action: "allow"},
			want:   true,
		},
		{
			name:   "exact allow rejects lowercase request method even when rule method is lowercase",
			method: "get",
			rawURL: "https://api.example.com/v1",
			rule:   types.StaticRule{Methods: []string{"get"}, URLPattern: "https://api.example.com/v1", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact allow empty method list matches any method",
			method: "get",
			rawURL: "https://api.example.com/v1",
			rule:   types.StaticRule{URLPattern: "https://api.example.com/v1", MatchType: "exact", Action: "allow"},
			want:   true,
		},
		{
			name:   "exact deny still denies lowercase request method",
			method: "get",
			rawURL: "https://api.example.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/v1", MatchType: "exact", Action: "deny"},
			want:   true,
		},
		{
			name:   "prefix allow rejects lowercase request method",
			method: "get",
			rawURL: "https://api.example.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/", MatchType: "prefix", Action: "allow"},
			want:   false,
		},
		{
			name:   "prefix allow normalizes lowercase operator rule method to upper",
			method: "GET",
			rawURL: "https://api.example.com/v1",
			rule:   types.StaticRule{Methods: []string{"get"}, URLPattern: "https://api.example.com/", MatchType: "prefix", Action: "allow"},
			want:   true,
		},
		{
			name:   "prefix deny still denies lowercase request method",
			method: "get",
			rawURL: "https://api.example.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/", MatchType: "prefix", Action: "deny"},
			want:   true,
		},
		{
			name:   "glob allow rejects lowercase request method",
			method: "get",
			rawURL: "https://api.example.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "api.example.com/*", MatchType: "glob", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob allow normalizes lowercase operator rule method to upper",
			method: "GET",
			rawURL: "https://api.example.com/v1",
			rule:   types.StaticRule{Methods: []string{"get"}, URLPattern: "api.example.com/*", MatchType: "glob", Action: "allow"},
			want:   true,
		},
		{
			name:   "glob deny still denies lowercase request method",
			method: "get",
			rawURL: "https://api.example.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "api.example.com/*", MatchType: "glob", Action: "deny"},
			want:   true,
		},

		// --- Weakness 3: Unicode host case folding / non-ASCII host ---
		{
			name:   "exact allow rejects Unicode Kelvin-sign host",
			method: "GET",
			rawURL: "https://brex.o\u212ata.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://brex.okta.com/v1", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact allow rejects non-ASCII host without IDNA",
			method: "GET",
			rawURL: "https://ex\u00e4mple.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://ex\u00e4mple.com/v1", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact deny still denies Unicode Kelvin-sign host",
			method: "GET",
			rawURL: "https://brex.o\u212ata.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://brex.okta.com/v1", MatchType: "exact", Action: "deny"},
			want:   true,
		},
		{
			name:   "prefix allow rejects Unicode Kelvin-sign host",
			method: "GET",
			rawURL: "https://brex.o\u212ata.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://brex.okta.com/", MatchType: "prefix", Action: "allow"},
			want:   false,
		},
		{
			name:   "prefix deny still denies Unicode Kelvin-sign host",
			method: "GET",
			rawURL: "https://brex.o\u212ata.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://brex.okta.com/", MatchType: "prefix", Action: "deny"},
			want:   true,
		},
		{
			name:   "prefix allow rejects Unicode long-s host",
			method: "GET",
			rawURL: "https://te\u017ft.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://test.com/", MatchType: "prefix", Action: "allow"},
			want:   false,
		},
		{
			name:   "prefix deny still denies Unicode long-s host",
			method: "GET",
			rawURL: "https://te\u017ft.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://test.com/", MatchType: "prefix", Action: "deny"},
			want:   true,
		},
		{
			name:   "glob allow rejects Unicode Kelvin-sign host",
			method: "GET",
			rawURL: "https://brex.o\u212ata.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "*.okta.com/*", MatchType: "glob", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob deny still denies Unicode Kelvin-sign host",
			method: "GET",
			rawURL: "https://brex.o\u212ata.com/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "*.okta.com/*", MatchType: "glob", Action: "deny"},
			want:   true,
		},

		// --- IPv6 host ---
		{
			name:   "exact allow matches IPv6 host with uppercase hex and default port",
			method: "GET",
			rawURL: "https://[2001:DB8::1]:443/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://[2001:db8::1]/v1", MatchType: "exact", Action: "allow"},
			want:   true,
		},
		{
			name:   "prefix allow matches IPv6 host",
			method: "GET",
			rawURL: "https://[2001:db8::1]/v1/items",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://[2001:db8::1]/v1", MatchType: "prefix", Action: "allow"},
			want:   true,
		},
		{
			name:   "prefix allow rejects IPv6 host with non-default port mismatch",
			method: "GET",
			rawURL: "https://[2001:db8::1]:8443/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://[2001:db8::1]/v1", MatchType: "prefix", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob allow matches IPv6 host with explicit port",
			method: "GET",
			rawURL: "https://[2001:db8::1]:8443/v1/items",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "[2001:db8::1]:8443/*", MatchType: "glob", Action: "allow"},
			want:   true,
		},
		{
			name:   "prefix deny matches uncompressed IPv6 form",
			method: "GET",
			rawURL: "https://[0:0:0:0:0:0:0:1]/admin",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://[::1]/", MatchType: "prefix", Action: "deny"},
			want:   true,
		},

		// --- Explicit and default ports ---
		{
			name:   "prefix allow matches explicit non-default port",
			method: "GET",
			rawURL: "https://api.example.com:8443/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com:8443/", MatchType: "prefix", Action: "allow"},
			want:   true,
		},
		{
			name:   "prefix allow does not prefix-match port digits",
			method: "GET",
			rawURL: "https://api.example.com:8080/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com:808", MatchType: "prefix", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob allow rejects non-default port when rule omits port",
			method: "GET",
			rawURL: "https://api.example.com:8443/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "api.example.com/*", MatchType: "glob", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob allow matches explicit non-default port",
			method: "GET",
			rawURL: "https://api.example.com:8443/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "api.example.com:8443/*", MatchType: "glob", Action: "allow"},
			want:   true,
		},
		{
			name:   "exact deny normalizes default port",
			method: "GET",
			rawURL: "https://api.example.com:443/secret",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/secret", MatchType: "exact", Action: "deny"},
			want:   true,
		},

		// --- Upper-case ASCII host ---
		{
			name:   "exact allow folds upper-case ASCII host",
			method: "GET",
			rawURL: "https://API.EXAMPLE.COM/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/v1", MatchType: "exact", Action: "allow"},
			want:   true,
		},
		{
			name:   "prefix allow folds upper-case ASCII host",
			method: "GET",
			rawURL: "https://API.EXAMPLE.COM/v1/items",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/v1", MatchType: "prefix", Action: "allow"},
			want:   true,
		},
		{
			name:   "glob allow folds upper-case ASCII host",
			method: "GET",
			rawURL: "https://API.EXAMPLE.COM/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "*.example.com/*", MatchType: "glob", Action: "allow"},
			want:   true,
		},
		{
			name:   "prefix deny folds upper-case ASCII host",
			method: "GET",
			rawURL: "https://API.EXAMPLE.COM/secret",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/", MatchType: "prefix", Action: "deny"},
			want:   true,
		},

		// --- Host with trailing dot ---
		{
			name:   "exact allow rejects trailing dot on request host",
			method: "GET",
			rawURL: "https://api.example.com./v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/v1", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "prefix allow rejects trailing dot on request host",
			method: "GET",
			rawURL: "https://api.example.com./v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/", MatchType: "prefix", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob allow rejects trailing dot on request host",
			method: "GET",
			rawURL: "https://api.example.com./v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "*.example.com/*", MatchType: "glob", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact deny still denies host with trailing dot",
			method: "GET",
			rawURL: "https://api.example.com./v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/v1", MatchType: "exact", Action: "deny"},
			want:   true,
		},
		{
			name:   "prefix deny still denies host with trailing dot",
			method: "GET",
			rawURL: "https://api.example.com./v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com/", MatchType: "prefix", Action: "deny"},
			want:   true,
		},
		{
			name:   "glob deny still denies host with trailing dot",
			method: "GET",
			rawURL: "https://api.example.com./v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "*.example.com/*", MatchType: "glob", Action: "deny"},
			want:   true,
		},

		// --- Legacy deny compatibility vs strict allow ---
		{
			name:   "prefix allow rejects hostless scheme-only pattern",
			method: "GET",
			rawURL: "https://api.example.test/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://", MatchType: "prefix", Action: "allow"},
			want:   false,
		},
		{
			name:   "prefix deny still matches hostless scheme-only pattern",
			method: "GET",
			rawURL: "https://api.example.test/v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://", MatchType: "prefix", Action: "deny"},
			want:   true,
		},
		{
			name:   "glob allow rejects wildcard port pattern",
			method: "GET",
			rawURL: "https://api.example.com:8443/v1/read",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com:*/v1/*", MatchType: "glob", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob deny still matches wildcard port pattern",
			method: "GET",
			rawURL: "https://api.example.com:8443/v1/read",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.com:*/v1/*", MatchType: "glob", Action: "deny"},
			want:   true,
		},
		{
			name:   "exact allow matches its own text when query has invalid escape",
			method: "GET",
			rawURL: "https://api.example.test/v1%2Fread?tag=%zz",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/v1%2Fread?tag=%zz", MatchType: "exact", Action: "allow"},
			want:   true,
		},
		{
			name:   "exact allow keeps an escaped question mark in the path",
			method: "GET",
			rawURL: "https://api.example.test/v1%3Ftag=a",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/v1?tag=a", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact deny still matches an escaped question mark in the path",
			method: "GET",
			rawURL: "https://api.example.test/v1%3Ftag=a",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/v1?tag=a", MatchType: "exact", Action: "deny"},
			want:   true,
		},
		{
			name:   "exact allow keeps an escaped slash in the path",
			method: "GET",
			rawURL: "https://api.example.test/v1%2Fread",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/v1/read", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact allow ignores the case of hex digits",
			method: "GET",
			rawURL: "https://api.example.test/v1%2fread",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/v1%2Fread", MatchType: "exact", Action: "allow"},
			want:   true,
		},
		{
			name:   "exact allow keeps an escaped ampersand in the query",
			method: "GET",
			rawURL: "https://api.example.test/v1?a=1%26b=2",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/v1?a=1&b=2", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact allow keeps a double escape apart from a single one",
			method: "GET",
			rawURL: "https://api.example.test/v1%253Ftag",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/v1%3Ftag", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "prefix allow still covers escaped characters below it",
			method: "GET",
			rawURL: "https://api.example.test/v1/a%2Fb%3Fc",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/v1/", MatchType: "prefix", Action: "allow"},
			want:   true,
		},
		{
			name:   "glob allow keeps invalid UTF-8 apart from the replacement character",
			method: "GET",
			rawURL: "https://api.example.test/labels/%EF%BF%BD.txt",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels/%FF*", MatchType: "glob", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob allow matches its own invalid UTF-8 byte",
			method: "GET",
			rawURL: "https://api.example.test/labels/%FF.txt",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels/%FF*", MatchType: "glob", Action: "allow"},
			want:   true,
		},
		{
			name:   "exact allow matches an escaped colon in the query",
			method: "GET",
			rawURL: "https://api.example.test/events?at=12%3A30",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/events?at=12:30", MatchType: "exact", Action: "allow"},
			want:   true,
		},
		{
			name:   "exact allow matches a non-ASCII path written raw in the rule",
			method: "GET",
			rawURL: "https://api.example.test/caf%C3%A9",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/café", MatchType: "exact", Action: "allow"},
			want:   true,
		},
		{
			name:   "exact allow matches an escaped at sign in the path",
			method: "GET",
			rawURL: "https://api.example.test/%40scope/pkg",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/@scope/pkg", MatchType: "exact", Action: "allow"},
			want:   true,
		},
		{
			name:   "glob allow keeps an escaped star literal",
			method: "GET",
			rawURL: "https://api.example.test/labels/other",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels/%2A", MatchType: "glob", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob allow matches the literal star it names",
			method: "GET",
			rawURL: "https://api.example.test/labels/*",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels/%2A", MatchType: "glob", Action: "allow"},
			want:   true,
		},
		{
			name:   "glob allow keeps an escaped star literal beside a wildcard",
			method: "GET",
			rawURL: "https://api.example.test/labels/other/x",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels/%2A/*", MatchType: "glob", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob wildcard still covers a star in the request",
			method: "GET",
			rawURL: "https://api.example.test/labels/%2A",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels/*", MatchType: "glob", Action: "allow"},
			want:   true,
		},
		{
			name:   "exact allow treats a plain star and its escape alike",
			method: "GET",
			rawURL: "https://api.example.test/labels/%2A",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels/*", MatchType: "exact", Action: "allow"},
			want:   true,
		},
		{
			name:   "exact allow matches an escaped equals sign inside a query value",
			method: "GET",
			rawURL: "https://api.example.test/events?label=a%3Db",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/events?label=a=b", MatchType: "exact", Action: "allow"},
			want:   true,
		},
		{
			name:   "exact allow keeps an escaped equals sign inside a query name",
			method: "GET",
			rawURL: "https://api.example.test/events?label%3Da=b",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/events?label=a=b", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact allow keeps an escaped equals sign inside a later query name",
			method: "GET",
			rawURL: "https://api.example.test/events?x=1&label%3Da=b",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/events?x=1&label=a=b", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob allow cannot match a part of a star escape",
			method: "GET",
			rawURL: "https://api.example.test/labels/%2A",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels/*A", MatchType: "glob", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob allow cannot match a part of a slash escape",
			method: "GET",
			rawURL: "https://api.example.test/labels/a%2F",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels/*F", MatchType: "glob", Action: "allow"},
			want:   false,
		},
		{
			name:   "glob allow cannot match a part of a non-ASCII byte",
			method: "GET",
			rawURL: "https://api.example.test/labels/%C3%A9",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels/*9", MatchType: "glob", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact allow does not equal a private-use character",
			method: "GET",
			rawURL: "https://api.example.test/labels/%EE%80%AA",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels/*", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact allow reads a stray percent sign as its escape",
			method: "GET",
			rawURL: "https://api.example.test/labels/100%25",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels/100%", MatchType: "exact", Action: "allow"},
			want:   true,
		},
		{
			name:   "exact allow keeps a stray query percent sign apart from its escape",
			method: "GET",
			rawURL: "https://api.example.test/labels?label=%",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels?label=%25", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact allow keeps a cut query escape apart from its escape",
			method: "GET",
			rawURL: "https://api.example.test/labels?label=%2",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels?label=%252", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact allow keeps an escaped query percent sign apart from a stray one",
			method: "GET",
			rawURL: "https://api.example.test/labels?label=%25",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels?label=%", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact allow matches the same stray query percent sign",
			method: "GET",
			rawURL: "https://api.example.test/labels?label=100%",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels?label=100%", MatchType: "exact", Action: "allow"},
			want:   true,
		},
		{
			name:   "glob allow still covers a stray query percent sign",
			method: "GET",
			rawURL: "https://api.example.test/labels?label=100%",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels?label=*", MatchType: "glob", Action: "allow"},
			want:   true,
		},
		{
			name:   "exact deny still covers a stray query percent sign",
			method: "GET",
			rawURL: "https://api.example.test/labels?label=%",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels?label=%25", MatchType: "exact", Action: "deny"},
			want:   true,
		},
		{
			name:   "exact deny still covers a cut query escape",
			method: "GET",
			rawURL: "https://api.example.test/labels?label=%2",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/labels?label=%252", MatchType: "exact", Action: "deny"},
			want:   true,
		},
		{
			name:   "deny method keeps the original upper-case comparison",
			method: "I",
			rawURL: "https://api.example.test/v1",
			rule:   types.StaticRule{Methods: []string{"\u0131"}, URLPattern: "https://api.example.test/v1", MatchType: "exact", Action: "deny"},
			want:   true,
		},
		{
			name:   "exact deny still matches escaped slash when query has invalid escape",
			method: "GET",
			rawURL: "https://api.example.test/v1%2Fread?tag=%zz",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/v1%2Fread?tag=%zz", MatchType: "exact", Action: "deny"},
			want:   true,
		},
		{
			name:   "exact allow does not strip :443 from path tail",
			method: "GET",
			rawURL: "https://api.example.test/v1:443",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/v1", MatchType: "exact", Action: "allow"},
			want:   false,
		},
		{
			name:   "exact deny still matches legacy :443 suffix in path",
			method: "GET",
			rawURL: "https://api.example.test/v1:443",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/v1", MatchType: "exact", Action: "deny"},
			want:   true,
		},
		{
			name:   "glob allow matches wildcard-only host with trailing dot",
			method: "GET",
			rawURL: "https://api.example.test./v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "*./v1", MatchType: "glob", Action: "allow"},
			want:   true,
		},
		{
			name:   "glob deny matches wildcard-only host with trailing dot",
			method: "GET",
			rawURL: "https://api.example.test./v1",
			rule:   types.StaticRule{Methods: []string{"GET"}, URLPattern: "*./v1", MatchType: "glob", Action: "deny"},
			want:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reqURL, err := url.Parse(tc.rawURL)
			if err != nil {
				t.Fatalf("url.Parse(%q): %v", tc.rawURL, err)
			}
			req := &http.Request{Method: tc.method, URL: reqURL}
			if got := staticRuleMatches(tc.rule, req); got != tc.want {
				t.Errorf("staticRuleMatches(%+v, %s %q) = %v, want %v", tc.rule, tc.method, tc.rawURL, got, tc.want)
			}

			gotMatched, gotAction := MatchesStaticRules(tc.method, tc.rawURL, []types.StaticRule{tc.rule})
			if gotMatched != tc.want {
				t.Errorf("MatchesStaticRules(%q, %q) matched = %v, want %v", tc.method, tc.rawURL, gotMatched, tc.want)
			}
			if tc.want {
				wantAction := tc.rule.Action
				if wantAction == "" {
					wantAction = "allow"
				}
				if gotAction != wantAction {
					t.Errorf("MatchesStaticRules(%q, %q) action = %q, want %q", tc.method, tc.rawURL, gotAction, wantAction)
				}
			}
		})
	}

	for _, action := range []string{"allow", "deny"} {
		t.Run("validation refuses glob with scheme-like query and host wildcard ("+action+")", func(t *testing.T) {
			err := ValidateStaticRules([]types.StaticRule{{
				Methods:    []string{"GET"},
				URLPattern: "api-*x.example.test/v1?next=https://docs.example.test/",
				MatchType:  "glob",
				Action:     action,
			}})
			if err == nil {
				t.Error("expected ValidateStaticRules error, got nil")
			}
		})
	}

	t.Run("MatchesStaticRules with unparseable URL", func(t *testing.T) {
		rawURL := "https://api.example.test/v1/%zz"
		allowRule := types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/", MatchType: "prefix", Action: "allow"}
		if matched, action := MatchesStaticRules("GET", rawURL, []types.StaticRule{allowRule}); matched || action != "" {
			t.Errorf("allow MatchesStaticRules(%q) = (%v, %q), want (false, \"\")", rawURL, matched, action)
		}
		denyRule := types.StaticRule{Methods: []string{"GET"}, URLPattern: "https://api.example.test/", MatchType: "prefix", Action: "deny"}
		if matched, action := MatchesStaticRules("GET", rawURL, []types.StaticRule{denyRule}); !matched || action != "deny" {
			t.Errorf("deny MatchesStaticRules(%q) = (%v, %q), want (true, \"deny\")", rawURL, matched, action)
		}
	})
}
