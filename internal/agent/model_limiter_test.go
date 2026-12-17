package agent

import (
	"testing"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
)

func TestMatchModelPattern(t *testing.T) {
	cases := []struct {
		pattern string
		model   string
		want    bool
	}{
		{"claude-fable-5*", "claude-fable-5-1", true},
		{"claude-fable-5*", "claude-opus-5-5", false},
		{"claude-fable-5*,claude-opus-*", "CLAUDE-OPUS-5-5", true},
		{"*", "gpt-6.3-astra", true},
		{"claude-?-5", "claude-x-5", true},
		{"claude-?-5", "claude-xx-5", false},
		{"", "claude-opus-5-5", false},
	}
	for _, tc := range cases {
		if got := MatchModelPattern(tc.pattern, tc.model); got != tc.want {
			t.Fatalf("MatchModelPattern(%q, %q) = %v, want %v", tc.pattern, tc.model, got, tc.want)
		}
	}
}

func TestModelLimiterConcurrencyRPMAndFallback(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	lim := NewModelLimiter(func() time.Time { return now })

	rules := []protocol.ModelRateLimitRule{
		{
			ID: "r-fable-caller", Name: "fable单人限制", ModelPattern: "claude-fable-5*",
			Scope: protocol.LimitScopePerCaller, Enabled: true,
			MaxConcurrency: 1, MaxRPM: 2,
		},
		{
			ID: "r-fable-auth", Name: "fable单号保护", ModelPattern: "claude-fable-5*",
			Scope: protocol.LimitScopePerOAuthAuth, Enabled: true,
			MaxConcurrency: 2, MaxRPM: 3, MaxRPH: 5, FallbackOnExceed: true,
		},
		{
			ID: "r-catchall-auth", Name: "兜底", ModelPattern: "*",
			Scope: protocol.LimitScopePerOAuthAuth, Enabled: true,
			MaxConcurrency: 10,
		},
	}

	// 1. User A acquires 1 slot on fable -> allowed.
	d1 := lim.EvaluateAndAcquire("req-1", "claude-fable-5-1", "user:1", "auth-a.json", "cpa-i", true, false, rules, time.Minute, true)
	if d1.Exceeded {
		t.Fatalf("req-1 should pass, got %+v", d1)
	}

	// 2. User A concurrent 2nd request on fable -> blocked by per_caller concurrency=1 (no fallback).
	d2 := lim.EvaluateAndAcquire("req-2", "claude-fable-5-1", "user:1", "auth-a.json", "cpa-i", true, false, rules, time.Minute, true)
	if !d2.Exceeded || d2.Fallback {
		t.Fatalf("req-2 should exceed per_caller concurrency without fallback, got %+v", d2)
	}

	// 3. User B on same auth-a.json -> allowed (auth concurrency 2/2).
	d3 := lim.EvaluateAndAcquire("req-3", "claude-fable-5-1", "user:2", "auth-a.json", "cpa-i", true, false, rules, time.Minute, true)
	if d3.Exceeded {
		t.Fatalf("req-3 should pass, got %+v", d3)
	}

	// 4. User C on same auth-a.json -> exceeds per_oauth_auth concurrency=2, triggers credential fallback!
	d4 := lim.EvaluateAndAcquire("req-4", "claude-fable-5-1", "user:3", "auth-a.json", "cpa-i", true, false, rules, time.Minute, true)
	if !d4.Exceeded || !d4.Fallback {
		t.Fatalf("req-4 should exceed per_oauth_auth concurrency with fallback=true, got %+v", d4)
	}

	// 5. Release req-1 and req-3, verify User A hits RPM=2 on 3rd request within 1m.
	lim.Release("req-1")
	lim.Release("req-3")
	now = now.Add(5 * time.Second)
	if d := lim.EvaluateAndAcquire("req-5", "claude-fable-5-1", "user:1", "auth-a.json", "cpa-i", true, false, rules, time.Minute, true); d.Exceeded {
		t.Fatalf("req-5 (2nd in 1m for user:1, 3rd for auth-a) should pass, got %+v", d)
	}
	lim.Release("req-5")
	now = now.Add(5 * time.Second)
	d6 := lim.EvaluateAndAcquire("req-6", "claude-fable-5-1", "user:1", "auth-b.json", "cpa-i", true, false, rules, time.Minute, true)
	if !d6.Exceeded {
		t.Fatalf("req-6 should exceed user:1 RPM=2, got %+v", d6)
	}

	// 6. After 61s, RPM window resets; verify RPH=5 on auth-a eventually triggers fallback.
	now = now.Add(61 * time.Second)
	if d := lim.EvaluateAndAcquire("req-7", "claude-fable-5-1", "user:4", "auth-a.json", "cpa-i", true, false, rules, time.Minute, true); d.Exceeded {
		t.Fatalf("req-7 (4th in 1h) should pass, got %+v", d)
	}
	lim.Release("req-7")
	if d := lim.EvaluateAndAcquire("req-8", "claude-fable-5-1", "user:5", "auth-a.json", "cpa-i", true, false, rules, time.Minute, true); d.Exceeded {
		t.Fatalf("req-8 (5th in 1h) should pass, got %+v", d)
	}
	lim.Release("req-8")
	d9 := lim.EvaluateAndAcquire("req-9", "claude-fable-5-1", "user:6", "auth-a.json", "cpa-i", true, false, rules, time.Minute, true)
	if !d9.Exceeded || !d9.Fallback {
		t.Fatalf("req-9 should exceed auth-a RPH=5 with fallback=true, got %+v", d9)
	}

	// 7. Non-matching model (claude-haiku-5-5) falls through to catch-all * (max_concurrency=10), passes!
	if d := lim.EvaluateAndAcquire("req-10", "claude-haiku-5-5", "user:1", "auth-a.json", "cpa-i", true, false, rules, time.Minute, true); d.Exceeded {
		t.Fatalf("haiku should match catch-all *, got %+v", d)
	}
	lim.Release("req-10")
}
