package agent

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
)

type modelLeaseEntry struct {
	bucketKey string
	expiresAt time.Time
}

// ModelLimitDecision summarizes the outcome of evaluating model_rate_limits for one request.
type ModelLimitDecision struct {
	Exceeded          bool
	Fallback          bool
	RetryAfterSeconds int
	RuleName          string
	Reason            string
}

// ModelLimiter enforces generic wildcard model concurrency, RPM, and RPH gates in O(1) memory
// across per_oauth_auth, per_caller, and per_node scopes inside the CPA agent.
type ModelLimiter struct {
	mu           sync.Mutex
	nowFunc      func() time.Time
	leasesByReq  map[string][]modelLeaseEntry
	inFlight     map[string]int
	hits         map[string][]time.Time
	lastReapTime time.Time
}

func NewModelLimiter(nowFunc func() time.Time) *ModelLimiter {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &ModelLimiter{
		nowFunc:     nowFunc,
		leasesByReq: make(map[string][]modelLeaseEntry),
		inFlight:    make(map[string]int),
		hits:        make(map[string][]time.Time),
	}
}

// EvaluateAndAcquire checks all matching enabled rules (first match per scope) for model.
// In enforce mode, if any rule is exceeded, no lease or rate counter is mutated and Exceeded=true is returned.
// In audit mode (or when allowed), leases and rate counters are recorded so concurrency and RPM/RPH stay accurate.
func (l *ModelLimiter) EvaluateAndAcquire(
	reqID, model, callerID, authID, nodeID string,
	isOAuth, whitelisted bool,
	rules []protocol.ModelRateLimitRule,
	ttl time.Duration,
	enforce bool,
) ModelLimitDecision {
	model = strings.TrimSpace(model)
	if model == "" || len(rules) == 0 {
		return ModelLimitDecision{}
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}

	type matchedTarget struct {
		rule      protocol.ModelRateLimitRule
		bucketKey string
		label     string
		subject   string
	}

	seenScope := make(map[string]bool, 3)
	matched := make([]matchedTarget, 0, 3)

	for i, r := range rules {
		if !r.Enabled {
			continue
		}
		if r.MaxConcurrency <= 0 && r.MaxRPM <= 0 && r.MaxRPH <= 0 {
			continue
		}
		scope := normalizeLimitScope(r.Scope)
		if seenScope[scope] {
			continue
		}
		if !MatchModelPattern(r.ModelPattern, model) {
			continue
		}

		var subject string
		switch scope {
		case protocol.LimitScopePerOAuthAuth:
			if !isOAuth || authID == "" {
				continue
			}
			subject = authID
		case protocol.LimitScopePerCaller:
			if whitelisted || callerID == "" {
				continue
			}
			subject = callerID
		case protocol.LimitScopePerNode:
			subject = nodeID
			if subject == "" {
				subject = "node"
			}
		}

		seenScope[scope] = true
		ruleKey := strings.TrimSpace(r.ID)
		if ruleKey == "" {
			ruleKey = fmt.Sprintf("#%d:%s", i, strings.ToLower(strings.TrimSpace(r.ModelPattern)))
		}
		label := strings.TrimSpace(r.Name)
		if label == "" {
			label = fmt.Sprintf("%s (%s)", strings.TrimSpace(r.ModelPattern), scope)
		}
		matched = append(matched, matchedTarget{
			rule:      r,
			bucketKey: ruleKey + "|" + scope + "|" + subject,
			label:     label,
			subject:   subject,
		})
	}

	if len(matched) == 0 {
		return ModelLimitDecision{}
	}

	now := l.nowFunc()
	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Sub(l.lastReapTime) >= 15*time.Second {
		l.reapExpiredLocked(now)
	}

	// Release any previous model leases held by the same reqID (e.g. CPA auth retry).
	if reqID != "" {
		l.releaseReqLocked(reqID)
	}

	var exceededDecision ModelLimitDecision
	for _, m := range matched {
		// Prune sliding window (max 1h) for this bucket.
		ts := pruneTimeWindow(l.hits[m.bucketKey], now, time.Hour)
		if len(ts) == 0 {
			delete(l.hits, m.bucketKey)
		} else {
			l.hits[m.bucketKey] = ts
		}

		// 1. Concurrency check.
		if m.rule.MaxConcurrency > 0 {
			cur := l.inFlight[m.bucketKey]
			if cur >= m.rule.MaxConcurrency {
				exceededDecision = ModelLimitDecision{
					Exceeded:          true,
					Fallback:          normalizeLimitScope(m.rule.Scope) == protocol.LimitScopePerOAuthAuth && m.rule.FallbackOnExceed,
					RetryAfterSeconds: 5,
					RuleName:          m.label,
					Reason:            fmt.Sprintf("model %s concurrency limit [%s] reached for %s (%d/%d)", model, m.label, m.subject, cur, m.rule.MaxConcurrency),
				}
				break
			}
		}

		// 2. RPM check (60s window).
		if m.rule.MaxRPM > 0 {
			rpm := countSince(ts, now.Add(-time.Minute))
			if rpm >= m.rule.MaxRPM {
				exceededDecision = ModelLimitDecision{
					Exceeded:          true,
					Fallback:          normalizeLimitScope(m.rule.Scope) == protocol.LimitScopePerOAuthAuth && m.rule.FallbackOnExceed,
					RetryAfterSeconds: 10,
					RuleName:          m.label,
					Reason:            fmt.Sprintf("model %s RPM limit [%s] reached for %s (%d/%d per min)", model, m.label, m.subject, rpm, m.rule.MaxRPM),
				}
				break
			}
		}

		// 3. RPH check (60m window).
		if m.rule.MaxRPH > 0 {
			rph := len(ts)
			if rph >= m.rule.MaxRPH {
				exceededDecision = ModelLimitDecision{
					Exceeded:          true,
					Fallback:          normalizeLimitScope(m.rule.Scope) == protocol.LimitScopePerOAuthAuth && m.rule.FallbackOnExceed,
					RetryAfterSeconds: 60,
					RuleName:          m.label,
					Reason:            fmt.Sprintf("model %s RPH limit [%s] reached for %s (%d/%d per hour)", model, m.label, m.subject, rph, m.rule.MaxRPH),
				}
				break
			}
		}
	}

	if exceededDecision.Exceeded && enforce {
		return exceededDecision
	}

	// Commit hits and concurrency leases (in allow path OR audit observation path).
	var leases []modelLeaseEntry
	for _, m := range matched {
		if m.rule.MaxRPM > 0 || m.rule.MaxRPH > 0 {
			l.hits[m.bucketKey] = append(l.hits[m.bucketKey], now)
		}
		if m.rule.MaxConcurrency > 0 {
			l.inFlight[m.bucketKey]++
			if reqID != "" {
				leases = append(leases, modelLeaseEntry{
					bucketKey: m.bucketKey,
					expiresAt: now.Add(ttl),
				})
			}
		}
	}
	if reqID != "" && len(leases) > 0 {
		l.leasesByReq[reqID] = leases
	}
	return exceededDecision
}

// Release frees all model concurrency leases held by reqID (idempotent).
func (l *ModelLimiter) Release(reqID string) {
	if l == nil || reqID == "" {
		return
	}
	l.mu.Lock()
	l.releaseReqLocked(reqID)
	l.mu.Unlock()
}

func (l *ModelLimiter) releaseReqLocked(reqID string) {
	entries, ok := l.leasesByReq[reqID]
	if !ok {
		return
	}
	delete(l.leasesByReq, reqID)
	for _, e := range entries {
		if c := l.inFlight[e.bucketKey]; c <= 1 {
			delete(l.inFlight, e.bucketKey)
		} else {
			l.inFlight[e.bucketKey] = c - 1
		}
	}
}

func (l *ModelLimiter) reapExpiredLocked(now time.Time) {
	l.lastReapTime = now
	for reqID, entries := range l.leasesByReq {
		expired := true
		for _, e := range entries {
			if e.expiresAt.After(now) {
				expired = false
				break
			}
		}
		if expired {
			l.releaseReqLocked(reqID)
		}
	}
	if len(l.hits) > 4096 {
		for k, ts := range l.hits {
			pruned := pruneTimeWindow(ts, now, time.Hour)
			if len(pruned) == 0 {
				delete(l.hits, k)
			} else {
				l.hits[k] = pruned
			}
		}
	}
}

func normalizeLimitScope(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case protocol.LimitScopePerCaller:
		return protocol.LimitScopePerCaller
	case protocol.LimitScopePerNode:
		return protocol.LimitScopePerNode
	default:
		return protocol.LimitScopePerOAuthAuth
	}
}

func pruneTimeWindow(items []time.Time, now time.Time, win time.Duration) []time.Time {
	cut := 0
	for cut < len(items) && now.Sub(items[cut]) > win {
		cut++
	}
	if cut == 0 {
		return items
	}
	if cut >= len(items) {
		return nil
	}
	return append([]time.Time(nil), items[cut:]...)
}

func countSince(items []time.Time, since time.Time) int {
	cnt := 0
	for i := len(items) - 1; i >= 0; i-- {
		if items[i].Before(since) {
			break
		}
		cnt++
	}
	return cnt
}

// MatchModelPattern matches model against a comma-separated list of case-insensitive glob patterns (* and ?).
func MatchModelPattern(patternList, model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return false
	}
	for _, raw := range strings.Split(patternList, ",") {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		if globMatch(p, m) {
			return true
		}
	}
	return false
}

func globMatch(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}
