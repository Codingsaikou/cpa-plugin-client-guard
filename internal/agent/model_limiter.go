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

type modelHitRecord struct {
	bucketKeys []string
	ts         time.Time
}

// ModelLimitDecision summarizes the outcome of evaluating model_rate_limits for one request.
type ModelLimitDecision struct {
	Exceeded                bool
	Fallback                bool
	RetryAfterSeconds       int
	RuleName                string
	Reason                  string
	NodeOAuthConcurrencyCap int  // >0 when a matching node-specific per_oauth_auth rule explicitly sets max_concurrency
	NodeOAuthExempt         bool // true when a matching node-specific per_oauth_auth rule explicitly sets 0/0/0 (exempt)
}

// ModelLimiter enforces generic wildcard model concurrency, RPM, and RPH gates in O(1) memory
// across per_oauth_auth, per_caller, and per_node scopes inside the CPA agent.
type ModelLimiter struct {
	mu            sync.Mutex
	nowFunc       func() time.Time
	leasesByReq   map[string][]modelLeaseEntry
	lastHitsByReq map[string]modelHitRecord
	inFlight      map[string]int
	hits          map[string][]time.Time
	lastReapTime  time.Time
}

func NewModelLimiter(nowFunc func() time.Time) *ModelLimiter {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &ModelLimiter{
		nowFunc:       nowFunc,
		leasesByReq:   make(map[string][]modelLeaseEntry),
		lastHitsByReq: make(map[string]modelHitRecord),
		inFlight:      make(map[string]int),
		hits:          make(map[string][]time.Time),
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
	nodeOAuthConcCap := 0
	nodeOAuthExempt := false

	// Deterministic 4-tier priority per scope:
	//  1. Node-specific + specific model pattern
	//  2. Node-specific + catch-all "*"
	//  3. Global + specific model pattern
	//  4. Global + catch-all "*"
	// Node-specific rules replace (never stack with) global rules in the same scope.
	for _, wantNodeSpecific := range []bool{true, false} {
		for _, wantCatchAll := range []bool{false, true} {
			for i, r := range rules {
				if !r.Enabled {
					continue
				}
				isNodeRule := r.IsNodeSpecific()
				if isNodeRule != wantNodeSpecific {
					continue
				}
				if isNodeRule && !r.AppliesToNode(nodeID) {
					continue
				}
				if isCatchAllModelPattern(r.ModelPattern) != wantCatchAll {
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

				if r.MaxConcurrency <= 0 && r.MaxRPM <= 0 && r.MaxRPH <= 0 {
					if isNodeRule {
						// Explicit 0/0/0 node-specific rule exempts this node from any global rule in the same scope.
						seenScope[scope] = true
						if scope == protocol.LimitScopePerOAuthAuth {
							nodeOAuthExempt = true
						}
					}
					continue
				}

				seenScope[scope] = true
				if isNodeRule && scope == protocol.LimitScopePerOAuthAuth && r.MaxConcurrency > 0 {
					nodeOAuthConcCap = r.MaxConcurrency
				}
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
		}
	}

	if len(matched) == 0 {
		return ModelLimitDecision{
			NodeOAuthConcurrencyCap: nodeOAuthConcCap,
			NodeOAuthExempt:         nodeOAuthExempt,
		}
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

	exceededDecision.NodeOAuthConcurrencyCap = nodeOAuthConcCap
	exceededDecision.NodeOAuthExempt = nodeOAuthExempt
	if exceededDecision.Exceeded && enforce {
		return exceededDecision
	}

	// Commit hits and concurrency leases (in allow path OR audit observation path).
	var leases []modelLeaseEntry
	var hitBuckets []string
	for _, m := range matched {
		if m.rule.MaxRPM > 0 || m.rule.MaxRPH > 0 {
			l.hits[m.bucketKey] = append(l.hits[m.bucketKey], now)
			if reqID != "" {
				hitBuckets = append(hitBuckets, m.bucketKey)
			}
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
	if reqID != "" {
		if len(leases) > 0 {
			l.leasesByReq[reqID] = leases
		}
		if len(hitBuckets) > 0 {
			l.lastHitsByReq[reqID] = modelHitRecord{bucketKeys: hitBuckets, ts: now}
		}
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
	delete(l.lastHitsByReq, reqID)
	l.mu.Unlock()
}

// Rollback releases concurrency leases AND reverts RPM/RPH hits recorded for reqID
// when a downstream gate (such as the outer OAuth concurrency cap) rejects the request.
func (l *ModelLimiter) Rollback(reqID string) {
	if l == nil || reqID == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.releaseReqLocked(reqID)
	rec, ok := l.lastHitsByReq[reqID]
	if !ok {
		return
	}
	delete(l.lastHitsByReq, reqID)
	for _, bk := range rec.bucketKeys {
		ts := l.hits[bk]
		for i := len(ts) - 1; i >= 0; i-- {
			if ts[i].Equal(rec.ts) {
				ts = append(ts[:i], ts[i+1:]...)
				break
			}
		}
		if len(ts) == 0 {
			delete(l.hits, bk)
		} else {
			l.hits[bk] = ts
		}
	}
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
	if len(l.lastHitsByReq) > 4096 {
		cutoff := now.Add(-15 * time.Minute)
		for rid, rec := range l.lastHitsByReq {
			if rec.ts.Before(cutoff) {
				delete(l.lastHitsByReq, rid)
			}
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

func isCatchAllModelPattern(patternList string) bool {
	hasAny := false
	for _, raw := range strings.Split(patternList, ",") {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		hasAny = true
		if p != "*" {
			return false
		}
	}
	return hasAny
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
