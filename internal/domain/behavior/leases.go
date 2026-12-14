package behavior

import (
	"sort"
	"strings"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
)

// ReleaseRequestLeases frees both caller and OAuth credential concurrency slots on OnComplete.
func (b *Tracker) ReleaseRequestLeases(requestID string) {
	if requestID == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.releaseCallerLeaseLocked(requestID)
	b.releaseAuthLeaseLocked(requestID)
}

// ReleaseAuthLease frees only the OAuth credential concurrency slot (for credential fallback retries).
func (b *Tracker) ReleaseAuthLease(requestID string) {
	if requestID == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.releaseAuthLeaseLocked(requestID)
}

func (b *Tracker) getOrCreateCallerLocked(callerID, display, label string, now time.Time, maxTracked int) *callerProfile {
	if cp, ok := b.callers[callerID]; ok {
		return cp
	}
	if maxTracked > 0 && len(b.callers) >= maxTracked {
		b.evictOldestCallersLocked(max(1, maxTracked/10))
	}
	cp := &callerProfile{
		callerID:       callerID,
		callerDisplay:  display,
		keyLabel:       label,
		lastSeen:       now,
		subnetActivity: make(map[string]*subnetWindow),
		deviceActivity: make(map[string]time.Time),
		uaActivity:     make(map[string]time.Time),
		clientTypes:    make(map[config.ClientType]time.Time),
		activeHours:    make(map[int64]struct{}),
		lastRiskLevel:  config.RiskLevelNormal,
	}
	b.callers[callerID] = cp
	return cp
}

func (b *Tracker) acquireCallerLeaseLocked(requestID, callerID string, now time.Time, ttl time.Duration) {
	if b.activeCallerLeases[callerID] == nil {
		b.activeCallerLeases[callerID] = make(map[string]time.Time)
	}
	b.activeCallerLeases[callerID][requestID] = now.Add(ttl)
	b.recordRequestRefLocked(requestID, callerID, "", now)
}

func (b *Tracker) acquireAuthLeaseLocked(requestID, callerID, authID string, now time.Time, ttl time.Duration) {
	if b.activeAuthLeases[authID] == nil {
		b.activeAuthLeases[authID] = make(map[string]time.Time)
	}
	b.activeAuthLeases[authID][requestID] = now.Add(ttl)
	b.recordRequestRefLocked(requestID, callerID, authID, now)
}

func (b *Tracker) recordRequestRefLocked(requestID, callerID, authID string, now time.Time) {
	if requestID == "" {
		return
	}
	ref := b.requestRefs[requestID]
	if callerID != "" {
		ref.callerID = callerID
	}
	if authID != "" {
		ref.authID = authID
	}
	ref.ts = now
	b.requestRefs[requestID] = ref
}

func (b *Tracker) recordTraceRefLocked(traceID, callerID string, now time.Time) {
	traceID = strings.TrimSpace(traceID)
	if traceID == "" || callerID == "" {
		return
	}
	b.traceRefs[traceID] = requestCallerRef{
		callerID: callerID,
		ts:       now,
	}
}

func (b *Tracker) releaseCallerLeaseLocked(requestID string) {
	ref, ok := b.requestRefs[requestID]
	if !ok || ref.callerID == "" {
		return
	}
	if leases, exists := b.activeCallerLeases[ref.callerID]; exists {
		delete(leases, requestID)
		if len(leases) == 0 {
			delete(b.activeCallerLeases, ref.callerID)
		}
	}
}

func (b *Tracker) releaseAuthLeaseLocked(requestID string) {
	ref, ok := b.requestRefs[requestID]
	if !ok || ref.authID == "" {
		return
	}
	if leases, exists := b.activeAuthLeases[ref.authID]; exists {
		delete(leases, requestID)
		if len(leases) == 0 {
			delete(b.activeAuthLeases, ref.authID)
		}
	}
	ref.authID = ""
	b.requestRefs[requestID] = ref
}

func (b *Tracker) reapExpiredLeasesLocked(now time.Time) {
	for cid, leases := range b.activeCallerLeases {
		for reqID, exp := range leases {
			if !now.Before(exp) {
				delete(leases, reqID)
			}
		}
		if len(leases) == 0 {
			delete(b.activeCallerLeases, cid)
		}
	}
	for aid, leases := range b.activeAuthLeases {
		for reqID, exp := range leases {
			if !now.Before(exp) {
				delete(leases, reqID)
			}
		}
		if len(leases) == 0 {
			delete(b.activeAuthLeases, aid)
		}
	}
}

func (b *Tracker) maybeGCLocked(now time.Time, maxTracked int) {
	if now.Sub(b.lastGC) < time.Minute && len(b.requestRefs) < maxRequestCallerRefs && len(b.traceRefs) < maxRequestCallerRefs {
		return
	}
	b.lastGC = now
	refCutoff := now.Add(-requestCallerRefTTL)
	for reqID, ref := range b.requestRefs {
		if ref.ts.Before(refCutoff) {
			delete(b.requestRefs, reqID)
		}
	}
	for traceID, ref := range b.traceRefs {
		if ref.ts.Before(refCutoff) {
			delete(b.traceRefs, traceID)
		}
	}
	idleCutoff := now.Add(-callerProfileIdleTTL)
	for cid, cp := range b.callers {
		if cp.lastSeen.Before(idleCutoff) && len(b.activeCallerLeases[cid]) == 0 && (cp.bannedUntil.IsZero() || !now.Before(cp.bannedUntil)) {
			delete(b.callers, cid)
		}
	}
	if maxTracked > 0 && len(b.callers) > maxTracked {
		b.evictOldestCallersLocked(len(b.callers) - maxTracked)
	}
}

func (b *Tracker) evictOldestCallersLocked(count int) {
	if count <= 0 || len(b.callers) == 0 {
		return
	}
	type pair struct {
		id string
		ts time.Time
	}
	items := make([]pair, 0, len(b.callers))
	for id, cp := range b.callers {
		if len(b.activeCallerLeases[id]) > 0 {
			continue
		}
		items = append(items, pair{id: id, ts: cp.lastSeen})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ts.Before(items[j].ts) })
	if count > len(items) {
		count = len(items)
	}
	for i := 0; i < count; i++ {
		delete(b.callers, items[i].id)
	}
}
