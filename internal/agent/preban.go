package agent

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	localPreBanMaxTTL     = 60 * time.Second
	localPreBanHitWindow  = 24 * time.Hour
	localPreBanMaxCallers = 4096
)

type localPreBanEntry struct {
	reason       string
	createdAt    time.Time
	expiresAt    time.Time
	ackIngestRev int64
}

// LocalPreBanPool provides 0ms in-process pre-banning on a CPA node when a caller triggers
// deterministic high-risk content-safety refusals (e.g. cyber / reasoning_extraction).
// It bridges the brief async roundtrip to the control plane so immediate client retries
// (typically 0.5-1.2s later) are blocked locally without reaching upstream a second time,
// and reconciles cleanly once the control-plane snapshot catches up (never leaving stale bans
// after an admin unban).
type LocalPreBanPool struct {
	mu      sync.Mutex
	hits    map[string][]time.Time
	entries map[string]localPreBanEntry
}

func NewLocalPreBanPool() *LocalPreBanPool {
	return &LocalPreBanPool{
		hits:    make(map[string][]time.Time),
		entries: make(map[string]localPreBanEntry),
	}
}

// MatchAndRecord inspects an upstream error message against compiled high-risk content-filter keywords.
// Returns (matched, preBanned, matchedKeyword). When preBanned is true, callerID is immediately locked
// locally in memory for up to localPreBanMaxTTL until reconciled by the control-plane snapshot.
func (p *LocalPreBanPool) MatchAndRecord(callerID, errSummary string, snap *CompiledSnapshot, enforce bool, now time.Time) (matched bool, preBanned bool, keyword string) {
	if p == nil || snap == nil || !snap.ContentFilterAutoBanEnabled || len(snap.ContentFilterKeywordsLower) == 0 {
		return false, false, ""
	}
	cid := strings.TrimSpace(callerID)
	if cid == "" || cid == "anonymous" {
		return false, false, ""
	}
	lowerErr := strings.ToLower(strings.TrimSpace(errSummary))
	if lowerErr == "" {
		return false, false, ""
	}

	idx := -1
	for i, kw := range snap.ContentFilterKeywordsLower {
		if strings.Contains(lowerErr, kw) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return false, false, ""
	}
	keyword = snap.ContentFilterKeywords[idx]
	if !enforce {
		return true, false, keyword
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.hits) >= localPreBanMaxCallers {
		cutoff := now.Add(-localPreBanHitWindow)
		for k, ts := range p.hits {
			pruned := pruneTimestampsSince(ts, cutoff)
			if len(pruned) == 0 {
				delete(p.hits, k)
			} else {
				p.hits[k] = pruned
			}
		}
		if len(p.hits) >= localPreBanMaxCallers {
			p.hits = make(map[string][]time.Time, 128)
		}
	}

	list := pruneTimestampsSince(p.hits[cid], now.Add(-localPreBanHitWindow))
	list = append(list, now)
	p.hits[cid] = list

	th := snap.ContentFilterThreshold
	if th <= 0 {
		th = 1
	}
	if len(list) < th {
		return true, false, keyword
	}

	summary := strings.TrimSpace(errSummary)
	if len(summary) > 180 {
		summary = summary[:180] + "..."
	}
	p.entries[cid] = localPreBanEntry{
		reason:    fmt.Sprintf("触发高危内容安全拒答 [%s]（本节点即时拦截，全集群同步中）: %s", keyword, summary),
		createdAt: now,
		expiresAt: now.Add(localPreBanMaxTTL),
	}
	return true, true, keyword
}

// Lookup checks whether callerID currently has an active local pre-ban.
func (p *LocalPreBanPool) Lookup(callerID string, now time.Time) (string, bool) {
	if p == nil || callerID == "" {
		return "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, k := range callerLookupKeys(callerID) {
		e, ok := p.entries[k]
		if !ok {
			continue
		}
		if !e.expiresAt.After(now) {
			delete(p.entries, k)
			continue
		}
		return e.reason, true
	}
	return "", false
}

// OnIngestAck records that the control plane finished processing all events sent at or before
// batchSentAt and reached snapshot revision ackRev.
func (p *LocalPreBanPool) OnIngestAck(ackRev int64, batchSentAt time.Time) {
	if p == nil || ackRev <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for cid, e := range p.entries {
		if !e.createdAt.After(batchSentAt) && ackRev > e.ackIngestRev {
			e.ackIngestRev = ackRev
			p.entries[cid] = e
		}
	}
}

// OnSnapshotApplied reconciles local pre-bans against the latest authoritative control-plane snapshot.
// Once the control plane either bans the caller authoritatively OR reaches ackIngestRev without banning
// (e.g. admin unbanned or caller was whitelisted centrally), the local pre-ban entry is removed immediately.
func (p *LocalPreBanPool) OnSnapshotApplied(snap *CompiledSnapshot, now time.Time) {
	if p == nil || snap == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for cid, e := range p.entries {
		if !e.expiresAt.After(now) {
			delete(p.entries, cid)
			continue
		}
		if _, banned := snap.LookupBanned(cid, now); banned {
			delete(p.entries, cid)
			continue
		}
		if e.ackIngestRev > 0 && snap.Raw.Revision >= e.ackIngestRev {
			delete(p.entries, cid)
		}
	}
}

func (p *LocalPreBanPool) ActiveCount(now time.Time) int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for cid, e := range p.entries {
		if !e.expiresAt.After(now) {
			delete(p.entries, cid)
			continue
		}
		n++
	}
	return n
}

func callerLookupKeys(callerID string) []string {
	trimmed := strings.TrimPrefix(callerID, "hdr:")
	if trimmed != callerID {
		return []string{callerID, trimmed}
	}
	return []string{callerID, "hdr:" + callerID}
}

func pruneTimestampsSince(items []time.Time, cutoff time.Time) []time.Time {
	cut := 0
	for cut < len(items) && items[cut].Before(cutoff) {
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
