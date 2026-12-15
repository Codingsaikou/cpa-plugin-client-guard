package agent

import (
	"sync"
	"time"
)

type oauthLease struct {
	authID    string
	expiresAt time.Time
}

// OAuthLeasePool enforces per-OAuth-account in-flight concurrency slots inside the CPA process.
// Unlike Nginx (which only sees inbound API keys), only the CPA agent knows which concrete
// OAuth credential (auth_id) was picked in AfterAuth and can smoothly trigger auth fallback.
type OAuthLeasePool struct {
	mu           sync.Mutex
	nowFunc      func() time.Time
	byReqID      map[string]oauthLease
	countByAuth  map[string]int
	lastReapTime time.Time
}

func NewOAuthLeasePool(nowFunc func() time.Time) *OAuthLeasePool {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &OAuthLeasePool{
		nowFunc:     nowFunc,
		byReqID:     make(map[string]oauthLease),
		countByAuth: make(map[string]int),
	}
}

// TryAcquire reserves one concurrency slot for authID on behalf of reqID.
// Returns (true, currentInFlight) on success, or (false, currentInFlight) if saturated.
func (p *OAuthLeasePool) TryAcquire(reqID, authID string, maxConcurrency int, ttl time.Duration) (bool, int) {
	if maxConcurrency <= 0 || authID == "" {
		return true, 0
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	now := p.nowFunc()

	p.mu.Lock()
	defer p.mu.Unlock()

	if now.Sub(p.lastReapTime) >= 15*time.Second {
		p.reapExpiredLocked(now)
	}

	// If this reqID already held a lease (e.g. CPA auth retry), release the previous slot first.
	if prev, exists := p.byReqID[reqID]; exists {
		p.releaseLocked(reqID, prev)
	}

	cur := p.countByAuth[authID]
	if cur >= maxConcurrency {
		return false, cur
	}

	if reqID != "" {
		p.byReqID[reqID] = oauthLease{
			authID:    authID,
			expiresAt: now.Add(ttl),
		}
	}
	p.countByAuth[authID] = cur + 1
	return true, cur + 1
}

// Release frees the slot held by reqID (idempotent).
func (p *OAuthLeasePool) Release(reqID string) {
	if reqID == "" {
		return
	}
	p.mu.Lock()
	if lease, ok := p.byReqID[reqID]; ok {
		p.releaseLocked(reqID, lease)
	}
	p.mu.Unlock()
}

// InFlightTotal returns the total number of active OAuth leases on this CPA node.
func (p *OAuthLeasePool) InFlightTotal() int {
	now := p.nowFunc()
	p.mu.Lock()
	defer p.mu.Unlock()
	if now.Sub(p.lastReapTime) >= 15*time.Second {
		p.reapExpiredLocked(now)
	}
	return len(p.byReqID)
}

func (p *OAuthLeasePool) releaseLocked(reqID string, lease oauthLease) {
	delete(p.byReqID, reqID)
	if c := p.countByAuth[lease.authID]; c <= 1 {
		delete(p.countByAuth, lease.authID)
	} else {
		p.countByAuth[lease.authID] = c - 1
	}
}

func (p *OAuthLeasePool) reapExpiredLocked(now time.Time) {
	p.lastReapTime = now
	for rid, lease := range p.byReqID {
		if !lease.expiresAt.After(now) {
			p.releaseLocked(rid, lease)
		}
	}
}
