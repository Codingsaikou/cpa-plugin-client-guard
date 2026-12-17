package controlplane

import (
	"sort"
	"strings"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/upstream"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
)

const (
	AuthHealthHealthy    = "healthy"
	AuthHealthCrowded    = "crowded"
	AuthHealthOverloaded = "overloaded"
	AuthHealthPoisoned   = "poisoned"
)

// OAuthAuthHealthView summarizes 24h crowding, rate-limit, error, and poison pressure
// for one upstream OAuth credential on one CPA node.
type OAuthAuthHealthView struct {
	NodeID           string     `json:"node_id"`
	Provider         string     `json:"provider"`
	AuthID           string     `json:"auth_id"`
	HealthStatus     string     `json:"health_status"` // healthy | crowded | overloaded | poisoned
	Reqs1m           int        `json:"reqs_1m"`
	Reqs1h           int        `json:"reqs_1h"`
	Reqs24h          int        `json:"reqs_24h"`
	ActiveCallers24h int        `json:"active_callers_24h"`
	CallerNames      []string   `json:"caller_names,omitempty"`
	CapHits24h       int        `json:"cap_hits_24h"`
	RateLimit42924h  int        `json:"rate_limit_429_24h"`
	Error5xx24h      int        `json:"error_5xx_24h"`
	ContentFilter24h int        `json:"content_filter_24h"`
	PoisonCount24h   int        `json:"poison_count_24h"`
	LastError        string     `json:"last_error,omitempty"`
	LastErrorAt      *time.Time `json:"last_error_at,omitempty"`
	LastSeen         time.Time  `json:"last_seen"`
}

type oauthAuthHealthState struct {
	nodeID        string
	provider      string
	authID        string
	reqTimes      []time.Time
	callers       map[string]authCallerSeen
	capHits       []time.Time
	rateLimit429  []time.Time
	error5xx      []time.Time
	contentFilter []time.Time
	poisonHits    []time.Time
	lastError     string
	lastErrorAt   time.Time
	lastSeen      time.Time
}

type authCallerSeen struct {
	display  string
	lastSeen time.Time
}

func isOAuthAuthRef(authID, authType string) bool {
	id := strings.TrimSpace(authID)
	if id == "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(authType), "oauth") {
		return true
	}
	return strings.HasSuffix(strings.ToLower(id), ".json")
}

func (a *Analyzer) getOrCreateAuthHealthLocked(nodeID, provider, authID string, now time.Time) *oauthAuthHealthState {
	key := nodeID + "|" + authID
	st, ok := a.authHealth[key]
	if !ok {
		if len(a.authHealth) >= 4096 {
			cutoff := now.Add(-24 * time.Hour)
			for k, v := range a.authHealth {
				if v.lastSeen.Before(cutoff) {
					delete(a.authHealth, k)
				}
			}
		}
		st = &oauthAuthHealthState{
			nodeID:   nodeID,
			provider: provider,
			authID:   authID,
			callers:  make(map[string]authCallerSeen),
		}
		a.authHealth[key] = st
	}
	if provider != "" && st.provider == "" {
		st.provider = provider
	}
	if now.After(st.lastSeen) {
		st.lastSeen = now
	}
	return st
}

func (a *Analyzer) recordAuthHealthRequestLocked(ev protocol.TelemetryEvent, canonicalID, display string, now time.Time) {
	if !isOAuthAuthRef(ev.TargetAuthID, ev.TargetAuthType) {
		return
	}
	st := a.getOrCreateAuthHealthLocked(ev.NodeID, ev.TargetProvider, ev.TargetAuthID, now)
	st.reqTimes = append(st.reqTimes, now)
	if len(st.reqTimes) > 10000 {
		st.reqTimes = pruneWindow(st.reqTimes, now, 24*time.Hour)
		if len(st.reqTimes) > 10000 {
			st.reqTimes = st.reqTimes[len(st.reqTimes)-10000:]
		}
	}
	if canonicalID != "" && canonicalID != "anonymous" {
		st.callers[canonicalID] = authCallerSeen{
			display:  nonEmpty(display, canonicalID),
			lastSeen: now,
		}
	}
	if strings.Contains(ev.Reason, "oauth_cap") || strings.Contains(ev.Reason, "model_limit") ||
		strings.Contains(ev.Reason, "concurrency saturated") || strings.Contains(ev.Reason, "concurrency limit") ||
		strings.Contains(ev.Reason, "RPM limit") || strings.Contains(ev.Reason, "RPH limit") {
		st.capHits = append(st.capHits, now)
	}
}

func (a *Analyzer) recordAuthHealthIncidentLocked(nodeID, provider, authID, authType, category, errSummary string, now time.Time) {
	if !isOAuthAuthRef(authID, authType) {
		return
	}
	st := a.getOrCreateAuthHealthLocked(nodeID, provider, authID, now)
	switch category {
	case upstream.CategoryPoison:
		st.poisonHits = append(st.poisonHits, now)
	case upstream.CategoryRateLimit:
		st.rateLimit429 = append(st.rateLimit429, now)
	case upstream.CategoryContentFilter:
		st.contentFilter = append(st.contentFilter, now)
	case upstream.CategoryServer5xx:
		st.error5xx = append(st.error5xx, now)
	}
	if errSummary != "" && !now.Before(st.lastErrorAt) {
		st.lastError = errSummary
		st.lastErrorAt = now
	}
}

func isLocalPluginTermination(errSummary string) bool {
	return strings.Contains(strings.ToLower(strings.TrimSpace(errSummary)), "request terminated by plugin")
}

// HydrateAuthHealthFromIncidents seeds OAuth credential error/poison/429 state from persisted
// incidents so the health dashboard remains populated immediately across control-plane restarts.
func (a *Analyzer) HydrateAuthHealthFromIncidents(incidents []upstream.Incident) {
	now := a.nowFunc()
	cutoff := now.Add(-24 * time.Hour)
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, inc := range incidents {
		if inc.Timestamp.Before(cutoff) || isLocalPluginTermination(inc.ErrorSummary) {
			continue
		}
		a.recordAuthHealthIncidentLocked(
			inc.NodeID, inc.TargetProvider, inc.TargetAuthID, inc.TargetAuthType,
			inc.Category, inc.ErrorSummary, inc.Timestamp,
		)
		if inc.CallerID != "" && inc.CallerID != "anonymous" && isOAuthAuthRef(inc.TargetAuthID, inc.TargetAuthType) {
			st := a.getOrCreateAuthHealthLocked(inc.NodeID, inc.TargetProvider, inc.TargetAuthID, inc.Timestamp)
			if existing, exists := st.callers[inc.CallerID]; !exists || inc.Timestamp.After(existing.lastSeen) {
				st.callers[inc.CallerID] = authCallerSeen{
					display:  nonEmpty(inc.KeyMask, inc.CallerID),
					lastSeen: inc.Timestamp,
				}
			}
		}
	}
}

// ListAuthHealthViews returns sorted 24h OAuth credential health & crowding summaries.
func (a *Analyzer) ListAuthHealthViews() []OAuthAuthHealthView {
	now := a.nowFunc()
	a.mu.Lock()
	defer a.mu.Unlock()

	views := make([]OAuthAuthHealthView, 0, len(a.authHealth))
	for key, st := range a.authHealth {
		st.reqTimes = pruneWindow(st.reqTimes, now, 24*time.Hour)
		st.capHits = pruneWindow(st.capHits, now, 24*time.Hour)
		st.rateLimit429 = pruneWindow(st.rateLimit429, now, 24*time.Hour)
		st.error5xx = pruneWindow(st.error5xx, now, 24*time.Hour)
		st.contentFilter = pruneWindow(st.contentFilter, now, 24*time.Hour)
		st.poisonHits = pruneWindow(st.poisonHits, now, 24*time.Hour)

		callerNames := make([]string, 0, len(st.callers))
		for cid, info := range st.callers {
			if now.Sub(info.lastSeen) > 24*time.Hour {
				delete(st.callers, cid)
				continue
			}
			callerNames = append(callerNames, info.display)
		}
		sort.Strings(callerNames)

		if len(st.reqTimes) == 0 && len(st.rateLimit429) == 0 && len(st.error5xx) == 0 && len(st.poisonHits) == 0 && len(st.contentFilter) == 0 {
			if now.Sub(st.lastSeen) > 24*time.Hour {
				delete(a.authHealth, key)
				continue
			}
		}

		reqs1m := countTimestampsWithin(st.reqTimes, now, time.Minute)
		reqs1h := countTimestampsWithin(st.reqTimes, now, time.Hour)
		reqs24h := len(st.reqTimes)

		status := AuthHealthHealthy
		switch {
		case len(st.poisonHits) > 0:
			status = AuthHealthPoisoned
		case len(st.rateLimit429) > 0 || len(st.error5xx) >= 3 || len(st.contentFilter) > 0 ||
			len(st.capHits) >= 5 || (len(callerNames) >= 3 && reqs24h >= 500):
			status = AuthHealthOverloaded
		case len(callerNames) >= 3 || reqs1h >= 120 || len(st.capHits) > 0:
			status = AuthHealthCrowded
		}

		var errAtPtr *time.Time
		if !st.lastErrorAt.IsZero() && now.Sub(st.lastErrorAt) <= 24*time.Hour {
			t := st.lastErrorAt
			errAtPtr = &t
		}
		lastErr := ""
		if errAtPtr != nil {
			lastErr = st.lastError
		}

		views = append(views, OAuthAuthHealthView{
			NodeID:           st.nodeID,
			Provider:         st.provider,
			AuthID:           st.authID,
			HealthStatus:     status,
			Reqs1m:           reqs1m,
			Reqs1h:           reqs1h,
			Reqs24h:          reqs24h,
			ActiveCallers24h: len(callerNames),
			CallerNames:      callerNames,
			CapHits24h:       len(st.capHits),
			RateLimit42924h:  len(st.rateLimit429),
			Error5xx24h:      len(st.error5xx),
			ContentFilter24h: len(st.contentFilter),
			PoisonCount24h:   len(st.poisonHits),
			LastError:        lastErr,
			LastErrorAt:      errAtPtr,
			LastSeen:         st.lastSeen,
		})
	}

	sort.Slice(views, func(i, j int) bool {
		ri, rj := authHealthSeverity(views[i].HealthStatus), authHealthSeverity(views[j].HealthStatus)
		if ri != rj {
			return ri > rj
		}
		if views[i].Reqs24h != views[j].Reqs24h {
			return views[i].Reqs24h > views[j].Reqs24h
		}
		return views[i].NodeID < views[j].NodeID
	})
	return views
}

// DismissAuthHealth removes a retired or replaced OAuth credential from the 24h health dashboard.
func (a *Analyzer) DismissAuthHealth(nodeID, authID string) bool {
	key := strings.TrimSpace(nodeID) + "|" + strings.TrimSpace(authID)
	a.mu.Lock()
	defer a.mu.Unlock()
	_, existed := a.authHealth[key]
	delete(a.authHealth, key)
	return existed
}

func authHealthSeverity(status string) int {
	switch status {
	case AuthHealthPoisoned:
		return 4
	case AuthHealthOverloaded:
		return 3
	case AuthHealthCrowded:
		return 2
	default:
		return 1
	}
}

func countTimestampsWithin(items []time.Time, now time.Time, win time.Duration) int {
	cutoff := now.Add(-win)
	cnt := 0
	for i := len(items) - 1; i >= 0; i-- {
		if items[i].Before(cutoff) {
			break
		}
		cnt++
	}
	return cnt
}
