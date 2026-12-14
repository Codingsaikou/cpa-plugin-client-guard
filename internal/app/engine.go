package app

import (
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/alert"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/audit"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/behavior"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/identity"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/upstream"
)

const (
	RequestCacheTTL      = 10 * time.Minute
	maxRequestCacheItems = 50000
	AuthMetaCacheTTL     = 15 * time.Second
	maxAuthMetaCache     = 10000
	MaxExportRecords     = 5000
)

type CachedRequestState struct {
	CreatedAt           time.Time
	APIKey              string
	KeyMask             string
	KeyFingerprint      string
	KeyLabel            string
	KeyRule             *config.CompiledKeyRule
	Profile             identity.ClientProfile
	ProfilesByLevel     map[string]identity.ClientProfile
	RequestedModel      string
	EntryProtocol       string
	BeforeEventRecorded bool
	CallerID            string
	ClientIP            string
	DeviceID            string
	RiskScore           int
	RiskLevel           string
	RiskTags            []string
	RiskDegraded        bool
	TargetProvider      string
	TargetAuthID        string
	TargetAuthType      string
	UpstreamModel       string
	TerminatedLocally   bool
}

func (s CachedRequestState) profileForLevel(level string) identity.ClientProfile {
	if len(s.ProfilesByLevel) > 0 {
		if p, ok := s.ProfilesByLevel[config.NormalizeEnum(level, config.DetectionStandard)]; ok {
			return p
		}
	}
	return s.Profile
}

type CachedAuthMeta struct {
	ExpiresAt   time.Time
	Provider    string
	AccountType string
	AuthID      string
	Name        string
	Label       string
}

// Options wires infrastructure adapters into the GuardEngine application service.
type Options struct {
	Host        HostGateway
	Alerts      alert.Notifier
	StoreOpener StoreOpener
	StoreTester StoreTester
	NowFunc     func() time.Time
}

// GuardEngine coordinates identity detection, policy rules, behavioral risk control,
// upstream OAuth monitoring, alerting, and persistent cluster state.
type GuardEngine struct {
	cfg         atomic.Pointer[config.CompiledConfig]
	pluginID    atomic.Value
	host        HostGateway
	nowFunc     func() time.Time
	behavior    *behavior.Tracker
	alerts      alert.Notifier
	upstream    *upstream.Monitor
	storeOpener StoreOpener
	storeTester StoreTester

	reqMu     sync.RWMutex
	reqCache  map[string]CachedRequestState
	reqLastGC time.Time

	authMu    sync.RWMutex
	authCache map[string]CachedAuthMeta

	statsMu    sync.RWMutex
	nextEvtID  int64
	auditRing  []audit.Event
	auditCap   int
	counters   audit.Counters
	byClient   map[string]int64
	byProvider map[string]int64

	storeEnabled atomic.Bool
	storeMu      sync.RWMutex
	store        audit.Store
	lastStoreErr string
}

func NewGuardEngine(opts Options) *GuardEngine {
	compiled, errCompile := config.Compile(config.DefaultPluginConfig())
	if errCompile != nil {
		panic(errCompile)
	}
	nowFn := opts.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	e := &GuardEngine{
		host:        opts.Host,
		nowFunc:     nowFn,
		alerts:      opts.Alerts,
		storeOpener: opts.StoreOpener,
		storeTester: opts.StoreTester,
		reqCache:    make(map[string]CachedRequestState),
		authCache:   make(map[string]CachedAuthMeta),
		auditCap:    compiled.Raw.AuditBufferSize,
		auditRing:   make([]audit.Event, 0, compiled.Raw.AuditBufferSize),
		byClient:    make(map[string]int64),
		byProvider:  make(map[string]int64),
	}
	clockFn := func() time.Time { return e.Now() }
	e.behavior = behavior.NewTracker(clockFn)
	e.behavior.OnBanChanged = e.persistBanChange
	e.upstream = upstream.NewMonitor(clockFn)
	e.cfg.Store(compiled)
	e.pluginID.Store(config.PluginDisplayName)
	return e
}

func (e *GuardEngine) SetNowFunc(fn func() time.Time) {
	if fn != nil {
		e.nowFunc = fn
	}
}

func (e *GuardEngine) Now() time.Time {
	if e != nil && e.nowFunc != nil {
		return e.nowFunc()
	}
	return time.Now()
}

func (e *GuardEngine) CurrentConfig() *config.CompiledConfig {
	if e == nil {
		return nil
	}
	return e.cfg.Load()
}

func (e *GuardEngine) CurrentPluginID() string {
	if e == nil {
		return config.PluginDisplayName
	}
	if v, ok := e.pluginID.Load().(string); ok && strings.TrimSpace(v) != "" {
		return v
	}
	return config.PluginDisplayName
}

func (e *GuardEngine) SetPluginID(id string) {
	id = strings.TrimSpace(id)
	if id != "" {
		e.pluginID.Store(id)
	}
}

func (e *GuardEngine) Behavior() *behavior.Tracker { return e.behavior }
func (e *GuardEngine) Upstream() *upstream.Monitor { return e.upstream }
func (e *GuardEngine) Alerts() alert.Notifier      { return e.alerts }
func (e *GuardEngine) Host() HostGateway           { return e.host }

func (e *GuardEngine) ConfigureFromYAML(rawYAML []byte) error {
	compiled, errCompile := config.ParseAndCompile(rawYAML)
	if errCompile != nil {
		return errCompile
	}
	e.storeEnabled.Store(true)
	e.ApplyCompiledConfig(compiled)
	return nil
}

func (e *GuardEngine) swapCompiledConfigOnly(compiled *config.CompiledConfig) {
	if compiled == nil {
		return
	}
	e.cfg.Store(compiled)

	e.statsMu.Lock()
	newCap := compiled.Raw.AuditBufferSize
	if newCap < config.MinAuditBufferSize {
		newCap = config.DefaultAuditBufferSize
	}
	e.auditCap = newCap
	if len(e.auditRing) > newCap {
		trimmed := make([]audit.Event, newCap)
		copy(trimmed, e.auditRing[len(e.auditRing)-newCap:])
		e.auditRing = trimmed
	}
	e.statsMu.Unlock()
}

func (e *GuardEngine) ApplyCompiledConfig(compiled *config.CompiledConfig) {
	if compiled == nil {
		return
	}
	e.swapCompiledConfigOnly(compiled)
	if e.storeEnabled.Load() {
		e.ReconfigureStorage(compiled.Raw.Storage)
	}
}

func (e *GuardEngine) CurrentNodeID() string {
	if s := e.ActiveStore(); s != nil && s.NodeID() != "" {
		return s.NodeID()
	}
	if cfg := e.CurrentConfig(); cfg != nil {
		return ResolveNodeID(cfg.Raw.Storage.NodeID)
	}
	return ResolveNodeID("")
}

func ResolveNodeID(configured string) string {
	id := strings.TrimSpace(configured)
	if id != "" {
		return id
	}
	if host, errHost := os.Hostname(); errHost == nil && strings.TrimSpace(host) != "" {
		return strings.TrimSpace(host)
	}
	return "cpa-node"
}

func (e *GuardEngine) Shutdown() {
	e.CloseStorage()
	if e.alerts != nil {
		e.alerts.Shutdown()
	}
	if e.behavior != nil {
		e.behavior.ClearAll()
	}
	if e.upstream != nil {
		e.upstream.Clear()
	}
	e.reqMu.Lock()
	e.reqCache = make(map[string]CachedRequestState)
	e.reqMu.Unlock()

	e.authMu.Lock()
	e.authCache = make(map[string]CachedAuthMeta)
	e.authMu.Unlock()
}

func (e *GuardEngine) PutRequestState(requestID string, st CachedRequestState) {
	if requestID == "" {
		return
	}
	now := e.Now()
	st.CreatedAt = now
	e.reqMu.Lock()
	defer e.reqMu.Unlock()

	if len(e.reqCache) >= maxRequestCacheItems || now.Sub(e.reqLastGC) >= time.Minute {
		e.evictExpiredRequestsLocked(now)
	}
	if len(e.reqCache) >= maxRequestCacheItems {
		e.evictOldestRequestsLocked(maxRequestCacheItems / 10)
	}
	e.reqCache[requestID] = st
}

func (e *GuardEngine) GetRequestState(requestID string) (CachedRequestState, bool) {
	if requestID == "" {
		return CachedRequestState{}, false
	}
	now := e.Now()
	e.reqMu.RLock()
	st, ok := e.reqCache[requestID]
	e.reqMu.RUnlock()
	if !ok {
		return CachedRequestState{}, false
	}
	if now.Sub(st.CreatedAt) > RequestCacheTTL {
		e.DeleteRequestState(requestID)
		return CachedRequestState{}, false
	}
	return st, true
}

func (e *GuardEngine) DeleteRequestState(requestID string) {
	if requestID == "" {
		return
	}
	e.reqMu.Lock()
	delete(e.reqCache, requestID)
	e.reqMu.Unlock()
}

func (e *GuardEngine) updateRequestUpstream(requestID, provider, authID, authType, upstreamModel string, terminatedLocally bool) {
	if requestID == "" {
		return
	}
	e.reqMu.Lock()
	if st, ok := e.reqCache[requestID]; ok {
		if provider != "" {
			st.TargetProvider = provider
		}
		if authID != "" {
			st.TargetAuthID = authID
		}
		if authType != "" {
			st.TargetAuthType = authType
		}
		if upstreamModel != "" {
			st.UpstreamModel = upstreamModel
		}
		st.TerminatedLocally = terminatedLocally
		e.reqCache[requestID] = st
	}
	e.reqMu.Unlock()
}

func (e *GuardEngine) evictExpiredRequestsLocked(now time.Time) {
	e.reqLastGC = now
	for id, st := range e.reqCache {
		if now.Sub(st.CreatedAt) > RequestCacheTTL {
			delete(e.reqCache, id)
		}
	}
}

func (e *GuardEngine) evictOldestRequestsLocked(count int) {
	if count <= 0 || len(e.reqCache) == 0 {
		return
	}
	type pair struct {
		id string
		ts time.Time
	}
	items := make([]pair, 0, len(e.reqCache))
	for id, st := range e.reqCache {
		items = append(items, pair{id: id, ts: st.CreatedAt})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ts.Before(items[j].ts) })
	if count > len(items) {
		count = len(items)
	}
	for i := 0; i < count; i++ {
		delete(e.reqCache, items[i].id)
	}
}

func (e *GuardEngine) ResolveAuthMeta(authIndex string) (CachedAuthMeta, bool) {
	authIndex = strings.TrimSpace(authIndex)
	if authIndex == "" {
		return CachedAuthMeta{}, false
	}
	now := e.Now()
	e.authMu.RLock()
	entry, ok := e.authCache[authIndex]
	e.authMu.RUnlock()
	if ok && now.Before(entry.ExpiresAt) {
		return entry, true
	}

	if e.host == nil {
		return CachedAuthMeta{}, false
	}
	runtimeEntry, errGet := e.host.GetAuthRuntime(authIndex)
	if errGet != nil || runtimeEntry == nil {
		return CachedAuthMeta{}, false
	}
	provider := strings.TrimSpace(runtimeEntry.Provider)
	if provider == "" {
		provider = strings.TrimSpace(runtimeEntry.Type)
	}
	accountType := strings.ToLower(strings.TrimSpace(runtimeEntry.AccountType))
	if accountType == "" {
		if runtimeEntry.RuntimeOnly {
			accountType = "api_key"
		} else if strings.EqualFold(runtimeEntry.Source, "file") {
			accountType = "oauth"
		} else {
			accountType = "unknown"
		}
	}
	meta := CachedAuthMeta{
		ExpiresAt:   now.Add(AuthMetaCacheTTL),
		Provider:    provider,
		AccountType: accountType,
		AuthID:      strings.TrimSpace(runtimeEntry.ID),
		Name:        strings.TrimSpace(runtimeEntry.Name),
		Label:       strings.TrimSpace(runtimeEntry.Label),
	}

	e.authMu.Lock()
	if len(e.authCache) >= maxAuthMetaCache {
		for k, v := range e.authCache {
			if !now.Before(v.ExpiresAt) {
				delete(e.authCache, k)
			}
		}
		if len(e.authCache) >= maxAuthMetaCache {
			e.authCache = make(map[string]CachedAuthMeta)
		}
	}
	e.authCache[authIndex] = meta
	e.authMu.Unlock()
	return meta, true
}

func (e *GuardEngine) RecordDecision(evt audit.Event, storeEvent bool) {
	e.statsMu.Lock()
	defer e.statsMu.Unlock()

	e.counters.Total++
	switch evt.EffectiveAction {
	case config.ActionAllow:
		e.counters.Allowed++
	case config.ActionAudit:
		e.counters.Audited++
	case config.ActionReject:
		e.counters.Rejected++
		if strings.HasPrefix(evt.MatchedRule, "behavior:") {
			e.counters.RiskBlocked++
		}
	case config.ActionFallback:
		e.counters.Fallback++
	case config.ActionRateLimit:
		e.counters.RateLimited++
		e.counters.Rejected++
	case config.ActionDegrade:
		e.counters.Degraded++
		e.counters.Audited++
	case config.GlobalModeBypass:
		e.counters.Bypassed++
	}
	if evt.DetectedClient != "" {
		e.byClient[string(evt.DetectedClient)]++
	}
	if evt.TargetProvider != "" {
		e.byProvider[evt.TargetProvider]++
	}

	if !storeEvent {
		return
	}
	e.appendAuditEventLocked(evt)
}

func (e *GuardEngine) appendAuditEventOnly(evt audit.Event) {
	e.statsMu.Lock()
	defer e.statsMu.Unlock()
	e.appendAuditEventLocked(evt)
}

func (e *GuardEngine) appendAuditEventLocked(evt audit.Event) {
	e.nextEvtID++
	evt.ID = e.nextEvtID
	if evt.NodeID == "" {
		evt.NodeID = e.CurrentNodeID()
	}
	if evt.Timestamp.IsZero() {
		evt.Timestamp = e.Now().UTC()
	}
	capLimit := e.auditCap
	if capLimit < config.MinAuditBufferSize {
		capLimit = config.DefaultAuditBufferSize
	}
	if len(e.auditRing) >= capLimit {
		copy(e.auditRing, e.auditRing[1:])
		e.auditRing[len(e.auditRing)-1] = evt
	} else {
		e.auditRing = append(e.auditRing, evt)
	}
	if s := e.ActiveStore(); s != nil {
		s.EnqueueEvent(evt)
	}
}

func (e *GuardEngine) GetStatus() audit.RuntimeStatus {
	cfg := e.CurrentConfig()
	e.reqMu.RLock()
	activeReqs := len(e.reqCache)
	e.reqMu.RUnlock()

	e.statsMu.RLock()
	counters := e.counters
	byClient := make(map[string]int64, len(e.byClient))
	for k, v := range e.byClient {
		byClient[k] = v
	}
	byProvider := make(map[string]int64, len(e.byProvider))
	for k, v := range e.byProvider {
		byProvider[k] = v
	}
	e.statsMu.RUnlock()

	status := audit.RuntimeStatus{
		PluginID:       e.CurrentPluginID(),
		PluginName:     config.PluginDisplayName,
		Version:        config.PluginVersion,
		ActiveRequests: activeReqs,
		Counters:       counters,
		ByClient:       byClient,
		ByProvider:     byProvider,
		Storage:        e.StorageStatus(),
	}
	if e.behavior != nil {
		status.InFlightCalls, status.TrackedCallers, status.HighRiskCallers, status.BannedCallers = e.behavior.SummaryCounts(cfg)
	}
	if e.upstream != nil {
		um := e.upstream.Snapshot()
		status.UpstreamErrors = um.TotalErrors
		status.UpstreamPoisons = um.TotalPoisons
		status.UpstreamIncidentsCount = um.IncidentCount
	}
	if cfg != nil {
		status.GlobalMode = cfg.Raw.GlobalMode
		status.BehaviorGuardEnabled = cfg.Raw.BehaviorGuard.Enabled
		status.BehaviorGuardMode = cfg.Raw.BehaviorGuard.Mode
		status.UpstreamMonitorEnabled = cfg.Raw.UpstreamMonitor.Enabled
		status.DetectionLevel = cfg.Raw.DetectionLevel
		status.ErrorDetailMode = cfg.Raw.ErrorDetailMode
		status.RejectStatus = cfg.Raw.RejectStatus
		status.AuditBufferSize = cfg.Raw.AuditBufferSize
		status.KeyRuleCount = len(cfg.Raw.APIKeyRules)
		status.KeyGroupCount = len(cfg.Raw.KeyGroups)
		status.UpstreamCount = len(cfg.Raw.UpstreamRules)
	}
	if s := e.ActiveStore(); s != nil {
		status.Cluster = e.buildClusterSummary(s, counters, byClient, byProvider)
	}
	return status
}

func (e *GuardEngine) QueryAuditEvents(filter audit.QueryFilter) []audit.Event {
	return e.QueryAuditEventsResult(filter).Events
}

func (e *GuardEngine) QueryAuditEventsResult(filter audit.QueryFilter) audit.QueryResult {
	if s := e.ActiveStore(); s != nil {
		if res, errQ := s.QueryEvents(filter); errQ == nil {
			return res
		}
	}

	limit := filter.Limit
	if limit <= 0 || limit > MaxExportRecords {
		limit = 200
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	actionFilter := strings.ToLower(strings.TrimSpace(filter.Action))
	clientFilter := strings.ToLower(strings.TrimSpace(filter.Client))
	providerFilter := strings.ToLower(strings.TrimSpace(filter.Provider))
	nodeFilter := strings.TrimSpace(filter.NodeID)
	fpFilter := strings.ToLower(strings.TrimSpace(filter.KeyFingerprint))

	e.statsMu.RLock()
	defer e.statsMu.RUnlock()

	matched := make([]audit.Event, 0, len(e.auditRing))
	for i := len(e.auditRing) - 1; i >= 0; i-- {
		evt := e.auditRing[i]
		if actionFilter != "" && strings.ToLower(evt.EffectiveAction) != actionFilter {
			continue
		}
		if clientFilter != "" && strings.ToLower(string(evt.DetectedClient)) != clientFilter {
			continue
		}
		if providerFilter != "" && strings.ToLower(evt.TargetProvider) != providerFilter {
			continue
		}
		if nodeFilter != "" && evt.NodeID != nodeFilter {
			continue
		}
		if filter.SinceMS > 0 && evt.Timestamp.UTC().UnixMilli() < filter.SinceMS {
			continue
		}
		if filter.UntilMS > 0 && evt.Timestamp.UTC().UnixMilli() > filter.UntilMS {
			continue
		}
		if fpFilter != "" && !strings.Contains(strings.ToLower(evt.KeyFingerprint), fpFilter) &&
			!strings.Contains(strings.ToLower(evt.KeyLabel), fpFilter) &&
			!strings.Contains(strings.ToLower(evt.KeyMask), fpFilter) &&
			!strings.Contains(strings.ToLower(evt.CallerID), fpFilter) &&
			!strings.Contains(strings.ToLower(evt.Reason), fpFilter) {
			continue
		}
		matched = append(matched, evt)
	}

	total := int64(len(matched))
	if offset >= len(matched) {
		matched = []audit.Event{}
	} else {
		end := min(offset+limit, len(matched))
		matched = matched[offset:end]
	}

	return audit.QueryResult{
		Events:        matched,
		Count:         len(matched),
		Total:         total,
		Offset:        offset,
		Limit:         limit,
		StorageDriver: config.StorageDriverMemory,
		Nodes:         []string{e.CurrentNodeID()},
	}
}

func (e *GuardEngine) ClearAuditAndStats() {
	e.statsMu.Lock()
	e.auditRing = e.auditRing[:0]
	e.counters = audit.Counters{}
	e.byClient = make(map[string]int64)
	e.byProvider = make(map[string]int64)
	e.statsMu.Unlock()

	if s := e.ActiveStore(); s != nil {
		_ = s.ClearEvents()
	}
	if e.upstream != nil {
		e.upstream.Clear()
	}
}
