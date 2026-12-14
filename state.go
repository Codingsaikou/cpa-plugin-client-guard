package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MoeForge/moego/json"
)

const (
	requestCacheTTL      = 10 * time.Minute
	maxRequestCacheItems = 50000
	authMetaCacheTTL     = 15 * time.Second
	maxAuthMetaCache     = 10000
)

// AuditEvent captures one policy evaluation outcome for operator visibility in the UI/API.
// It never stores raw API keys or user message bodies.
type AuditEvent struct {
	ID              int64      `json:"id"`
	NodeID          string     `json:"node_id,omitempty"`
	Timestamp       time.Time  `json:"timestamp"`
	RequestID       string     `json:"request_id,omitempty"`
	TraceID         string     `json:"trace_id,omitempty"`
	Phase           string     `json:"phase"`
	GlobalMode      string     `json:"global_mode"`
	KeyMask         string     `json:"key_mask"`
	KeyFingerprint  string     `json:"key_fingerprint"`
	KeyLabel        string     `json:"key_label,omitempty"`
	EntryProtocol   string     `json:"entry_protocol"`
	RequestedModel  string     `json:"requested_model,omitempty"`
	UpstreamModel   string     `json:"upstream_model,omitempty"`
	DetectedClient  ClientType `json:"detected_client"`
	ClaimedClient   ClientType `json:"claimed_client,omitempty"`
	Subclient       string     `json:"subclient,omitempty"`
	Confidence      string     `json:"confidence"`
	MatchedSignals  []string   `json:"matched_signals,omitempty"`
	ConflictSignals []string   `json:"conflict_signals,omitempty"`
	TargetProvider  string     `json:"target_provider,omitempty"`
	TargetAuthID    string     `json:"target_auth_id,omitempty"`
	TargetAuthType  string     `json:"target_auth_type,omitempty"`
	MatchedRule     string     `json:"matched_rule"`
	RuleAction      string     `json:"rule_action"`
	EffectiveAction string     `json:"effective_action"`
	Reason          string     `json:"reason,omitempty"`
	CallerID        string     `json:"caller_id,omitempty"`
	ClientIP        string     `json:"client_ip,omitempty"`
	DeviceID        string     `json:"device_id,omitempty"`
	RiskScore       int        `json:"risk_score,omitempty"`
	RiskLevel       string     `json:"risk_level,omitempty"`
	RiskTags        []string   `json:"risk_tags,omitempty"`
	Simulated       bool       `json:"simulated,omitempty"`
}

// ClusterNodeSummary describes one node's cumulative counters in the shared SQL cluster store.
type ClusterNodeSummary struct {
	NodeID    string          `json:"node_id"`
	Counters  RuntimeCounters `json:"counters"`
	UpdatedAt time.Time       `json:"updated_at"`
	IsSelf    bool            `json:"is_self"`
}

// ClusterStatusSummary aggregates counters across all CPA nodes sharing a persistent SQL database.
type ClusterStatusSummary struct {
	TotalNodes int                  `json:"total_nodes"`
	Nodes      []ClusterNodeSummary `json:"nodes"`
	Counters   RuntimeCounters      `json:"counters"`
	ByClient   map[string]int64     `json:"by_client"`
	ByProvider map[string]int64     `json:"by_provider"`
}

// RuntimeStatus summarizes live counters and active configuration metadata.
type RuntimeStatus struct {
	PluginID               string                `json:"plugin_id"`
	PluginName             string                `json:"plugin_name"`
	Version                string                `json:"version"`
	GlobalMode             string                `json:"global_mode"`
	BehaviorGuardEnabled   bool                  `json:"behavior_guard_enabled"`
	BehaviorGuardMode      string                `json:"behavior_guard_mode"`
	UpstreamMonitorEnabled bool                  `json:"upstream_monitor_enabled"`
	DetectionLevel         string                `json:"detection_level"`
	ErrorDetailMode        string                `json:"error_detail_mode"`
	RejectStatus           int                   `json:"reject_status_code"`
	AuditBufferSize        int                   `json:"audit_buffer_size"`
	KeyRuleCount           int                   `json:"key_rule_count"`
	KeyGroupCount          int                   `json:"key_group_count"`
	UpstreamCount          int                   `json:"upstream_rule_count"`
	ActiveRequests         int                   `json:"active_requests"`
	InFlightCalls          int                   `json:"in_flight_calls"`
	TrackedCallers         int                   `json:"tracked_callers"`
	HighRiskCallers        int                   `json:"high_risk_callers"`
	BannedCallers          int                   `json:"banned_callers"`
	UpstreamErrors         int64                 `json:"upstream_errors"`
	UpstreamPoisons        int64                 `json:"upstream_poisons"`
	UpstreamIncidentsCount int                   `json:"upstream_incidents_count"`
	Counters               RuntimeCounters       `json:"counters"`
	ByClient               map[string]int64      `json:"by_client"`
	ByProvider             map[string]int64      `json:"by_provider"`
	Storage                StorageStatusSnapshot `json:"storage"`
	Cluster                *ClusterStatusSummary `json:"cluster,omitempty"`
}

// RuntimeCounters tracks aggregate policy decisions.
type RuntimeCounters struct {
	Total       int64 `json:"total"`
	Allowed     int64 `json:"allowed"`
	Audited     int64 `json:"audited"`
	Rejected    int64 `json:"rejected"`
	Fallback    int64 `json:"fallback"`
	Bypassed    int64 `json:"bypassed"`
	RateLimited int64 `json:"rate_limited"`
	Degraded    int64 `json:"degraded"`
	RiskBlocked int64 `json:"risk_blocked"`
}

type cachedRequestState struct {
	createdAt           time.Time
	apiKey              string
	keyMask             string
	keyFingerprint      string
	keyLabel            string
	keyRule             *compiledKeyRule
	profile             ClientProfile
	profilesByLevel     map[string]ClientProfile
	requestedModel      string
	entryProtocol       string
	beforeEventRecorded bool
	callerID            string
	clientIP            string
	deviceID            string
	riskScore           int
	riskLevel           string
	riskTags            []string
	riskDegraded        bool
	targetProvider      string
	targetAuthID        string
	targetAuthType      string
	upstreamModel       string
	terminatedLocally   bool
}

func (s cachedRequestState) profileForLevel(level string) ClientProfile {
	if len(s.profilesByLevel) > 0 {
		if p, ok := s.profilesByLevel[normalizeEnum(level, DetectionStandard)]; ok {
			return p
		}
	}
	return s.profile
}

type cachedAuthMeta struct {
	expiresAt   time.Time
	provider    string
	accountType string
	authID      string
	name        string
	label       string
}

type engine struct {
	cfg      atomic.Pointer[compiledConfig]
	pluginID atomic.Value
	host     *hostClient
	nowFunc  func() time.Time
	behavior *behaviorTracker
	alerts   *alertDispatcher
	upstream *upstreamMonitor

	reqMu     sync.RWMutex
	reqCache  map[string]cachedRequestState
	reqLastGC time.Time

	authMu    sync.RWMutex
	authCache map[string]cachedAuthMeta

	statsMu    sync.RWMutex
	nextEvtID  int64
	auditRing  []AuditEvent
	auditCap   int
	counters   RuntimeCounters
	byClient   map[string]int64
	byProvider map[string]int64

	storeEnabled atomic.Bool
	storeMu      sync.RWMutex
	store        *persistentStore
	lastStoreErr string
}

func newGuardEngine(host *hostClient) *engine {
	compiled, errCompile := compileConfig(defaultPluginConfig())
	if errCompile != nil {
		panic(errCompile)
	}
	e := &engine{
		host:       host,
		nowFunc:    time.Now,
		reqCache:   make(map[string]cachedRequestState),
		authCache:  make(map[string]cachedAuthMeta),
		auditCap:   compiled.raw.AuditBufferSize,
		auditRing:  make([]AuditEvent, 0, compiled.raw.AuditBufferSize),
		byClient:   make(map[string]int64),
		byProvider: make(map[string]int64),
	}
	clockFn := func() time.Time { return e.now() }
	e.behavior = newBehaviorTracker(clockFn)
	e.behavior.onBanChanged = e.persistBanChange
	e.alerts = newAlertDispatcher(clockFn)
	e.upstream = newUpstreamMonitor(clockFn)
	e.cfg.Store(compiled)
	e.pluginID.Store(pluginDisplayName)
	return e
}

func (e *engine) now() time.Time {
	if e != nil && e.nowFunc != nil {
		return e.nowFunc()
	}
	return time.Now()
}

func (e *engine) currentConfig() *compiledConfig {
	if e == nil {
		return nil
	}
	return e.cfg.Load()
}

func (e *engine) currentPluginID() string {
	if e == nil {
		return pluginDisplayName
	}
	if v, ok := e.pluginID.Load().(string); ok && strings.TrimSpace(v) != "" {
		return v
	}
	return pluginDisplayName
}

func (e *engine) setPluginID(id string) {
	id = strings.TrimSpace(id)
	if id != "" {
		e.pluginID.Store(id)
	}
}

func (e *engine) swapCompiledConfigOnly(compiled *compiledConfig) {
	if compiled == nil {
		return
	}
	e.cfg.Store(compiled)

	// Resize audit buffer while preserving the newest retained events.
	e.statsMu.Lock()
	newCap := compiled.raw.AuditBufferSize
	if newCap < minAuditBufferSize {
		newCap = defaultAuditBufferSize
	}
	e.auditCap = newCap
	if len(e.auditRing) > newCap {
		trimmed := make([]AuditEvent, newCap)
		copy(trimmed, e.auditRing[len(e.auditRing)-newCap:])
		e.auditRing = trimmed
	}
	e.statsMu.Unlock()
}

func (e *engine) applyCompiledConfig(compiled *compiledConfig) {
	if compiled == nil {
		return
	}
	e.swapCompiledConfigOnly(compiled)

	if e.storeEnabled.Load() {
		e.reconfigureStorage(compiled.raw.Storage)
	}
}

func (e *engine) applyRemoteSharedPolicy(rec SharedPolicyRecord) {
	if strings.TrimSpace(rec.PolicyJSON) == "" {
		return
	}
	var shared SharedPolicyPayload
	if errU := json.Unmarshal([]byte(rec.PolicyJSON), &shared); errU != nil {
		return
	}
	base := defaultPluginConfig()
	if cur := e.currentConfig(); cur != nil {
		base = cur.raw
	}
	merged := mergeSharedPolicy(base, shared)
	compiled, errC := compileConfig(merged)
	if errC != nil {
		return
	}
	// Apply policy hot-reload in memory without touching local storage settings.
	e.swapCompiledConfigOnly(compiled)
}

func (e *engine) pushSharedPolicy(override *SharedPolicyPayload) (SharedPolicyRecord, error) {
	s := e.activeStore()
	if s == nil {
		return SharedPolicyRecord{}, fmt.Errorf("persistent storage is not active")
	}
	base := defaultPluginConfig()
	if cur := e.currentConfig(); cur != nil {
		base = cur.raw
	}
	var shared SharedPolicyPayload
	if override != nil {
		merged := mergeSharedPolicy(base, *override)
		compiled, errC := compileConfig(merged)
		if errC != nil {
			return SharedPolicyRecord{}, errC
		}
		e.swapCompiledConfigOnly(compiled)
		shared = extractSharedPolicy(compiled.raw)
	} else {
		shared = extractSharedPolicy(base)
	}
	return s.PushSharedPolicy(shared)
}

func (e *engine) pullSharedPolicy() (*SharedPolicyRecord, error) {
	s := e.activeStore()
	if s == nil {
		return nil, fmt.Errorf("persistent storage is not active")
	}
	rec, errL := s.LoadSharedPolicy()
	if errL != nil {
		return nil, errL
	}
	if rec == nil {
		return nil, nil
	}
	s.mu.Lock()
	s.lastPolicyRev = rec.Revision
	s.policyUpdatedBy = rec.UpdatedByNode
	s.policyUpdatedAt = rec.UpdatedAt
	s.lastSyncAt = time.Now().UTC()
	s.mu.Unlock()
	e.applyRemoteSharedPolicy(*rec)
	return rec, nil
}

func (e *engine) activeStore() *persistentStore {
	e.storeMu.RLock()
	defer e.storeMu.RUnlock()
	return e.store
}

func (e *engine) currentNodeID() string {
	if s := e.activeStore(); s != nil && s.nodeID != "" {
		return s.nodeID
	}
	if cfg := e.currentConfig(); cfg != nil {
		return resolveNodeID(cfg.raw.Storage.NodeID)
	}
	return resolveNodeID("")
}

func (e *engine) persistBanChange(rec CallerBanRecord) {
	if s := e.activeStore(); s != nil {
		rec.UpdatedByNode = s.nodeID
		_ = s.UpsertCallerBan(rec)
	}
}

func (e *engine) applyRemoteBans(records []CallerBanRecord) {
	if e.behavior != nil {
		e.behavior.ApplyRemoteBans(records)
	}
}

func (e *engine) snapshotNodeStats() PersistedNodeStats {
	e.statsMu.RLock()
	defer e.statsMu.RUnlock()
	byC := make(map[string]int64, len(e.byClient))
	for k, v := range e.byClient {
		byC[k] = v
	}
	byP := make(map[string]int64, len(e.byProvider))
	for k, v := range e.byProvider {
		byP[k] = v
	}
	return PersistedNodeStats{
		NodeID:     e.currentNodeID(),
		Counters:   e.counters,
		ByClient:   byC,
		ByProvider: byP,
		UpdatedAt:  e.now().UTC(),
	}
}

func (e *engine) reconfigureStorage(sc StorageConfig) {
	fp := storageConfigFingerprint(sc)

	e.storeMu.Lock()
	if e.store != nil && e.store.cfgKey == fp {
		e.storeMu.Unlock()
		return
	}
	if sc.Driver == StorageDriverMemory && e.store == nil {
		e.lastStoreErr = ""
		e.storeMu.Unlock()
		return
	}
	oldStore := e.store
	e.store = nil
	e.storeMu.Unlock()

	if oldStore != nil {
		oldStore.Close()
	}

	if sc.Driver == StorageDriverMemory {
		e.storeMu.Lock()
		e.lastStoreErr = ""
		e.storeMu.Unlock()
		return
	}

	newStore, errOpen := openPersistentStore(sc, e.applyRemoteBans, e.applyRemoteSharedPolicy, e.snapshotNodeStats)
	if errOpen != nil {
		e.storeMu.Lock()
		e.lastStoreErr = errOpen.Error()
		e.storeMu.Unlock()
		return
	}

	// Restore active bans, node counters, and (when enabled) shared cluster policy.
	if bans, errBans := newStore.LoadActiveBans(e.now()); errBans == nil && len(bans) > 0 {
		e.applyRemoteBans(bans)
	}
	if prevStats, errSt := newStore.LoadNodeStats(); errSt == nil && prevStats != nil {
		e.statsMu.Lock()
		if e.counters.Total == 0 {
			e.counters = prevStats.Counters
			for k, v := range prevStats.ByClient {
				e.byClient[k] = v
			}
			for k, v := range prevStats.ByProvider {
				e.byProvider[k] = v
			}
		}
		e.statsMu.Unlock()
	}
	if sc.SyncPolicy {
		if rec, errPol := newStore.LoadSharedPolicy(); errPol == nil && rec != nil {
			newStore.mu.Lock()
			newStore.lastPolicyRev = rec.Revision
			newStore.policyUpdatedBy = rec.UpdatedByNode
			newStore.policyUpdatedAt = rec.UpdatedAt
			newStore.mu.Unlock()
			e.applyRemoteSharedPolicy(*rec)
		}
	}

	e.storeMu.Lock()
	e.store = newStore
	e.lastStoreErr = ""
	e.storeMu.Unlock()
}

func (e *engine) closeStorage() {
	e.storeMu.Lock()
	s := e.store
	e.store = nil
	e.storeMu.Unlock()
	if s != nil {
		s.Close()
	}
}

func (e *engine) storageStatus() StorageStatusSnapshot {
	cfg := e.currentConfig()
	configured := StorageDriverMemory
	nodeID := resolveNodeID("")
	retDays := 30
	if cfg != nil {
		configured = cfg.raw.Storage.Driver
		nodeID = resolveNodeID(cfg.raw.Storage.NodeID)
		retDays = cfg.raw.Storage.RetentionDays
	}
	e.storeMu.RLock()
	s := e.store
	lastErr := e.lastStoreErr
	e.storeMu.RUnlock()

	if s != nil {
		return s.StatusSnapshot(configured)
	}
	return StorageStatusSnapshot{
		ConfiguredDriver: configured,
		ActiveDriver:     StorageDriverMemory,
		Connected:        configured == StorageDriverMemory,
		Degraded:         configured != StorageDriverMemory && lastErr != "",
		NodeID:           nodeID,
		RetentionDays:    retDays,
		LastError:        lastErr,
	}
}

func (e *engine) Shutdown() {
	e.closeStorage()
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
	e.reqCache = make(map[string]cachedRequestState)
	e.reqMu.Unlock()

	e.authMu.Lock()
	e.authCache = make(map[string]cachedAuthMeta)
	e.authMu.Unlock()
}

func (e *engine) putRequestState(requestID string, st cachedRequestState) {
	if requestID == "" {
		return
	}
	now := e.now()
	st.createdAt = now
	e.reqMu.Lock()
	defer e.reqMu.Unlock()

	if len(e.reqCache) >= maxRequestCacheItems || now.Sub(e.reqLastGC) >= time.Minute {
		e.evictExpiredRequestsLocked(now)
	}
	if len(e.reqCache) >= maxRequestCacheItems {
		// Safety valve: drop oldest 10% if under extreme orphan pressure.
		e.evictOldestRequestsLocked(maxRequestCacheItems / 10)
	}
	e.reqCache[requestID] = st
}

func (e *engine) getRequestState(requestID string) (cachedRequestState, bool) {
	if requestID == "" {
		return cachedRequestState{}, false
	}
	now := e.now()
	e.reqMu.RLock()
	st, ok := e.reqCache[requestID]
	e.reqMu.RUnlock()
	if !ok {
		return cachedRequestState{}, false
	}
	if now.Sub(st.createdAt) > requestCacheTTL {
		e.deleteRequestState(requestID)
		return cachedRequestState{}, false
	}
	return st, true
}

func (e *engine) deleteRequestState(requestID string) {
	if requestID == "" {
		return
	}
	e.reqMu.Lock()
	delete(e.reqCache, requestID)
	e.reqMu.Unlock()
}

func (e *engine) updateRequestUpstream(requestID, provider, authID, authType, upstreamModel string, terminatedLocally bool) {
	if requestID == "" {
		return
	}
	e.reqMu.Lock()
	if st, ok := e.reqCache[requestID]; ok {
		if provider != "" {
			st.targetProvider = provider
		}
		if authID != "" {
			st.targetAuthID = authID
		}
		if authType != "" {
			st.targetAuthType = authType
		}
		if upstreamModel != "" {
			st.upstreamModel = upstreamModel
		}
		st.terminatedLocally = terminatedLocally
		e.reqCache[requestID] = st
	}
	e.reqMu.Unlock()
}

func (e *engine) evictExpiredRequestsLocked(now time.Time) {
	e.reqLastGC = now
	for id, st := range e.reqCache {
		if now.Sub(st.createdAt) > requestCacheTTL {
			delete(e.reqCache, id)
		}
	}
}

func (e *engine) evictOldestRequestsLocked(count int) {
	if count <= 0 || len(e.reqCache) == 0 {
		return
	}
	type pair struct {
		id string
		ts time.Time
	}
	items := make([]pair, 0, len(e.reqCache))
	for id, st := range e.reqCache {
		items = append(items, pair{id: id, ts: st.createdAt})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ts.Before(items[j].ts) })
	if count > len(items) {
		count = len(items)
	}
	for i := 0; i < count; i++ {
		delete(e.reqCache, items[i].id)
	}
}

func (e *engine) resolveAuthMeta(authIndex string) (cachedAuthMeta, bool) {
	authIndex = strings.TrimSpace(authIndex)
	if authIndex == "" {
		return cachedAuthMeta{}, false
	}
	now := e.now()
	e.authMu.RLock()
	entry, ok := e.authCache[authIndex]
	e.authMu.RUnlock()
	if ok && now.Before(entry.expiresAt) {
		return entry, true
	}

	if e.host == nil {
		return cachedAuthMeta{}, false
	}
	runtimeEntry, errGet := e.host.GetAuthRuntime(authIndex)
	if errGet != nil || runtimeEntry == nil {
		return cachedAuthMeta{}, false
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
	meta := cachedAuthMeta{
		expiresAt:   now.Add(authMetaCacheTTL),
		provider:    provider,
		accountType: accountType,
		authID:      strings.TrimSpace(runtimeEntry.ID),
		name:        strings.TrimSpace(runtimeEntry.Name),
		label:       strings.TrimSpace(runtimeEntry.Label),
	}

	e.authMu.Lock()
	if len(e.authCache) >= maxAuthMetaCache {
		for k, v := range e.authCache {
			if !now.Before(v.expiresAt) {
				delete(e.authCache, k)
			}
		}
		if len(e.authCache) >= maxAuthMetaCache {
			e.authCache = make(map[string]cachedAuthMeta)
		}
	}
	e.authCache[authIndex] = meta
	e.authMu.Unlock()
	return meta, true
}

func (e *engine) recordDecision(evt AuditEvent, storeEvent bool) {
	e.statsMu.Lock()
	defer e.statsMu.Unlock()

	e.counters.Total++
	switch evt.EffectiveAction {
	case ActionAllow:
		e.counters.Allowed++
	case ActionAudit:
		e.counters.Audited++
	case ActionReject:
		e.counters.Rejected++
		if strings.HasPrefix(evt.MatchedRule, "behavior:") {
			e.counters.RiskBlocked++
		}
	case ActionFallback:
		e.counters.Fallback++
	case ActionRateLimit:
		e.counters.RateLimited++
		e.counters.Rejected++
	case ActionDegrade:
		e.counters.Degraded++
		e.counters.Audited++
	case GlobalModeBypass:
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

func (e *engine) appendAuditEventOnly(evt AuditEvent) {
	e.statsMu.Lock()
	defer e.statsMu.Unlock()
	e.appendAuditEventLocked(evt)
}

func (e *engine) appendAuditEventLocked(evt AuditEvent) {
	e.nextEvtID++
	evt.ID = e.nextEvtID
	if evt.NodeID == "" {
		evt.NodeID = e.currentNodeID()
	}
	if evt.Timestamp.IsZero() {
		evt.Timestamp = e.now().UTC()
	}
	capLimit := e.auditCap
	if capLimit < minAuditBufferSize {
		capLimit = defaultAuditBufferSize
	}
	if len(e.auditRing) >= capLimit {
		copy(e.auditRing, e.auditRing[1:])
		e.auditRing[len(e.auditRing)-1] = evt
	} else {
		e.auditRing = append(e.auditRing, evt)
	}
	if s := e.activeStore(); s != nil {
		s.EnqueueEvent(evt)
	}
}

func (e *engine) getStatus() RuntimeStatus {
	cfg := e.currentConfig()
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

	status := RuntimeStatus{
		PluginID:       e.currentPluginID(),
		PluginName:     pluginDisplayName,
		Version:        pluginVersion,
		ActiveRequests: activeReqs,
		Counters:       counters,
		ByClient:       byClient,
		ByProvider:     byProvider,
		Storage:        e.storageStatus(),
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
		status.GlobalMode = cfg.raw.GlobalMode
		status.BehaviorGuardEnabled = cfg.raw.BehaviorGuard.Enabled
		status.BehaviorGuardMode = cfg.raw.BehaviorGuard.Mode
		status.UpstreamMonitorEnabled = cfg.raw.UpstreamMonitor.Enabled
		status.DetectionLevel = cfg.raw.DetectionLevel
		status.ErrorDetailMode = cfg.raw.ErrorDetailMode
		status.RejectStatus = cfg.raw.RejectStatus
		status.AuditBufferSize = cfg.raw.AuditBufferSize
		status.KeyRuleCount = len(cfg.raw.APIKeyRules)
		status.KeyGroupCount = len(cfg.raw.KeyGroups)
		status.UpstreamCount = len(cfg.raw.UpstreamRules)
	}
	if s := e.activeStore(); s != nil {
		status.Cluster = e.buildClusterSummary(s, counters, byClient, byProvider)
	}
	return status
}

func (e *engine) buildClusterSummary(
	s *persistentStore,
	selfCounters RuntimeCounters,
	selfByClient map[string]int64,
	selfByProvider map[string]int64,
) *ClusterStatusSummary {
	allStats, errLoad := s.LoadAllNodeStats()
	if errLoad != nil {
		allStats = nil
	}
	selfID := s.nodeID
	nodeMap := make(map[string]PersistedNodeStats, len(allStats)+1)
	for _, st := range allStats {
		if strings.TrimSpace(st.NodeID) == "" {
			continue
		}
		nodeMap[st.NodeID] = st
	}
	// Always overlay the local node's live in-memory counters so the dashboard is real-time.
	nodeMap[selfID] = PersistedNodeStats{
		NodeID:     selfID,
		Counters:   selfCounters,
		ByClient:   selfByClient,
		ByProvider: selfByProvider,
		UpdatedAt:  e.now().UTC(),
	}

	ids := make([]string, 0, len(nodeMap))
	for id := range nodeMap {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	summary := &ClusterStatusSummary{
		TotalNodes: len(ids),
		Nodes:      make([]ClusterNodeSummary, 0, len(ids)),
		ByClient:   make(map[string]int64),
		ByProvider: make(map[string]int64),
	}
	for _, id := range ids {
		st := nodeMap[id]
		summary.Nodes = append(summary.Nodes, ClusterNodeSummary{
			NodeID:    id,
			Counters:  st.Counters,
			UpdatedAt: st.UpdatedAt,
			IsSelf:    id == selfID,
		})
		summary.Counters.Total += st.Counters.Total
		summary.Counters.Allowed += st.Counters.Allowed
		summary.Counters.Audited += st.Counters.Audited
		summary.Counters.Rejected += st.Counters.Rejected
		summary.Counters.Fallback += st.Counters.Fallback
		summary.Counters.Bypassed += st.Counters.Bypassed
		summary.Counters.RateLimited += st.Counters.RateLimited
		summary.Counters.Degraded += st.Counters.Degraded
		summary.Counters.RiskBlocked += st.Counters.RiskBlocked
		for k, v := range st.ByClient {
			summary.ByClient[k] += v
		}
		for k, v := range st.ByProvider {
			summary.ByProvider[k] += v
		}
	}
	return summary
}

type auditQueryFilter struct {
	Action         string
	Client         string
	Provider       string
	NodeID         string
	KeyFingerprint string
	SinceMS        int64
	UntilMS        int64
	Offset         int
	Limit          int
}

func (e *engine) queryAuditEvents(filter auditQueryFilter) []AuditEvent {
	return e.queryAuditEventsResult(filter).Events
}

func (e *engine) queryAuditEventsResult(filter auditQueryFilter) AuditQueryResult {
	if s := e.activeStore(); s != nil {
		if res, errQ := s.QueryEvents(filter); errQ == nil {
			return res
		}
	}

	limit := filter.Limit
	if limit <= 0 || limit > storeMaxExportRecords {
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

	matched := make([]AuditEvent, 0, len(e.auditRing))
	// Iterate newest first.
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
		matched = []AuditEvent{}
	} else {
		end := offset + limit
		if end > len(matched) {
			end = len(matched)
		}
		matched = matched[offset:end]
	}

	return AuditQueryResult{
		Events:        matched,
		Count:         len(matched),
		Total:         total,
		Offset:        offset,
		Limit:         limit,
		StorageDriver: StorageDriverMemory,
		Nodes:         []string{e.currentNodeID()},
	}
}

func (e *engine) clearAuditAndStats() {
	e.statsMu.Lock()
	e.auditRing = e.auditRing[:0]
	e.counters = RuntimeCounters{}
	e.byClient = make(map[string]int64)
	e.byProvider = make(map[string]int64)
	e.statsMu.Unlock()

	if s := e.activeStore(); s != nil {
		_ = s.ClearEvents()
	}
	if e.upstream != nil {
		e.upstream.Clear()
	}
}

func maskAPIKey(key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return "(anonymous)"
	}
	if len(key) <= 8 {
		return key[:1] + "****"
	}
	return key[:4] + "****" + key[len(key)-4:]
}

func keyFingerprint(key, callerScope string) string {
	source := strings.TrimSpace(key)
	if source == "" {
		source = strings.TrimSpace(callerScope)
	}
	if source == "" {
		return "anonymous"
	}
	sum := sha256.Sum256([]byte(source))
	return hex.EncodeToString(sum[:6])
}
