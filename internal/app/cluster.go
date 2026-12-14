package app

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/audit"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/MoeForge/moego/json"
)

func storageConfigFingerprint(cfg config.StorageConfig) string {
	raw, _ := json.Marshal(cfg)
	return string(raw)
}

func (e *GuardEngine) ActiveStore() audit.Store {
	e.storeMu.RLock()
	defer e.storeMu.RUnlock()
	return e.store
}

func (e *GuardEngine) persistBanChange(rec audit.CallerBanRecord) {
	if s := e.ActiveStore(); s != nil {
		rec.UpdatedByNode = s.NodeID()
		_ = s.UpsertCallerBan(rec)
	}
}

func (e *GuardEngine) ApplyRemoteBans(records []audit.CallerBanRecord) {
	if e.behavior != nil {
		e.behavior.ApplyRemoteBans(records)
	}
}

func (e *GuardEngine) SnapshotNodeStats() audit.NodeStats {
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
	return audit.NodeStats{
		NodeID:     e.CurrentNodeID(),
		Counters:   e.counters,
		ByClient:   byC,
		ByProvider: byP,
		UpdatedAt:  e.Now().UTC(),
	}
}

func (e *GuardEngine) ApplyRemoteSharedPolicy(rec audit.SharedPolicyRecord) {
	if strings.TrimSpace(rec.PolicyJSON) == "" {
		return
	}
	var shared config.SharedPolicyPayload
	if errU := json.Unmarshal([]byte(rec.PolicyJSON), &shared); errU != nil {
		return
	}
	base := config.DefaultPluginConfig()
	if cur := e.CurrentConfig(); cur != nil {
		base = cur.Raw
	}
	merged := config.MergeSharedPolicy(base, shared)
	compiled, errC := config.Compile(merged)
	if errC != nil {
		return
	}
	e.swapCompiledConfigOnly(compiled)
}

func (e *GuardEngine) PushSharedPolicy(override *config.SharedPolicyPayload) (audit.SharedPolicyRecord, error) {
	s := e.ActiveStore()
	if s == nil {
		return audit.SharedPolicyRecord{}, fmt.Errorf("persistent storage is not active")
	}
	base := config.DefaultPluginConfig()
	if cur := e.CurrentConfig(); cur != nil {
		base = cur.Raw
	}
	var shared config.SharedPolicyPayload
	if override != nil {
		merged := config.MergeSharedPolicy(base, *override)
		compiled, errC := config.Compile(merged)
		if errC != nil {
			return audit.SharedPolicyRecord{}, errC
		}
		e.swapCompiledConfigOnly(compiled)
		shared = config.ExtractSharedPolicy(compiled.Raw)
	} else {
		shared = config.ExtractSharedPolicy(base)
	}
	return s.PushSharedPolicy(shared)
}

func (e *GuardEngine) PullSharedPolicy() (*audit.SharedPolicyRecord, error) {
	s := e.ActiveStore()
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
	s.MarkPolicySynced(*rec)
	e.ApplyRemoteSharedPolicy(*rec)
	return rec, nil
}

func (e *GuardEngine) TestStorageConnection(cfg config.StorageConfig) audit.StorageTestResult {
	if e.storeTester == nil {
		return audit.StorageTestResult{OK: false, Driver: cfg.Driver, Error: "storage tester unavailable"}
	}
	return e.storeTester(cfg)
}

func (e *GuardEngine) SyncBans() (pushed, pulled int, err error) {
	s := e.ActiveStore()
	if s == nil {
		return 0, 0, fmt.Errorf("persistent storage is not active")
	}
	if e.behavior != nil {
		for _, rec := range e.behavior.ExportActiveBans() {
			rec.UpdatedByNode = s.NodeID()
			if errUp := s.UpsertCallerBan(rec); errUp != nil {
				return pushed, 0, errUp
			}
			pushed++
		}
	}
	if bans, errLoad := s.LoadActiveBans(e.Now()); errLoad == nil {
		pulled = len(bans)
		e.ApplyRemoteBans(bans)
	}
	return pushed, pulled, nil
}

func (e *GuardEngine) ReconfigureStorage(sc config.StorageConfig) {
	fp := storageConfigFingerprint(sc)

	e.storeMu.Lock()
	if e.store != nil && e.store.ConfigKey() == fp {
		e.storeMu.Unlock()
		return
	}
	if sc.Driver == config.StorageDriverMemory && e.store == nil {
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

	if sc.Driver == config.StorageDriverMemory || e.storeOpener == nil {
		e.storeMu.Lock()
		e.lastStoreErr = ""
		e.storeMu.Unlock()
		return
	}

	newStore, errOpen := e.storeOpener(sc, e.ApplyRemoteBans, e.ApplyRemoteSharedPolicy, e.SnapshotNodeStats)
	if errOpen != nil {
		e.storeMu.Lock()
		e.lastStoreErr = errOpen.Error()
		e.storeMu.Unlock()
		return
	}

	if bans, errBans := newStore.LoadActiveBans(e.Now()); errBans == nil && len(bans) > 0 {
		e.ApplyRemoteBans(bans)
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
			newStore.MarkPolicySynced(*rec)
			e.ApplyRemoteSharedPolicy(*rec)
		}
	}

	e.storeMu.Lock()
	e.store = newStore
	e.lastStoreErr = ""
	e.storeMu.Unlock()
}

func (e *GuardEngine) CloseStorage() {
	e.storeMu.Lock()
	s := e.store
	e.store = nil
	e.storeMu.Unlock()
	if s != nil {
		s.Close()
	}
}

func (e *GuardEngine) StorageStatus() audit.StorageStatusSnapshot {
	cfg := e.CurrentConfig()
	configured := config.StorageDriverMemory
	nodeID := ResolveNodeID("")
	retDays := 30
	if cfg != nil {
		configured = cfg.Raw.Storage.Driver
		nodeID = ResolveNodeID(cfg.Raw.Storage.NodeID)
		retDays = cfg.Raw.Storage.RetentionDays
	}
	e.storeMu.RLock()
	s := e.store
	lastErr := e.lastStoreErr
	e.storeMu.RUnlock()

	if s != nil {
		return s.StatusSnapshot(configured)
	}
	return audit.StorageStatusSnapshot{
		ConfiguredDriver: configured,
		ActiveDriver:     config.StorageDriverMemory,
		Connected:        configured == config.StorageDriverMemory,
		Degraded:         configured != config.StorageDriverMemory && lastErr != "",
		NodeID:           nodeID,
		RetentionDays:    retDays,
		LastError:        lastErr,
	}
}

func (e *GuardEngine) buildClusterSummary(
	s audit.Store,
	selfCounters audit.Counters,
	selfByClient map[string]int64,
	selfByProvider map[string]int64,
) *audit.ClusterStatusSummary {
	allStats, errLoad := s.LoadAllNodeStats()
	if errLoad != nil {
		allStats = nil
	}
	selfID := s.NodeID()
	nodeMap := make(map[string]audit.NodeStats, len(allStats)+1)
	for _, st := range allStats {
		if strings.TrimSpace(st.NodeID) == "" {
			continue
		}
		nodeMap[st.NodeID] = st
	}
	nodeMap[selfID] = audit.NodeStats{
		NodeID:     selfID,
		Counters:   selfCounters,
		ByClient:   selfByClient,
		ByProvider: selfByProvider,
		UpdatedAt:  e.Now().UTC(),
	}

	ids := make([]string, 0, len(nodeMap))
	for id := range nodeMap {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	summary := &audit.ClusterStatusSummary{
		TotalNodes: len(ids),
		Nodes:      make([]audit.ClusterNodeSummary, 0, len(ids)),
		ByClient:   make(map[string]int64),
		ByProvider: make(map[string]int64),
	}
	for _, id := range ids {
		st := nodeMap[id]
		summary.Nodes = append(summary.Nodes, audit.ClusterNodeSummary{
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
