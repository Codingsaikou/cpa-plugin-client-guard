package metrics

import (
	"fmt"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/audit"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/upstream"
)

// FormatPrometheus renders live plugin telemetry in Prometheus text exposition format (0.0.4).
func FormatPrometheus(status audit.RuntimeStatus, fallbackNodeID string, um upstream.MetricsSnapshot) string {
	nodeID := strings.TrimSpace(status.Storage.NodeID)
	if nodeID == "" {
		nodeID = fallbackNodeID
	}

	var b strings.Builder
	b.Grow(2048)

	b.WriteString("# HELP client_guard_info Client Guard plugin runtime metadata.\n")
	b.WriteString("# TYPE client_guard_info gauge\n")
	fmt.Fprintf(&b, "client_guard_info{version=%q,node_id=%q,global_mode=%q,behavior_mode=%q} 1\n",
		promEscape(status.Version),
		promEscape(nodeID),
		promEscape(status.GlobalMode),
		promEscape(status.BehaviorGuardMode),
	)

	b.WriteString("# HELP client_guard_requests_total Total requests evaluated by Client Guard, partitioned by action.\n")
	b.WriteString("# TYPE client_guard_requests_total counter\n")
	for _, item := range []struct {
		action string
		val    int64
	}{
		{"allowed", status.Counters.Allowed},
		{"audited", status.Counters.Audited},
		{"rejected", status.Counters.Rejected},
		{"fallback", status.Counters.Fallback},
		{"bypassed", status.Counters.Bypassed},
		{"rate_limited", status.Counters.RateLimited},
		{"degraded", status.Counters.Degraded},
		{"risk_blocked", status.Counters.RiskBlocked},
	} {
		fmt.Fprintf(&b, "client_guard_requests_total{node_id=%q,action=%q} %d\n",
			promEscape(nodeID), item.action, item.val)
	}

	b.WriteString("# HELP client_guard_requests_by_client_total Total requests detected per client type.\n")
	b.WriteString("# TYPE client_guard_requests_by_client_total counter\n")
	for _, client := range upstream.SortedMapKeys(status.ByClient) {
		fmt.Fprintf(&b, "client_guard_requests_by_client_total{node_id=%q,client=%q} %d\n",
			promEscape(nodeID), promEscape(client), status.ByClient[client])
	}

	b.WriteString("# HELP client_guard_requests_by_provider_total Total requests evaluated per upstream provider.\n")
	b.WriteString("# TYPE client_guard_requests_by_provider_total counter\n")
	for _, prov := range upstream.SortedMapKeys(status.ByProvider) {
		fmt.Fprintf(&b, "client_guard_requests_by_provider_total{node_id=%q,provider=%q} %d\n",
			promEscape(nodeID), promEscape(prov), status.ByProvider[prov])
	}

	b.WriteString("# HELP client_guard_active_requests Requests currently tracked between before_auth and complete.\n")
	b.WriteString("# TYPE client_guard_active_requests gauge\n")
	fmt.Fprintf(&b, "client_guard_active_requests{node_id=%q} %d\n", promEscape(nodeID), status.ActiveRequests)

	b.WriteString("# HELP client_guard_in_flight_calls Active caller concurrency leases.\n")
	b.WriteString("# TYPE client_guard_in_flight_calls gauge\n")
	fmt.Fprintf(&b, "client_guard_in_flight_calls{node_id=%q} %d\n", promEscape(nodeID), status.InFlightCalls)

	b.WriteString("# HELP client_guard_tracked_callers Callers currently tracked by behavior guard.\n")
	b.WriteString("# TYPE client_guard_tracked_callers gauge\n")
	fmt.Fprintf(&b, "client_guard_tracked_callers{node_id=%q} %d\n", promEscape(nodeID), status.TrackedCallers)

	b.WriteString("# HELP client_guard_high_risk_callers Callers currently at degrade or block risk level.\n")
	b.WriteString("# TYPE client_guard_high_risk_callers gauge\n")
	fmt.Fprintf(&b, "client_guard_high_risk_callers{node_id=%q} %d\n", promEscape(nodeID), status.HighRiskCallers)

	b.WriteString("# HELP client_guard_banned_callers Callers currently banned on this node.\n")
	b.WriteString("# TYPE client_guard_banned_callers gauge\n")
	fmt.Fprintf(&b, "client_guard_banned_callers{node_id=%q} %d\n", promEscape(nodeID), status.BannedCallers)

	b.WriteString("# HELP client_guard_upstream_errors_total Upstream errors observed on request completion, by provider and category.\n")
	b.WriteString("# TYPE client_guard_upstream_errors_total counter\n")
	for _, composite := range upstream.SortedMapKeys(um.ByProviderCategory) {
		prov, cat, ok := strings.Cut(composite, "\x00")
		if !ok {
			continue
		}
		fmt.Fprintf(&b, "client_guard_upstream_errors_total{node_id=%q,provider=%q,category=%q} %d\n",
			promEscape(nodeID), promEscape(prov), promEscape(cat), um.ByProviderCategory[composite])
	}

	b.WriteString("# HELP client_guard_upstream_poison_total Suspected OAuth poison or credential revocation errors observed.\n")
	b.WriteString("# TYPE client_guard_upstream_poison_total counter\n")
	fmt.Fprintf(&b, "client_guard_upstream_poison_total{node_id=%q} %d\n", promEscape(nodeID), um.TotalPoisons)

	connVal, degVal := 0, 0
	if status.Storage.Connected {
		connVal = 1
	}
	if status.Storage.Degraded {
		degVal = 1
	}
	b.WriteString("# HELP client_guard_storage_connected Whether persistent storage backend is connected (1=yes, 0=no).\n")
	b.WriteString("# TYPE client_guard_storage_connected gauge\n")
	fmt.Fprintf(&b, "client_guard_storage_connected{node_id=%q,driver=%q} %d\n",
		promEscape(nodeID), promEscape(status.Storage.ActiveDriver), connVal)

	b.WriteString("# HELP client_guard_storage_degraded Whether persistent storage backend is degraded (1=yes, 0=no).\n")
	b.WriteString("# TYPE client_guard_storage_degraded gauge\n")
	fmt.Fprintf(&b, "client_guard_storage_degraded{node_id=%q,driver=%q} %d\n",
		promEscape(nodeID), promEscape(status.Storage.ActiveDriver), degVal)

	b.WriteString("# HELP client_guard_storage_persisted_events Total audit events stored in persistent SQL database.\n")
	b.WriteString("# TYPE client_guard_storage_persisted_events gauge\n")
	fmt.Fprintf(&b, "client_guard_storage_persisted_events{node_id=%q,driver=%q} %d\n",
		promEscape(nodeID), promEscape(status.Storage.ActiveDriver), status.Storage.PersistedEvents)

	b.WriteString("# HELP client_guard_storage_dropped_events_total Audit events dropped due to full async write queue.\n")
	b.WriteString("# TYPE client_guard_storage_dropped_events_total counter\n")
	fmt.Fprintf(&b, "client_guard_storage_dropped_events_total{node_id=%q} %d\n", promEscape(nodeID), status.Storage.DroppedEvents)

	b.WriteString("# HELP client_guard_policy_revision Active cluster shared policy revision synced on this node.\n")
	b.WriteString("# TYPE client_guard_policy_revision gauge\n")
	fmt.Fprintf(&b, "client_guard_policy_revision{node_id=%q} %d\n", promEscape(nodeID), status.Storage.PolicyRevision)

	clusterNodes := 1
	if status.Cluster != nil && status.Cluster.TotalNodes > 0 {
		clusterNodes = status.Cluster.TotalNodes
	}
	b.WriteString("# HELP client_guard_cluster_nodes Number of CPA nodes visible in shared storage.\n")
	b.WriteString("# TYPE client_guard_cluster_nodes gauge\n")
	fmt.Fprintf(&b, "client_guard_cluster_nodes{node_id=%q} %d\n", promEscape(nodeID), clusterNodes)

	return b.String()
}

func promEscape(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
