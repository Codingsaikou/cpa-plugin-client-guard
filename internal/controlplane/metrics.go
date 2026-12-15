package controlplane

import (
	"fmt"
	"sort"
	"strings"
)

// RenderPrometheusMetrics formats cluster-aggregated metrics in Prometheus text exposition 0.0.4.
func (s *Service) RenderPrometheusMetrics() string {
	ov := s.Overview()
	stats := s.analyzer.Stats()

	var b strings.Builder
	b.Grow(2048)

	b.WriteString("# HELP client_guard_control_plane_info Control plane version metadata.\n")
	b.WriteString("# TYPE client_guard_control_plane_info gauge\n")
	fmt.Fprintf(&b, "client_guard_control_plane_info{version=%q,mode=%q,store=%q} 1\n", ov.Version, ov.GlobalMode, ov.StoreDriver)

	b.WriteString("# HELP client_guard_policy_revision Current authoritative policy revision.\n")
	b.WriteString("# TYPE client_guard_policy_revision gauge\n")
	fmt.Fprintf(&b, "client_guard_policy_revision %d\n", ov.PolicyRevision)

	b.WriteString("# HELP client_guard_snapshot_revision Current runtime snapshot revision broadcast to CPA agents.\n")
	b.WriteString("# TYPE client_guard_snapshot_revision gauge\n")
	fmt.Fprintf(&b, "client_guard_snapshot_revision %d\n", ov.SnapshotRevision)

	b.WriteString("# HELP client_guard_nodes_online Number of online CPA agent nodes.\n")
	b.WriteString("# TYPE client_guard_nodes_online gauge\n")
	fmt.Fprintf(&b, "client_guard_nodes_online %d\n", ov.OnlineNodes)

	b.WriteString("# HELP client_guard_events_ingested_total Total telemetry events ingested from CPA agents.\n")
	b.WriteString("# TYPE client_guard_events_ingested_total counter\n")
	fmt.Fprintf(&b, "client_guard_events_ingested_total %d\n", ov.TotalIngested)

	b.WriteString("# HELP client_guard_requests_total Cluster-wide requests by outcome.\n")
	b.WriteString("# TYPE client_guard_requests_total counter\n")
	fmt.Fprintf(&b, "client_guard_requests_total{outcome=\"total\"} %d\n", ov.TotalRequests)
	fmt.Fprintf(&b, "client_guard_requests_total{outcome=\"blocked\"} %d\n", ov.TotalBlocked)
	fmt.Fprintf(&b, "client_guard_requests_total{outcome=\"audited\"} %d\n", ov.TotalAudited)
	fmt.Fprintf(&b, "client_guard_requests_total{outcome=\"fallback\"} %d\n", ov.TotalFallbacks)

	b.WriteString("# HELP client_guard_active_decisions Active cluster-wide enforcement decisions.\n")
	b.WriteString("# TYPE client_guard_active_decisions gauge\n")
	fmt.Fprintf(&b, "client_guard_active_decisions{action=\"block\"} %d\n", ov.ActiveBans)
	fmt.Fprintf(&b, "client_guard_active_decisions{action=\"degrade\"} %d\n", ov.ActiveDegrades)

	b.WriteString("# HELP client_guard_high_risk_callers Currently tracked high-risk callers.\n")
	b.WriteString("# TYPE client_guard_high_risk_callers gauge\n")
	fmt.Fprintf(&b, "client_guard_high_risk_callers %d\n", ov.HighRiskCallers)

	b.WriteString("# HELP client_guard_upstream_incidents_total Upstream OAuth incidents by category.\n")
	b.WriteString("# TYPE client_guard_upstream_incidents_total counter\n")
	cats := make([]string, 0, len(stats.UpstreamMetrics.ByCategory))
	for k := range stats.UpstreamMetrics.ByCategory {
		cats = append(cats, k)
	}
	sort.Strings(cats)
	for _, cat := range cats {
		fmt.Fprintf(&b, "client_guard_upstream_incidents_total{category=%q} %d\n", cat, stats.UpstreamMetrics.ByCategory[cat])
	}

	b.WriteString("# HELP client_guard_node_dropped_events_total Events dropped by each CPA agent due to backpressure.\n")
	b.WriteString("# TYPE client_guard_node_dropped_events_total counter\n")
	for _, n := range ov.Nodes {
		fmt.Fprintf(&b, "client_guard_node_dropped_events_total{node_id=%q} %d\n", n.NodeID, n.DroppedEvents)
	}

	return b.String()
}
