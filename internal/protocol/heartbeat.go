package protocol

import "time"

// NodeHeartbeat is sent every 15 seconds by each thin CPA agent to report node health.
type NodeHeartbeat struct {
	NodeID           string    `json:"node_id"`
	AgentVersion     string    `json:"agent_version"`
	SnapshotRevision int64     `json:"snapshot_revision"`
	GlobalMode       string    `json:"global_mode"`
	InFlightOAuth    int       `json:"in_flight_oauth"`
	DroppedEvents    int64     `json:"dropped_events"`
	TotalRequests    int64     `json:"total_requests"`
	TotalBlocked     int64     `json:"total_blocked"`
	TotalFallbacks   int64     `json:"total_fallbacks"`
	TotalAudited     int64     `json:"total_audited"`
	Timestamp        time.Time `json:"ts"`
}

// NodeStatus represents a CPA agent's live health state inside guard-control-plane.
type NodeStatus struct {
	NodeHeartbeat
	LastSeen time.Time `json:"last_seen"`
	Online   bool      `json:"online"`
}
