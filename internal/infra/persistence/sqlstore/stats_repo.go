package sqlstore

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/audit"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/MoeForge/moego/json"
)

func (s *PersistentStore) FlushStats() {
	if s == nil || s.db == nil || s.statsProvider == nil {
		return
	}
	snap := s.statsProvider()
	if snap.NodeID == "" {
		snap.NodeID = s.nodeID
	}
	if errSave := s.SaveNodeStats(snap); errSave != nil {
		s.recordError(errSave)
	}
}

func (s *PersistentStore) SaveNodeStats(snap audit.NodeStats) error {
	if s == nil || s.db == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	cBytes, _ := json.Marshal(snap.Counters)
	clBytes, _ := json.Marshal(snap.ByClient)
	prBytes, _ := json.Marshal(snap.ByProvider)
	updatedMS := time.Now().UTC().UnixMilli()

	var q string
	if s.driver == config.StorageDriverMySQL {
		q = fmt.Sprintf(`INSERT INTO %s (node_id, counters_json, by_client_json, by_provider_json, updated_at)
			VALUES (?,?,?,?,?)
			ON DUPLICATE KEY UPDATE
				counters_json = VALUES(counters_json),
				by_client_json = VALUES(by_client_json),
				by_provider_json = VALUES(by_provider_json),
				updated_at = VALUES(updated_at)`, s.tableStats())
	} else {
		q = fmt.Sprintf(`INSERT INTO %s (node_id, counters_json, by_client_json, by_provider_json, updated_at)
			VALUES (?,?,?,?,?)
			ON CONFLICT(node_id) DO UPDATE SET
				counters_json = excluded.counters_json,
				by_client_json = excluded.by_client_json,
				by_provider_json = excluded.by_provider_json,
				updated_at = excluded.updated_at`, s.tableStats())
	}
	_, errExec := s.db.ExecContext(ctx, s.Rebind(q), snap.NodeID, string(cBytes), string(clBytes), string(prBytes), updatedMS)
	return errExec
}

func (s *PersistentStore) LoadNodeStats() (*audit.NodeStats, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	q := fmt.Sprintf(`SELECT counters_json, by_client_json, by_provider_json, updated_at FROM %s WHERE node_id = ?`, s.tableStats())
	var cJSON, clJSON, prJSON string
	var updatedMS int64
	errRow := s.db.QueryRowContext(ctx, s.Rebind(q), s.nodeID).Scan(&cJSON, &clJSON, &prJSON, &updatedMS)
	if errRow == sql.ErrNoRows {
		return nil, nil
	}
	if errRow != nil {
		return nil, errRow
	}
	out := &audit.NodeStats{
		NodeID:     s.nodeID,
		ByClient:   make(map[string]int64),
		ByProvider: make(map[string]int64),
		UpdatedAt:  time.UnixMilli(updatedMS).UTC(),
	}
	_ = json.Unmarshal([]byte(cJSON), &out.Counters)
	_ = json.Unmarshal([]byte(clJSON), &out.ByClient)
	_ = json.Unmarshal([]byte(prJSON), &out.ByProvider)
	return out, nil
}

func (s *PersistentStore) LoadAllNodeStats() ([]audit.NodeStats, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	q := fmt.Sprintf(`SELECT node_id, counters_json, by_client_json, by_provider_json, updated_at FROM %s ORDER BY node_id ASC`, s.tableStats())
	rows, errQ := s.db.QueryContext(ctx, q)
	if errQ != nil {
		return nil, errQ
	}
	defer func() { _ = rows.Close() }()

	var out []audit.NodeStats
	for rows.Next() {
		var nodeID, cJSON, clJSON, prJSON string
		var updatedMS int64
		if errScan := rows.Scan(&nodeID, &cJSON, &clJSON, &prJSON, &updatedMS); errScan != nil {
			return nil, errScan
		}
		item := audit.NodeStats{
			NodeID:     nodeID,
			ByClient:   make(map[string]int64),
			ByProvider: make(map[string]int64),
			UpdatedAt:  time.UnixMilli(updatedMS).UTC(),
		}
		_ = json.Unmarshal([]byte(cJSON), &item.Counters)
		_ = json.Unmarshal([]byte(clJSON), &item.ByClient)
		_ = json.Unmarshal([]byte(prJSON), &item.ByProvider)
		out = append(out, item)
	}
	return out, rows.Err()
}
