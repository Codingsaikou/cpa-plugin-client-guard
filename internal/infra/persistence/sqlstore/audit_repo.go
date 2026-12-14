package sqlstore

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/audit"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/MoeForge/moego/json"
)

func (s *PersistentStore) insertEventsBatch(batch []audit.Event) error {
	if len(batch) == 0 || s.db == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	tx, errTx := s.db.BeginTx(ctx, nil)
	if errTx != nil {
		return errTx
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	query := fmt.Sprintf(`INSERT INTO %s (
		node_id, created_at, request_id, trace_id, phase, global_mode,
		key_mask, key_fingerprint, key_label, entry_protocol, requested_model, upstream_model,
		detected_client, claimed_client, subclient, confidence, matched_signals_json, conflict_signals_json,
		target_provider, target_auth_id, target_auth_type, matched_rule, rule_action, effective_action,
		reason, caller_id, client_ip, device_id, risk_score, risk_level, risk_tags_json
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, s.tableEvents())

	stmt, errPrep := tx.PrepareContext(ctx, s.Rebind(query))
	if errPrep != nil {
		return errPrep
	}
	defer func() { _ = stmt.Close() }()

	for _, ev := range batch {
		nodeID := ev.NodeID
		if nodeID == "" {
			nodeID = s.nodeID
		}
		tsMS := ev.Timestamp.UTC().UnixMilli()
		if tsMS <= 0 {
			tsMS = time.Now().UTC().UnixMilli()
		}
		if _, errExec := stmt.ExecContext(ctx,
			nodeID, tsMS, ev.RequestID, ev.TraceID, ev.Phase, ev.GlobalMode,
			ev.KeyMask, ev.KeyFingerprint, ev.KeyLabel, ev.EntryProtocol, ev.RequestedModel, ev.UpstreamModel,
			string(ev.DetectedClient), string(ev.ClaimedClient), ev.Subclient, ev.Confidence,
			marshalStringSliceJSON(ev.MatchedSignals), marshalStringSliceJSON(ev.ConflictSignals),
			ev.TargetProvider, ev.TargetAuthID, ev.TargetAuthType, ev.MatchedRule, ev.RuleAction, ev.EffectiveAction,
			ev.Reason, ev.CallerID, ev.ClientIP, ev.DeviceID, ev.RiskScore, ev.RiskLevel, marshalStringSliceJSON(ev.RiskTags),
		); errExec != nil {
			return errExec
		}
	}

	if errCommit := tx.Commit(); errCommit != nil {
		return errCommit
	}
	tx = nil
	return nil
}

func (s *PersistentStore) QueryEvents(filter audit.QueryFilter) (audit.QueryResult, error) {
	if s == nil || s.db == nil {
		return audit.QueryResult{}, fmt.Errorf("store not initialized")
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > storeMaxExportRecords {
		limit = storeMaxExportRecords
	}
	offset := max(0, filter.Offset)

	var conds []string
	var args []any

	if v := strings.ToLower(strings.TrimSpace(filter.Action)); v != "" {
		conds = append(conds, "LOWER(effective_action) = ?")
		args = append(args, v)
	}
	if v := strings.ToLower(strings.TrimSpace(filter.Client)); v != "" {
		conds = append(conds, "LOWER(detected_client) = ?")
		args = append(args, v)
	}
	if v := strings.ToLower(strings.TrimSpace(filter.Provider)); v != "" {
		conds = append(conds, "LOWER(target_provider) = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(filter.NodeID); v != "" {
		conds = append(conds, "node_id = ?")
		args = append(args, v)
	}
	if v := strings.ToLower(strings.TrimSpace(filter.KeyFingerprint)); v != "" {
		like := "%" + v + "%"
		conds = append(conds, "(LOWER(key_fingerprint) LIKE ? OR LOWER(key_label) LIKE ? OR LOWER(key_mask) LIKE ? OR LOWER(caller_id) LIKE ? OR LOWER(reason) LIKE ?)")
		args = append(args, like, like, like, like, like)
	}
	if filter.SinceMS > 0 {
		conds = append(conds, "created_at >= ?")
		args = append(args, filter.SinceMS)
	}
	if filter.UntilMS > 0 {
		conds = append(conds, "created_at <= ?")
		args = append(args, filter.UntilMS)
	}

	whereSQL := ""
	if len(conds) > 0 {
		whereSQL = " WHERE " + strings.Join(conds, " AND ")
	}

	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	var total int64
	countQ := fmt.Sprintf("SELECT COUNT(*) FROM %s%s", s.tableEvents(), whereSQL)
	if errCount := s.db.QueryRowContext(ctx, s.Rebind(countQ), args...).Scan(&total); errCount != nil {
		s.recordError(errCount)
		return audit.QueryResult{}, errCount
	}

	listQ := fmt.Sprintf(`SELECT
		id, node_id, created_at, request_id, trace_id, phase, global_mode,
		key_mask, key_fingerprint, key_label, entry_protocol, requested_model, upstream_model,
		detected_client, claimed_client, subclient, confidence, matched_signals_json, conflict_signals_json,
		target_provider, target_auth_id, target_auth_type, matched_rule, rule_action, effective_action,
		reason, caller_id, client_ip, device_id, risk_score, risk_level, risk_tags_json
	FROM %s%s ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, s.tableEvents(), whereSQL)

	listArgs := append(append([]any{}, args...), limit, offset)
	rows, errList := s.db.QueryContext(ctx, s.Rebind(listQ), listArgs...)
	if errList != nil {
		s.recordError(errList)
		return audit.QueryResult{}, errList
	}
	defer func() { _ = rows.Close() }()

	events := make([]audit.Event, 0, min(limit, 200))
	for rows.Next() {
		var ev audit.Event
		var tsMS int64
		var detClient, claimClient string
		var sigJSON, confJSON, reason, riskTagsJSON sql.NullString
		if errScan := rows.Scan(
			&ev.ID, &ev.NodeID, &tsMS, &ev.RequestID, &ev.TraceID, &ev.Phase, &ev.GlobalMode,
			&ev.KeyMask, &ev.KeyFingerprint, &ev.KeyLabel, &ev.EntryProtocol, &ev.RequestedModel, &ev.UpstreamModel,
			&detClient, &claimClient, &ev.Subclient, &ev.Confidence, &sigJSON, &confJSON,
			&ev.TargetProvider, &ev.TargetAuthID, &ev.TargetAuthType, &ev.MatchedRule, &ev.RuleAction, &ev.EffectiveAction,
			&reason, &ev.CallerID, &ev.ClientIP, &ev.DeviceID, &ev.RiskScore, &ev.RiskLevel, &riskTagsJSON,
		); errScan != nil {
			return audit.QueryResult{}, errScan
		}
		ev.Timestamp = time.UnixMilli(tsMS).UTC()
		ev.DetectedClient = config.ClientType(detClient)
		ev.ClaimedClient = config.ClientType(claimClient)
		ev.Reason = reason.String
		ev.MatchedSignals = unmarshalStringSliceJSON(sigJSON.String)
		ev.ConflictSignals = unmarshalStringSliceJSON(confJSON.String)
		ev.RiskTags = unmarshalStringSliceJSON(riskTagsJSON.String)
		events = append(events, ev)
	}
	if errErr := rows.Err(); errErr != nil {
		return audit.QueryResult{}, errErr
	}

	nodes, _ := s.listDistinctNodes(ctx)
	s.recordError(nil)

	return audit.QueryResult{
		Events:        events,
		Count:         len(events),
		Total:         total,
		Offset:        offset,
		Limit:         limit,
		StorageDriver: s.driver,
		Nodes:         nodes,
	}, nil
}

func (s *PersistentStore) listDistinctNodes(ctx context.Context) ([]string, error) {
	nodeSet := map[string]struct{}{s.nodeID: {}}
	for _, tbl := range []string{s.tableStats(), s.tableEvents()} {
		rows, errQ := s.db.QueryContext(ctx, fmt.Sprintf("SELECT DISTINCT node_id FROM %s WHERE node_id <> '' LIMIT 50", tbl))
		if errQ != nil {
			continue
		}
		for rows.Next() {
			var n string
			if rows.Scan(&n) == nil && strings.TrimSpace(n) != "" {
				nodeSet[strings.TrimSpace(n)] = struct{}{}
			}
		}
		_ = rows.Close()
	}
	nodes := make([]string, 0, len(nodeSet))
	for n := range nodeSet {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)
	return nodes, nil
}

func (s *PersistentStore) ClearEvents() error {
	if s == nil || s.db == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()
	if _, errDel := s.db.ExecContext(ctx, fmt.Sprintf("DELETE FROM %s", s.tableEvents())); errDel != nil {
		s.recordError(errDel)
		return errDel
	}
	_, _ = s.db.ExecContext(ctx, s.Rebind(fmt.Sprintf("DELETE FROM %s WHERE node_id = ?", s.tableStats())), s.nodeID)
	s.recordError(nil)
	return nil
}

func marshalStringSliceJSON(items []string) string {
	if len(items) == 0 {
		return ""
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return ""
	}
	return string(raw)
}

func unmarshalStringSliceJSON(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}
