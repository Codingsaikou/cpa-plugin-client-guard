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

func (s *PersistentStore) PushSharedPolicy(policy config.SharedPolicyPayload) (audit.SharedPolicyRecord, error) {
	if s == nil || s.db == nil {
		return audit.SharedPolicyRecord{}, fmt.Errorf("persistent store not active")
	}
	raw, errM := json.Marshal(policy)
	if errM != nil {
		return audit.SharedPolicyRecord{}, fmt.Errorf("marshal shared policy: %w", errM)
	}
	now := time.Now().UTC()
	nowMS := now.UnixMilli()
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	var q string
	if s.driver == config.StorageDriverMySQL {
		q = fmt.Sprintf(`INSERT INTO %s (policy_key, revision, policy_json, updated_by_node, updated_at)
			VALUES ('default', 1, ?, ?, ?)
			ON DUPLICATE KEY UPDATE
				revision = revision + 1,
				policy_json = VALUES(policy_json),
				updated_by_node = VALUES(updated_by_node),
				updated_at = VALUES(updated_at)`, s.tablePolicy())
	} else {
		q = fmt.Sprintf(`INSERT INTO %s (policy_key, revision, policy_json, updated_by_node, updated_at)
			VALUES ('default', 1, ?, ?, ?)
			ON CONFLICT(policy_key) DO UPDATE SET
				revision = %s.revision + 1,
				policy_json = excluded.policy_json,
				updated_by_node = excluded.updated_by_node,
				updated_at = excluded.updated_at`, s.tablePolicy(), s.tablePolicy())
	}
	if _, errExec := s.db.ExecContext(ctx, s.Rebind(q), string(raw), s.nodeID, nowMS); errExec != nil {
		s.recordError(errExec)
		return audit.SharedPolicyRecord{}, errExec
	}

	rec, errLoad := s.LoadSharedPolicy()
	if errLoad != nil || rec == nil {
		return audit.SharedPolicyRecord{
			PolicyKey:     "default",
			Revision:      1,
			PolicyJSON:    string(raw),
			UpdatedByNode: s.nodeID,
			UpdatedAt:     now,
		}, errLoad
	}
	s.MarkPolicySynced(*rec)
	s.recordError(nil)
	return *rec, nil
}

func (s *PersistentStore) LoadSharedPolicy() (*audit.SharedPolicyRecord, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	q := fmt.Sprintf(`SELECT policy_key, revision, policy_json, updated_by_node, updated_at FROM %s WHERE policy_key = 'default'`, s.tablePolicy())
	var rec audit.SharedPolicyRecord
	var updatedMS int64
	errRow := s.db.QueryRowContext(ctx, q).Scan(&rec.PolicyKey, &rec.Revision, &rec.PolicyJSON, &rec.UpdatedByNode, &updatedMS)
	if errRow == sql.ErrNoRows {
		return nil, nil
	}
	if errRow != nil {
		return nil, errRow
	}
	rec.UpdatedAt = time.UnixMilli(updatedMS).UTC()
	return &rec, nil
}

func (s *PersistentStore) MarkPolicySynced(rec audit.SharedPolicyRecord) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.lastPolicyRev = rec.Revision
	s.policyUpdatedBy = rec.UpdatedByNode
	s.policyUpdatedAt = rec.UpdatedAt
	s.lastSyncAt = time.Now().UTC()
	s.mu.Unlock()
}

func (s *PersistentStore) SyncRemotePolicy() {
	if s == nil || s.db == nil || s.onRemotePolicy == nil {
		return
	}
	rec, errLoad := s.LoadSharedPolicy()
	if errLoad != nil {
		s.recordError(errLoad)
		return
	}
	if rec == nil {
		return
	}
	s.mu.Lock()
	changed := rec.Revision > s.lastPolicyRev
	if changed {
		s.lastPolicyRev = rec.Revision
		s.policyUpdatedBy = rec.UpdatedByNode
		s.policyUpdatedAt = rec.UpdatedAt
	}
	s.lastSyncAt = time.Now().UTC()
	s.mu.Unlock()
	s.recordError(nil)

	if changed {
		s.onRemotePolicy(*rec)
	}
}
