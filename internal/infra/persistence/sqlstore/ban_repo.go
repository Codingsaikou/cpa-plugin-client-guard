package sqlstore

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/audit"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
)

func (s *PersistentStore) UpsertCallerBan(rec audit.CallerBanRecord) error {
	if s == nil || s.db == nil || strings.TrimSpace(rec.CallerID) == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	node := rec.UpdatedByNode
	if node == "" {
		node = s.nodeID
	}
	updatedMS := rec.UpdatedAt.UTC().UnixMilli()
	if updatedMS <= 0 {
		updatedMS = time.Now().UTC().UnixMilli()
	}
	untilMS := int64(0)
	if !rec.BannedUntil.IsZero() {
		untilMS = rec.BannedUntil.UTC().UnixMilli()
	}
	bannedInt := 0
	if rec.Banned {
		bannedInt = 1
	}
	manualInt := 0
	if rec.ManualBan {
		manualInt = 1
	}

	var q string
	if s.driver == config.StorageDriverMySQL {
		q = fmt.Sprintf(`INSERT INTO %s (
			caller_id, caller_display, key_label, banned, banned_until, ban_reason, manual_ban, updated_by_node, updated_at
		) VALUES (?,?,?,?,?,?,?,?,?)
		ON DUPLICATE KEY UPDATE
			caller_display = VALUES(caller_display),
			key_label = VALUES(key_label),
			banned = VALUES(banned),
			banned_until = VALUES(banned_until),
			ban_reason = VALUES(ban_reason),
			manual_ban = VALUES(manual_ban),
			updated_by_node = VALUES(updated_by_node),
			updated_at = VALUES(updated_at)`, s.tableBans())
	} else {
		q = fmt.Sprintf(`INSERT INTO %s (
			caller_id, caller_display, key_label, banned, banned_until, ban_reason, manual_ban, updated_by_node, updated_at
		) VALUES (?,?,?,?,?,?,?,?,?)
		ON CONFLICT(caller_id) DO UPDATE SET
			caller_display = excluded.caller_display,
			key_label = excluded.key_label,
			banned = excluded.banned,
			banned_until = excluded.banned_until,
			ban_reason = excluded.ban_reason,
			manual_ban = excluded.manual_ban,
			updated_by_node = excluded.updated_by_node,
			updated_at = excluded.updated_at`, s.tableBans())
	}

	_, errExec := s.db.ExecContext(ctx, s.Rebind(q),
		rec.CallerID, rec.CallerDisplay, rec.KeyLabel, bannedInt, untilMS, rec.BanReason, manualInt, node, updatedMS,
	)
	s.recordError(errExec)
	return errExec
}

func (s *PersistentStore) LoadActiveBans(now time.Time) ([]audit.CallerBanRecord, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	q := fmt.Sprintf(`SELECT caller_id, caller_display, key_label, banned, banned_until, ban_reason, manual_ban, updated_by_node, updated_at
		FROM %s WHERE banned = 1 AND banned_until > ?`, s.tableBans())
	rows, errQ := s.db.QueryContext(ctx, s.Rebind(q), now.UTC().UnixMilli())
	if errQ != nil {
		s.recordError(errQ)
		return nil, errQ
	}
	defer func() { _ = rows.Close() }()

	var out []audit.CallerBanRecord
	var maxUpdated int64
	for rows.Next() {
		rec, errScan := scanBanRow(rows)
		if errScan != nil {
			return nil, errScan
		}
		if rec.UpdatedAt.UnixMilli() > maxUpdated {
			maxUpdated = rec.UpdatedAt.UnixMilli()
		}
		out = append(out, rec)
	}
	if errErr := rows.Err(); errErr != nil {
		return nil, errErr
	}

	s.mu.Lock()
	s.lastSyncAt = time.Now().UTC()
	if maxUpdated > s.lastBanMS {
		s.lastBanMS = maxUpdated
	}
	s.mu.Unlock()
	s.recordError(nil)
	return out, nil
}

func (s *PersistentStore) SyncRemoteBans() {
	if s == nil || s.db == nil || s.onRemoteBans == nil {
		return
	}
	s.mu.RLock()
	sinceMS := s.lastBanMS
	s.mu.RUnlock()

	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()

	q := fmt.Sprintf(`SELECT caller_id, caller_display, key_label, banned, banned_until, ban_reason, manual_ban, updated_by_node, updated_at
		FROM %s WHERE updated_at > ? ORDER BY updated_at ASC LIMIT 500`, s.tableBans())
	rows, errQ := s.db.QueryContext(ctx, s.Rebind(q), sinceMS)
	if errQ != nil {
		s.recordError(errQ)
		return
	}
	defer func() { _ = rows.Close() }()

	var changed []audit.CallerBanRecord
	maxMS := sinceMS
	for rows.Next() {
		rec, errScan := scanBanRow(rows)
		if errScan != nil {
			s.recordError(errScan)
			return
		}
		if ts := rec.UpdatedAt.UnixMilli(); ts > maxMS {
			maxMS = ts
		}
		changed = append(changed, rec)
	}
	if errErr := rows.Err(); errErr != nil {
		s.recordError(errErr)
		return
	}

	s.mu.Lock()
	s.lastSyncAt = time.Now().UTC()
	s.lastBanMS = maxMS
	s.mu.Unlock()
	s.recordError(nil)

	if len(changed) > 0 {
		s.onRemoteBans(changed)
	}
}

func scanBanRow(rows *sql.Rows) (audit.CallerBanRecord, error) {
	var rec audit.CallerBanRecord
	var bannedInt, manualInt int
	var untilMS, updatedMS int64
	var reason sql.NullString
	if errScan := rows.Scan(
		&rec.CallerID, &rec.CallerDisplay, &rec.KeyLabel,
		&bannedInt, &untilMS, &reason, &manualInt, &rec.UpdatedByNode, &updatedMS,
	); errScan != nil {
		return audit.CallerBanRecord{}, errScan
	}
	rec.Banned = bannedInt != 0
	rec.ManualBan = manualInt != 0
	rec.BanReason = reason.String
	if untilMS > 0 {
		rec.BannedUntil = time.UnixMilli(untilMS).UTC()
	}
	if updatedMS > 0 {
		rec.UpdatedAt = time.UnixMilli(updatedMS).UTC()
	}
	return rec, nil
}
