package sqlstore

import (
	"context"
	"fmt"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
)

func (s *PersistentStore) initSchema(ctx context.Context) error {
	if s.driver == config.StorageDriverPostgres {
		stmts := []string{
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				id BIGSERIAL PRIMARY KEY,
				node_id TEXT NOT NULL DEFAULT '',
				created_at BIGINT NOT NULL,
				request_id TEXT NOT NULL DEFAULT '',
				trace_id TEXT NOT NULL DEFAULT '',
				phase TEXT NOT NULL DEFAULT '',
				global_mode TEXT NOT NULL DEFAULT '',
				key_mask TEXT NOT NULL DEFAULT '',
				key_fingerprint TEXT NOT NULL DEFAULT '',
				key_label TEXT NOT NULL DEFAULT '',
				entry_protocol TEXT NOT NULL DEFAULT '',
				requested_model TEXT NOT NULL DEFAULT '',
				upstream_model TEXT NOT NULL DEFAULT '',
				detected_client TEXT NOT NULL DEFAULT '',
				claimed_client TEXT NOT NULL DEFAULT '',
				subclient TEXT NOT NULL DEFAULT '',
				confidence TEXT NOT NULL DEFAULT '',
				matched_signals_json TEXT,
				conflict_signals_json TEXT,
				target_provider TEXT NOT NULL DEFAULT '',
				target_auth_id TEXT NOT NULL DEFAULT '',
				target_auth_type TEXT NOT NULL DEFAULT '',
				matched_rule TEXT NOT NULL DEFAULT '',
				rule_action TEXT NOT NULL DEFAULT '',
				effective_action TEXT NOT NULL DEFAULT '',
				reason TEXT,
				caller_id TEXT NOT NULL DEFAULT '',
				client_ip TEXT NOT NULL DEFAULT '',
				device_id TEXT NOT NULL DEFAULT '',
				risk_score INTEGER NOT NULL DEFAULT 0,
				risk_level TEXT NOT NULL DEFAULT '',
				risk_tags_json TEXT
			)`, s.tableEvents()),
			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_created ON %s(created_at DESC)`, s.tableEvents(), s.tableEvents()),
			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_action ON %s(effective_action, created_at DESC)`, s.tableEvents(), s.tableEvents()),
			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_client ON %s(detected_client, created_at DESC)`, s.tableEvents(), s.tableEvents()),
			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_node ON %s(node_id, created_at DESC)`, s.tableEvents(), s.tableEvents()),
			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_caller ON %s(caller_id, created_at DESC)`, s.tableEvents(), s.tableEvents()),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				caller_id TEXT PRIMARY KEY,
				caller_display TEXT NOT NULL DEFAULT '',
				key_label TEXT NOT NULL DEFAULT '',
				banned SMALLINT NOT NULL DEFAULT 1,
				banned_until BIGINT NOT NULL DEFAULT 0,
				ban_reason TEXT,
				manual_ban SMALLINT NOT NULL DEFAULT 0,
				updated_by_node TEXT NOT NULL DEFAULT '',
				updated_at BIGINT NOT NULL
			)`, s.tableBans()),
			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_updated ON %s(updated_at)`, s.tableBans(), s.tableBans()),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				node_id TEXT PRIMARY KEY,
				counters_json TEXT NOT NULL,
				by_client_json TEXT NOT NULL,
				by_provider_json TEXT NOT NULL,
				updated_at BIGINT NOT NULL
			)`, s.tableStats()),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				policy_key TEXT PRIMARY KEY,
				revision BIGINT NOT NULL DEFAULT 1,
				policy_json TEXT NOT NULL,
				updated_by_node TEXT NOT NULL DEFAULT '',
				updated_at BIGINT NOT NULL
			)`, s.tablePolicy()),
		}
		for _, stmt := range stmts {
			if _, errExec := s.db.ExecContext(ctx, stmt); errExec != nil {
				return errExec
			}
		}
		return nil
	}

	if s.driver == config.StorageDriverMySQL {
		stmts := []string{
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
				node_id VARCHAR(128) NOT NULL DEFAULT '',
				created_at BIGINT NOT NULL,
				request_id VARCHAR(128) NOT NULL DEFAULT '',
				trace_id VARCHAR(128) NOT NULL DEFAULT '',
				phase VARCHAR(32) NOT NULL DEFAULT '',
				global_mode VARCHAR(32) NOT NULL DEFAULT '',
				key_mask VARCHAR(64) NOT NULL DEFAULT '',
				key_fingerprint VARCHAR(64) NOT NULL DEFAULT '',
				key_label VARCHAR(191) NOT NULL DEFAULT '',
				entry_protocol VARCHAR(64) NOT NULL DEFAULT '',
				requested_model VARCHAR(191) NOT NULL DEFAULT '',
				upstream_model VARCHAR(191) NOT NULL DEFAULT '',
				detected_client VARCHAR(64) NOT NULL DEFAULT '',
				claimed_client VARCHAR(64) NOT NULL DEFAULT '',
				subclient VARCHAR(64) NOT NULL DEFAULT '',
				confidence VARCHAR(32) NOT NULL DEFAULT '',
				matched_signals_json TEXT,
				conflict_signals_json TEXT,
				target_provider VARCHAR(64) NOT NULL DEFAULT '',
				target_auth_id VARCHAR(191) NOT NULL DEFAULT '',
				target_auth_type VARCHAR(32) NOT NULL DEFAULT '',
				matched_rule VARCHAR(191) NOT NULL DEFAULT '',
				rule_action VARCHAR(32) NOT NULL DEFAULT '',
				effective_action VARCHAR(32) NOT NULL DEFAULT '',
				reason TEXT,
				caller_id VARCHAR(191) NOT NULL DEFAULT '',
				client_ip VARCHAR(64) NOT NULL DEFAULT '',
				device_id VARCHAR(128) NOT NULL DEFAULT '',
				risk_score INT NOT NULL DEFAULT 0,
				risk_level VARCHAR(32) NOT NULL DEFAULT '',
				risk_tags_json TEXT,
				INDEX idx_created (created_at),
				INDEX idx_action_created (effective_action, created_at),
				INDEX idx_client_created (detected_client, created_at),
				INDEX idx_node_created (node_id, created_at),
				INDEX idx_caller_created (caller_id, created_at)
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, s.tableEvents()),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				caller_id VARCHAR(191) NOT NULL PRIMARY KEY,
				caller_display VARCHAR(191) NOT NULL DEFAULT '',
				key_label VARCHAR(191) NOT NULL DEFAULT '',
				banned TINYINT NOT NULL DEFAULT 1,
				banned_until BIGINT NOT NULL DEFAULT 0,
				ban_reason TEXT,
				manual_ban TINYINT NOT NULL DEFAULT 0,
				updated_by_node VARCHAR(128) NOT NULL DEFAULT '',
				updated_at BIGINT NOT NULL,
				INDEX idx_updated (updated_at)
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, s.tableBans()),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				node_id VARCHAR(128) NOT NULL PRIMARY KEY,
				counters_json TEXT NOT NULL,
				by_client_json TEXT NOT NULL,
				by_provider_json TEXT NOT NULL,
				updated_at BIGINT NOT NULL
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, s.tableStats()),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
				policy_key VARCHAR(64) NOT NULL PRIMARY KEY,
				revision BIGINT NOT NULL DEFAULT 1,
				policy_json MEDIUMTEXT NOT NULL,
				updated_by_node VARCHAR(128) NOT NULL DEFAULT '',
				updated_at BIGINT NOT NULL
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, s.tablePolicy()),
		}
		for _, stmt := range stmts {
			if _, errExec := s.db.ExecContext(ctx, stmt); errExec != nil {
				return errExec
			}
		}
		return nil
	}

	stmts := []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			node_id TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			request_id TEXT NOT NULL DEFAULT '',
			trace_id TEXT NOT NULL DEFAULT '',
			phase TEXT NOT NULL DEFAULT '',
			global_mode TEXT NOT NULL DEFAULT '',
			key_mask TEXT NOT NULL DEFAULT '',
			key_fingerprint TEXT NOT NULL DEFAULT '',
			key_label TEXT NOT NULL DEFAULT '',
			entry_protocol TEXT NOT NULL DEFAULT '',
			requested_model TEXT NOT NULL DEFAULT '',
			upstream_model TEXT NOT NULL DEFAULT '',
			detected_client TEXT NOT NULL DEFAULT '',
			claimed_client TEXT NOT NULL DEFAULT '',
			subclient TEXT NOT NULL DEFAULT '',
			confidence TEXT NOT NULL DEFAULT '',
			matched_signals_json TEXT,
			conflict_signals_json TEXT,
			target_provider TEXT NOT NULL DEFAULT '',
			target_auth_id TEXT NOT NULL DEFAULT '',
			target_auth_type TEXT NOT NULL DEFAULT '',
			matched_rule TEXT NOT NULL DEFAULT '',
			rule_action TEXT NOT NULL DEFAULT '',
			effective_action TEXT NOT NULL DEFAULT '',
			reason TEXT,
			caller_id TEXT NOT NULL DEFAULT '',
			client_ip TEXT NOT NULL DEFAULT '',
			device_id TEXT NOT NULL DEFAULT '',
			risk_score INTEGER NOT NULL DEFAULT 0,
			risk_level TEXT NOT NULL DEFAULT '',
			risk_tags_json TEXT
		)`, s.tableEvents()),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_created ON %s(created_at DESC)`, s.tableEvents(), s.tableEvents()),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_action ON %s(effective_action, created_at DESC)`, s.tableEvents(), s.tableEvents()),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_client ON %s(detected_client, created_at DESC)`, s.tableEvents(), s.tableEvents()),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_caller ON %s(caller_id, created_at DESC)`, s.tableEvents(), s.tableEvents()),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			caller_id TEXT PRIMARY KEY,
			caller_display TEXT NOT NULL DEFAULT '',
			key_label TEXT NOT NULL DEFAULT '',
			banned INTEGER NOT NULL DEFAULT 1,
			banned_until INTEGER NOT NULL DEFAULT 0,
			ban_reason TEXT,
			manual_ban INTEGER NOT NULL DEFAULT 0,
			updated_by_node TEXT NOT NULL DEFAULT '',
			updated_at INTEGER NOT NULL
		)`, s.tableBans()),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_updated ON %s(updated_at)`, s.tableBans(), s.tableBans()),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			node_id TEXT PRIMARY KEY,
			counters_json TEXT NOT NULL,
			by_client_json TEXT NOT NULL,
			by_provider_json TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`, s.tableStats()),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			policy_key TEXT PRIMARY KEY,
			revision INTEGER NOT NULL DEFAULT 1,
			policy_json TEXT NOT NULL,
			updated_by_node TEXT NOT NULL DEFAULT '',
			updated_at INTEGER NOT NULL
		)`, s.tablePolicy()),
	}
	for _, stmt := range stmts {
		if _, errExec := s.db.ExecContext(ctx, stmt); errExec != nil {
			return errExec
		}
	}
	return nil
}
