package sqlstore

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	mysqldrv "github.com/go-sql-driver/mysql"
)

func openSQLDatabase(cfg config.StorageConfig) (*sql.DB, string, error) {
	switch cfg.Driver {
	case config.StorageDriverSQLite:
		path := strings.TrimSpace(cfg.SQLitePath)
		if path == "" {
			path = "./logs/client-guard.db"
		}
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if errMk := os.MkdirAll(dir, 0o750); errMk != nil {
				return nil, path, fmt.Errorf("create sqlite directory %s: %w", dir, errMk)
			}
		}
		db, errOpen := sql.Open("sqlite", path)
		if errOpen != nil {
			return nil, path, fmt.Errorf("open sqlite %s: %w", path, errOpen)
		}
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
		defer cancel()
		for _, pragma := range []string{
			"PRAGMA journal_mode=WAL;",
			"PRAGMA synchronous=NORMAL;",
			"PRAGMA busy_timeout=5000;",
		} {
			if _, errPr := db.ExecContext(ctx, pragma); errPr != nil {
				_ = db.Close()
				return nil, path, fmt.Errorf("sqlite %s: %w", pragma, errPr)
			}
		}
		if errPing := db.PingContext(ctx); errPing != nil {
			_ = db.Close()
			return nil, path, fmt.Errorf("ping sqlite %s: %w", path, errPing)
		}
		return db, path, nil

	case config.StorageDriverPostgres:
		dsn, target, errDSN := BuildPostgresDSN(cfg.Postgres)
		if errDSN != nil {
			return nil, target, errDSN
		}
		db, errOpen := sql.Open("postgres", dsn)
		if errOpen != nil {
			return nil, target, fmt.Errorf("open postgres: %w", errOpen)
		}
		db.SetMaxOpenConns(cfg.Postgres.MaxOpenConns)
		db.SetMaxIdleConns(cfg.Postgres.MaxIdleConns)
		db.SetConnMaxLifetime(time.Duration(cfg.Postgres.ConnMaxLifeSecs) * time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
		defer cancel()
		if errPing := db.PingContext(ctx); errPing != nil {
			_ = db.Close()
			return nil, target, fmt.Errorf("ping postgres (%s): %w", target, errPing)
		}
		return db, target, nil

	case config.StorageDriverMySQL:
		dsn, target, errDSN := BuildMySQLDSN(cfg.MySQL)
		if errDSN != nil {
			return nil, target, errDSN
		}
		db, errOpen := sql.Open("mysql", dsn)
		if errOpen != nil {
			return nil, target, fmt.Errorf("open mysql: %w", errOpen)
		}
		db.SetMaxOpenConns(cfg.MySQL.MaxOpenConns)
		db.SetMaxIdleConns(cfg.MySQL.MaxIdleConns)
		db.SetConnMaxLifetime(time.Duration(cfg.MySQL.ConnMaxLifeSecs) * time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
		defer cancel()
		if errPing := db.PingContext(ctx); errPing != nil {
			_ = db.Close()
			return nil, target, fmt.Errorf("ping mysql (%s): %w", target, errPing)
		}
		return db, target, nil

	default:
		return nil, "", fmt.Errorf("unsupported sql driver %q", cfg.Driver)
	}
}

func BuildMySQLDSN(m config.MySQLStoreConfig) (dsn string, maskedTarget string, err error) {
	if strings.TrimSpace(m.DSN) != "" {
		raw := expandEnvPlaceholders(strings.TrimSpace(m.DSN))
		parsed, errParse := mysqldrv.ParseDSN(raw)
		if errParse != nil {
			return "", "(custom dsn)", fmt.Errorf("invalid mysql dsn: %w", errParse)
		}
		if parsed.Timeout == 0 {
			parsed.Timeout = 5 * time.Second
		}
		if parsed.ReadTimeout == 0 {
			parsed.ReadTimeout = 10 * time.Second
		}
		if parsed.WriteTimeout == 0 {
			parsed.WriteTimeout = 10 * time.Second
		}
		if parsed.Params == nil {
			parsed.Params = map[string]string{}
		}
		if _, ok := parsed.Params["charset"]; !ok {
			parsed.Params["charset"] = "utf8mb4"
		}
		target := fmt.Sprintf("%s@%s/%s", parsed.User, parsed.Addr, parsed.DBName)
		return parsed.FormatDSN(), target, nil
	}

	if m.Host == "" || m.User == "" || m.Database == "" {
		return "", "", fmt.Errorf("mysql requires host, user, and database")
	}
	passwd := m.Password
	if passwd == "" && m.PasswordEnv != "" {
		passwd = os.Getenv(m.PasswordEnv)
	}
	port := m.Port
	if port <= 0 {
		port = 3306
	}
	params := map[string]string{"charset": "utf8mb4"}
	if m.Params != "" {
		if parsedQ, errQ := url.ParseQuery(strings.TrimPrefix(m.Params, "?")); errQ == nil {
			for k, vals := range parsedQ {
				if len(vals) > 0 && strings.TrimSpace(k) != "" {
					params[k] = vals[0]
				}
			}
		}
	}
	mc := mysqldrv.NewConfig()
	mc.User = m.User
	mc.Passwd = passwd
	mc.Net = "tcp"
	mc.Addr = fmt.Sprintf("%s:%d", m.Host, port)
	mc.DBName = m.Database
	mc.Timeout = 5 * time.Second
	mc.ReadTimeout = 10 * time.Second
	mc.WriteTimeout = 10 * time.Second
	mc.Params = params
	target := fmt.Sprintf("%s@%s:%d/%s", m.User, m.Host, port, m.Database)
	return mc.FormatDSN(), target, nil
}

func BuildPostgresDSN(p config.PostgresStoreConfig) (dsn string, maskedTarget string, err error) {
	if strings.TrimSpace(p.DSN) != "" {
		raw := expandEnvPlaceholders(strings.TrimSpace(p.DSN))
		if strings.HasPrefix(raw, "postgres://") || strings.HasPrefix(raw, "postgresql://") {
			u, errParse := url.Parse(raw)
			if errParse != nil {
				return "", "(custom dsn)", fmt.Errorf("invalid postgres dsn: %w", errParse)
			}
			q := u.Query()
			if q.Get("connect_timeout") == "" {
				q.Set("connect_timeout", "5")
			}
			if q.Get("sslmode") == "" && p.SSLMode != "" {
				q.Set("sslmode", p.SSLMode)
			}
			if q.Get("search_path") == "" && p.Schema != "" {
				q.Set("search_path", p.Schema)
			}
			u.RawQuery = q.Encode()
			user := ""
			if u.User != nil {
				user = u.User.Username()
			}
			dbName := strings.TrimPrefix(u.Path, "/")
			target := fmt.Sprintf("%s@%s/%s", user, u.Host, dbName)
			if user == "" {
				target = fmt.Sprintf("%s/%s", u.Host, dbName)
			}
			return u.String(), target, nil
		}
		return raw, maskLibpqDSN(raw), nil
	}

	if p.Host == "" || p.User == "" || p.Database == "" {
		return "", "", fmt.Errorf("postgres requires host, user, and database")
	}
	passwd := p.Password
	if passwd == "" && p.PasswordEnv != "" {
		passwd = os.Getenv(p.PasswordEnv)
	}
	port := p.Port
	if port <= 0 {
		port = 5432
	}
	sslMode := p.SSLMode
	if sslMode == "" {
		sslMode = "disable"
	}

	q := url.Values{}
	q.Set("sslmode", sslMode)
	q.Set("connect_timeout", "5")
	if p.Schema != "" {
		q.Set("search_path", p.Schema)
	}
	if p.Params != "" {
		if parsedQ, errQ := url.ParseQuery(strings.TrimPrefix(p.Params, "?")); errQ == nil {
			for k, vals := range parsedQ {
				if len(vals) > 0 && strings.TrimSpace(k) != "" {
					q.Set(k, vals[0])
				}
			}
		}
	}

	u := &url.URL{
		Scheme:   "postgres",
		Host:     fmt.Sprintf("%s:%d", p.Host, port),
		Path:     "/" + p.Database,
		RawQuery: q.Encode(),
	}
	if passwd != "" {
		u.User = url.UserPassword(p.User, passwd)
	} else {
		u.User = url.User(p.User)
	}
	target := fmt.Sprintf("%s@%s:%d/%s", p.User, p.Host, port, p.Database)
	if p.Schema != "" {
		target += " (" + p.Schema + ")"
	}
	return u.String(), target, nil
}

func maskLibpqDSN(raw string) string {
	var host, port, user, dbname string
	for _, tok := range strings.Fields(raw) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, "'\"")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "host":
			host = v
		case "port":
			port = v
		case "user":
			user = v
		case "dbname":
			dbname = v
		}
	}
	if host == "" {
		return "(custom postgres dsn)"
	}
	if port == "" {
		port = "5432"
	}
	if user != "" {
		return fmt.Sprintf("%s@%s:%s/%s", user, host, port, dbname)
	}
	return fmt.Sprintf("%s:%s/%s", host, port, dbname)
}

func expandEnvPlaceholders(s string) string {
	return os.Expand(s, func(name string) string {
		return os.Getenv(name)
	})
}
