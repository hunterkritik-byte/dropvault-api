package database

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

func Open(ctx context.Context, databaseURL string) (*sql.DB, error) {
	db, err := sql.Open("pgx", databaseURL)
	if err != nil { return nil, fmt.Errorf("open PostgreSQL: %w", err) }
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil { db.Close(); return nil, fmt.Errorf("connect PostgreSQL: %w", err) }
	if err := Migrate(ctx, db); err != nil { db.Close(); return nil, err }
	return db, nil
}

func Migrate(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`); err != nil { return fmt.Errorf("create migration table: %w", err) }
	entries, err := fs.Glob(migrationFiles, "migrations/*.sql")
	if err != nil { return err }
	sort.Strings(entries)
	for _, name := range entries {
		var exists bool
		if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE name=$1)", name).Scan(&exists); err != nil { return err }
		if exists { continue }
		body, err := migrationFiles.ReadFile(name)
		if err != nil { return err }
		tx, err := db.BeginTx(ctx, nil)
		if err != nil { return err }
		for _, statement := range strings.Split(string(body), ";") {
			if strings.TrimSpace(statement) == "" { continue }
			if _, err = tx.ExecContext(ctx, statement); err != nil { break }
		}
		if err == nil { _, err = tx.ExecContext(ctx, "INSERT INTO schema_migrations(name) VALUES($1)", name) }
		if err != nil { _ = tx.Rollback(); return fmt.Errorf("apply %s: %w", name, err) }
		if err := tx.Commit(); err != nil { return err }
	}
	return nil
}
