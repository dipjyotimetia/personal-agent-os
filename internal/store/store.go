// Package store holds the PostgreSQL plumbing shared by every owning
// package: the DBTX transaction abstraction (contracts.md "DBTX shared
// transaction abstraction") and Goose migration entry points. It contains
// no business logic and no queries of its own beyond migration bookkeeping.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/dipjyotimetia/personal-agent-os/migrations"
)

// DBTX is satisfied by *pgx.Conn, pgx.Tx and *pgxpool.Pool. Owning
// packages accept a DBTX so that FlowGuard.ConsumeReleaseTx,
// BudgetLedger.ReserveTx, AuditAppender.AppendTx and similar join the
// caller's transaction instead of committing on their own.
type DBTX interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

var (
	_ DBTX = (*pgx.Conn)(nil)
	_ DBTX = pgx.Tx(nil)
	_ DBTX = (*pgxpool.Pool)(nil)
)

// OpenPool opens a connection pool for a runtime role DSN with
// search_path=pa (W0-04: pa-supervisor). The caller owns Close. Runtime
// roles never get DDL; the DSN comes from the environment only.
func OpenPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	if dsn == "" {
		return nil, ErrNoDSN
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("store: parse DSN: %w", err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = Schema
	cfg.MaxConns = 4
	return pgxpool.NewWithConfig(ctx, cfg)
}

const (
	// Schema is the application schema created by migrations/bootstrap/roles.sql.
	Schema = "pa"
	// MigratorRole owns every application object; migrations run as it.
	MigratorRole = "pa_migrator"
	// VersionTable is the Goose bookkeeping table (inside Schema).
	VersionTable = "goose_db_version"
)

// ErrNoDSN is returned when a DSN is empty.
var ErrNoDSN = errors.New("store: empty database DSN")

// openMigrator opens a database/sql handle whose every connection uses
// search_path=pa and SET ROLE pa_migrator, so objects are owned by the
// migration identity even when the login user is a member/administrator.
func openMigrator(dsn string) (*sql.DB, error) {
	if dsn == "" {
		return nil, ErrNoDSN
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("store: parse DSN: %w", err)
	}
	cfg.RuntimeParams["search_path"] = Schema
	db := stdlib.OpenDB(*cfg, stdlib.OptionAfterConnect(func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET ROLE "+MigratorRole)
		return err
	}))
	return db, nil
}

func newProvider(dsn string) (*goose.Provider, error) {
	db, err := openMigrator(dsn)
	if err != nil {
		return nil, err
	}
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	p, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS,
		goose.WithDisableGlobalRegistry(true),
		goose.WithTableName(VersionTable),
		goose.WithSessionLocker(locker),
	)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: goose provider: %w", err)
	}
	return p, nil
}

// Migrate applies every pending migration (up to latest). Re-running on an
// up-to-date database is a no-op.
func Migrate(ctx context.Context, dsn string) error {
	return withProvider(dsn, func(p *goose.Provider) error {
		_, err := p.Up(ctx)
		return err
	})
}

// MigrateTo applies pending migrations up to and including version.
func MigrateTo(ctx context.Context, dsn string, version int64) error {
	return withProvider(dsn, func(p *goose.Provider) error {
		_, err := p.UpTo(ctx, version)
		return err
	})
}

// MigrateDownTo is DEV ONLY: it rolls back to version using the guarded
// down migrations, which refuse to drop tables holding data. Never use it
// against a database with real data; recover by forward fix or fenced
// restore instead (migrations.md).
func MigrateDownTo(ctx context.Context, dsn string, version int64) error {
	return withProvider(dsn, func(p *goose.Provider) error {
		_, err := p.DownTo(ctx, version)
		return err
	})
}

// MigrationState is one row of migration status.
type MigrationState struct {
	Version int64
	Source  string
	Applied bool
}

// Status reports every known migration and whether it is applied.
func Status(ctx context.Context, dsn string) ([]MigrationState, error) {
	var out []MigrationState
	err := withProvider(dsn, func(p *goose.Provider) error {
		st, err := p.Status(ctx)
		if err != nil {
			return err
		}
		for _, s := range st {
			out = append(out, MigrationState{
				Version: s.Source.Version,
				Source:  s.Source.Path,
				Applied: s.State == goose.StateApplied,
			})
		}
		return nil
	})
	return out, err
}

func withProvider(dsn string, f func(*goose.Provider) error) (err error) {
	p, err := newProvider(dsn)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, p.Close()) }()
	return f(p)
}

// Bootstrap runs migrations/bootstrap/roles.sql using an administrator DSN
// (superuser or CREATEROLE database owner). It is idempotent. It is never
// called by runtime services.
func Bootstrap(ctx context.Context, adminDSN string) error {
	if adminDSN == "" {
		return ErrNoDSN
	}
	conn, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		return fmt.Errorf("store: connect admin: %w", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	// Simple protocol: the script holds several statements and DO blocks.
	if _, err := conn.PgConn().Exec(ctx, migrations.BootstrapRolesSQL).ReadAll(); err != nil {
		return fmt.Errorf("store: bootstrap roles: %w", err)
	}
	return nil
}

// Beginner starts a transaction; satisfied by *pgxpool.Pool and *pgx.Conn.
// Owning packages use it with InTx so they never import pgx directly.
type Beginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

var (
	_ Beginner = (*pgxpool.Pool)(nil)
	_ Beginner = (*pgx.Conn)(nil)
)

// InTx runs f in one transaction and commits only if f returns nil. It is
// the single commit point: f receives the transaction as a DBTX and must not
// commit itself (contracts.md "No nested commits"). No network I/O may be
// performed inside f.
func InTx(ctx context.Context, db Beginner, f func(tx DBTX) error) (err error) {
	if db == nil {
		return ErrNoDB
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
		}
	}()
	if err = f(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ErrNoDB is returned when no database handle is configured.
var ErrNoDB = errors.New("store: database not configured")

// IsNoRows reports whether err is the driver's "no rows" error.
func IsNoRows(err error) bool { return errors.Is(err, pgx.ErrNoRows) }

// SQLState returns the PostgreSQL SQLSTATE of err, or "".
func SQLState(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

// Pool is a handle that can both run statements and begin transactions
// (*pgxpool.Pool).
type Pool interface {
	Beginner
	DBTX
}

var _ Pool = (*pgxpool.Pool)(nil)
