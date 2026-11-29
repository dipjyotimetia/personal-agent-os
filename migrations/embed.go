// Package migrations embeds the application's Goose SQL migrations and the
// administrator bootstrap script (W0-01c; docs/architecture/migrations.md).
//
// Files NNNNN_mXX_*.sql are applied in version order by internal/store.Migrate
// as pa_migrator. bootstrap/roles.sql is not a migration: an administrator
// runs it once per database before the first migration (it creates roles
// and the pa schema, which needs CREATEROLE that pa_migrator must not hold).
package migrations

import "embed"

// FS holds the versioned Goose SQL migrations at its root.
//
//go:embed *.sql
var FS embed.FS

// BootstrapRolesSQL is the idempotent administrator bootstrap script.
//
//go:embed bootstrap/roles.sql
var BootstrapRolesSQL string
