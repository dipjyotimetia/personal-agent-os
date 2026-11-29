// Command pa-migrate is the DEV migration tool (W0-01c): it applies the
// administrator bootstrap (roles + schema) and/or the Goose migrations.
//
//	pa-migrate -bootstrap -admin-dsn "$PA_ADMIN_DATABASE_URL"
//	pa-migrate -dsn "$PA_MIGRATOR_DATABASE_URL" [-status]
//
// DSNs come only from flags/environment; never commit them.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/dipjyotimetia/personal-agent-os/internal/store"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "pa-migrate:", err)
		os.Exit(1)
	}
}

func run() error {
	bootstrap := flag.Bool("bootstrap", false, "run migrations/bootstrap/roles.sql with -admin-dsn first")
	adminDSN := flag.String("admin-dsn", os.Getenv("PA_ADMIN_DATABASE_URL"), "administrator DSN (bootstrap only)")
	dsn := flag.String("dsn", os.Getenv("PA_MIGRATOR_DATABASE_URL"), "DSN of a login member of pa_migrator")
	status := flag.Bool("status", false, "print migration status instead of migrating")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	if *bootstrap {
		if err := store.Bootstrap(ctx, *adminDSN); err != nil {
			return err
		}
	}
	if !*status {
		if err := store.Migrate(ctx, *dsn); err != nil {
			return err
		}
	}
	st, err := store.Status(ctx, *dsn)
	if err != nil {
		return err
	}
	for _, s := range st {
		fmt.Printf("%05d applied=%t %s\n", s.Version, s.Applied, s.Source)
	}
	return nil
}
