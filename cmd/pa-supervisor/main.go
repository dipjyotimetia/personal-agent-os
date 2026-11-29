// Command pa-supervisor is the PA-08 root-owned sandbox supervisor (W0-04).
//
//	PA_SUPERVISOR_DATABASE_URL=... pa-supervisor -config /etc/pa/supervisor.json
//
// It runs fixed gVisor templates only, serves the narrow broker RPC on a
// protected Unix socket (peer-credential authenticated, no TCP listener),
// keeps the local lease journal (hard TTL independent of the DB) and runs
// the public-research egress proxy inside per-lease network namespaces.
// The database DSN is read from the environment only, never from the
// config file, and is never passed to runsc or sandboxes.
//
// Linux only (gVisor). The config is strict JSON (unknown keys rejected).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "pa-supervisor:", err)
		os.Exit(1)
	}
}

var errUsage = errors.New("usage: pa-supervisor -config <file>")

func run() error {
	cfgPath := flag.String("config", "", "strict JSON supervisor config")
	initJournal := flag.Bool("init-journal", false, "create a new journal (first install only)")
	flag.Parse()
	if *cfgPath == "" {
		return errUsage
	}
	f, err := os.Open(*cfgPath)
	if err != nil {
		return err
	}
	cfg, err := loadConfig(f)
	_ = f.Close()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx, cfg, *initJournal, os.Getenv("PA_SUPERVISOR_DATABASE_URL"))
}
