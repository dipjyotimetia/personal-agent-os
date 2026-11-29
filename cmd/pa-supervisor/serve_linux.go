//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/sandbox"
	"github.com/dipjyotimetia/personal-agent-os/internal/sandbox/egress"
	"github.com/dipjyotimetia/personal-agent-os/internal/store"
)

func serve(ctx context.Context, cfg Config, initJournal bool, dsn string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("pa-supervisor must run as root (fixed templates, namespaces, cgroups)")
	}
	pool, err := store.OpenPool(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()

	rt, err := sandbox.NewRunsc(sandbox.RunscConfig{
		Binary: cfg.Runsc, StateRoot: filepath.Join(cfg.StateDir, "runsc"), BundleRoot: filepath.Join(cfg.StateDir, "bundles"),
		Platform: cfg.Platform, Templates: cfg.Templates,
	})
	if err != nil {
		return err
	}
	ports := map[uint16]bool{}
	for _, p := range cfg.Egress.Ports {
		ports[p] = true
	}
	px, err := egress.New(egress.Config{Resolver: cfg.resolver(), AllowedPorts: ports, Log: func(d egress.Decision) {
		fmt.Fprintf(os.Stderr, "egress method=%s pinned=%s reason=%s status=%d\n", d.Method, d.Pinned, d.Reason, d.Status)
	}})
	if err != nil {
		return err
	}
	nm, err := sandbox.NewNetns(ctx, sandbox.NetnsConfig{IPBin: cfg.Egress.IPBin, NftBin: cfg.Egress.NftBin,
		SysctlBin: cfg.Egress.SysctlBin, ProxyPort: cfg.Egress.ProxyPort, Proxy: px})
	if err != nil {
		return err
	}
	pins := map[string]contracts.Digest{}
	for name, p := range cfg.Templates {
		pins[name] = p.Digest
	}
	sup, err := sandbox.New(sandbox.Config{
		MaxTTL: time.Duration(cfg.MaxTTLSeconds) * time.Second, MaxLifetime: time.Duration(cfg.MaxLifetimeSeconds) * time.Second,
		ReapInterval: time.Duration(cfg.ReapMillis) * time.Millisecond, MaxActive: cfg.MaxActive,
	}, sandbox.Deps{
		Journal: sandbox.NewJournal(cfg.Journal), Fence: sandbox.PGFenceReader{DB: pool}, Store: sandbox.PGStore{DB: pool},
		Runtime: rt, Scratch: sandbox.TmpfsScratch{DirScratch: sandbox.DirScratch{Root: filepath.Join(cfg.StateDir, "scratch"),
			UID: sandbox.SandboxUID, GID: sandbox.SandboxGID}},
		Network: nm, Profiles: sandbox.FixedProfiles(pins), InitJournal: initJournal,
		Log: func(event, id, reason string) {
			fmt.Fprintf(os.Stderr, "lease=%s event=%s reason=%s\n", id, event, reason)
		},
	})
	if err != nil {
		return err
	}
	if err := sup.Start(ctx); err != nil {
		return err
	}
	defer sup.Close()
	h := &sandbox.RPC{Sup: sup, BrokerUIDs: set(cfg.BrokerUIDs), OperatorUIDs: set(cfg.OperatorUIDs)}
	srv, _, err := sandbox.ServeUnix(cfg.Socket, h)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "pa-supervisor ready socket=%s\n", cfg.Socket)
	<-ctx.Done()
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(sctx)
}

func set(uids []uint32) map[uint32]bool {
	m := map[uint32]bool{}
	for _, u := range uids {
		m[u] = true
	}
	return m
}
