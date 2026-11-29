//go:build linux

package sandbox

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"
)

type peerKey struct{}

// ServeUnix serves h on a Unix socket at path (mode 0660, directory must be
// root-owned and not world-accessible). Each connection is tagged with the
// kernel-reported peer UID (SO_PEERCRED); h.Peer is set to read it.
func ServeUnix(path string, h *RPC) (*http.Server, net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	h.Peer = func(r *http.Request) (uint32, bool) {
		uid, ok := r.Context().Value(peerKey{}).(uint32)
		return uid, ok
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			uc, ok := c.(*net.UnixConn)
			if !ok {
				return ctx
			}
			raw, err := uc.SyscallConn()
			if err != nil {
				return ctx
			}
			var cred *syscall.Ucred
			var cerr error
			if err := raw.Control(func(fd uintptr) {
				cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
			}); err != nil || cerr != nil || cred == nil {
				return ctx
			}
			return context.WithValue(ctx, peerKey{}, cred.Uid)
		},
	}
	go func() { _ = srv.Serve(ln) }()
	return srv, ln, nil
}
