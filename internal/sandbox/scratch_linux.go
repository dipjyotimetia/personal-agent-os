//go:build linux

package sandbox

import (
	"context"
	"errors"
	"os"
	"strconv"
	"syscall"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// TmpfsScratch mounts a dedicated host tmpfs of exactly DiskBytes per
// lease, so the workspace quota is enforced by the host kernel (ENOSPC)
// regardless of what the sandbox does. Mounted nosuid,nodev,noexec on the
// host (gVisor reads files through its gofer; the host never executes
// them). Requires CAP_SYS_ADMIN (root-owned supervisor).
type TmpfsScratch struct {
	DirScratch
}

// Create mounts the tmpfs and creates in/ and out/.
func (t TmpfsScratch) Create(_ context.Context, lease contracts.UUID, sizeBytes int64) (string, error) {
	if sizeBytes <= 0 || sizeBytes > MaxDiskBytes {
		return "", ErrInvalidQuota
	}
	p, err := t.dir(lease)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(t.Root, 0o700); err != nil {
		return "", err
	}
	if err := os.Mkdir(p, 0o700); err != nil {
		return "", err
	}
	opts := "size=" + strconv.FormatInt(sizeBytes, 10) + ",mode=0755,nr_inodes=65536"
	if err := syscall.Mount("tmpfs", p, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, opts); err != nil {
		_ = os.Remove(p)
		return "", err
	}
	if err := t.populate(p); err != nil {
		_ = syscall.Unmount(p, syscall.MNT_DETACH)
		_ = os.Remove(p)
		return "", err
	}
	return p, nil
}

// Destroy unmounts (lazily, if busy) and removes the mount point.
func (t TmpfsScratch) Destroy(_ context.Context, lease contracts.UUID) error {
	p, err := t.dir(lease)
	if err != nil {
		return err
	}
	if err := syscall.Unmount(p, syscall.MNT_DETACH); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOENT) {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
