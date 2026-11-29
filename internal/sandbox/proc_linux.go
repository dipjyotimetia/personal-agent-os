//go:build linux

package sandbox

import (
	"os/exec"
	"syscall"
)

// setParentDeath makes the kernel SIGKILL the `runsc run` child when the
// supervisor thread that started it dies, which in turn tears down the
// attached sandbox (no orphaned sandbox survives a killed supervisor).
func setParentDeath(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
}
