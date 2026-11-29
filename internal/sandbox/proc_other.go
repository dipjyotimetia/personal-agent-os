//go:build !linux

package sandbox

import "os/exec"

// setParentDeath is a no-op off Linux: gVisor only runs on Linux, so the
// runsc runtime is never functional on other platforms.
func setParentDeath(*exec.Cmd) {}
