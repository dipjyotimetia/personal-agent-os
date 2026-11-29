package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Per-instance cgroup layout (cgroup v2):
//
//	<root>/pa-sandbox/<instance>/          supervisor-owned parent: the quota
//	                                       limits live here and its counters
//	                                       outlive the sandbox
//	<root>/pa-sandbox/<instance>/sandbox/  runsc leaf (cgroupsPath)
//
// runsc removes its leaf when the sandbox dies, which previously destroyed
// the evidence of why it died (e.g. a fork bomb killing the sentry within
// milliseconds). The parent's hierarchical counters (pids.events, pids.peak,
// memory.events, memory.peak, cpu.stat) persist until the supervisor reads
// them at teardown and removes the parent.
const cgroupLeaf = "sandbox"

// evidenceFiles are recorded at teardown, in this order.
var evidenceFiles = []string{"pids.max", "pids.peak", "pids.events", "memory.max", "memory.peak", "memory.events", "cpu.max", "cpu.stat"}

func (r *RunscRuntime) cgroupDir(instance string) string {
	return filepath.Join(r.cfg.CgroupRoot, strings.TrimPrefix(cgroupParent, "/"), instance)
}

func writeCg(dir, file, v string) error {
	return os.WriteFile(filepath.Join(dir, file), []byte(v), 0o644)
}

// prepareCgroup creates the parent cgroup with the quota limits and
// delegates the controllers to the runsc leaf.
func (r *RunscRuntime) prepareCgroup(instance string, q Quota) error {
	base := filepath.Join(r.cfg.CgroupRoot, strings.TrimPrefix(cgroupParent, "/"))
	if err := os.MkdirAll(base, 0o755); err != nil {
		return err
	}
	if err := writeCg(base, "cgroup.subtree_control", "+cpu +memory +pids"); err != nil {
		return err
	}
	dir := r.cgroupDir(instance)
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	steps := [][2]string{
		{"pids.max", strconv.FormatInt(q.PIDs, 10)},
		{"memory.max", strconv.FormatInt(q.MemoryBytes, 10)},
		{"memory.swap.max", "0"},
		{"cpu.max", strconv.FormatInt(q.CPUMillis*cpuPeriod/1000, 10) + " " + strconv.Itoa(cpuPeriod)},
		{"cgroup.subtree_control", "+cpu +memory +pids"},
	}
	for _, s := range steps {
		if err := writeCg(dir, s[0], s[1]); err != nil {
			r.removeCgroup(instance)
			return err
		}
	}
	return nil
}

// Evidence returns the parent cgroup counters of instance (empty if the
// cgroup does not exist). Values are kernel text with newlines replaced.
func (r *RunscRuntime) Evidence(instance string) map[string]string {
	if !validInstance(instance) || r.cfg.CgroupRoot == "" {
		return nil
	}
	out := map[string]string{}
	for _, f := range evidenceFiles {
		b, err := os.ReadFile(filepath.Join(r.cgroupDir(instance), f))
		if err == nil {
			out[f] = strings.Join(strings.Fields(strings.ReplaceAll(string(b), "\n", ",")), " ")
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// removeCgroup removes the (empty) leaf and parent cgroups.
func (r *RunscRuntime) removeCgroup(instance string) {
	dir := r.cgroupDir(instance)
	_ = os.Remove(filepath.Join(dir, cgroupLeaf))
	_ = os.Remove(dir)
}

// EvidenceCounter extracts "key N" from a recorded evidence value such as
// "max 3" or "low 0, high 0, max 4, oom 1, oom_kill 1". Missing => -1.
func EvidenceCounter(ev map[string]string, file, key string) int64 {
	v, ok := ev[file]
	if !ok {
		return -1
	}
	for _, part := range strings.Split(v, ",") {
		f := strings.Fields(part)
		if len(f) == 2 && f[0] == key {
			n, err := strconv.ParseInt(f[1], 10, 64)
			if err == nil {
				return n
			}
		}
	}
	return -1
}

// EvidenceValue parses a single-number evidence value (e.g. pids.peak).
func EvidenceValue(ev map[string]string, file string) (int64, error) {
	v, ok := ev[file]
	if !ok {
		return 0, errors.New("sandbox: evidence missing")
	}
	return strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(v, ",")), 10, 64)
}

// deathReason classifies why a sandbox died from its recorded evidence.
func deathReason(ev map[string]string) string {
	switch {
	case EvidenceCounter(ev, "pids.events", "max") > 0:
		return "instance_died_pids_limit"
	case EvidenceCounter(ev, "memory.events", "oom_kill") > 0:
		return "instance_died_oom"
	default:
		return "instance_died"
	}
}
