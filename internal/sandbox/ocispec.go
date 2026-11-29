package sandbox

import (
	"errors"
	"strconv"
)

// Minimal OCI runtime-spec subset (v1.0) used to drive runsc. Only the
// fields below are ever emitted; the supervisor never forwards caller
// input into a spec except argv/cwd of an exec process.
type ociSpec struct {
	Version     string            `json:"ociVersion"`
	Process     ociProcess        `json:"process"`
	Root        ociRoot           `json:"root"`
	Hostname    string            `json:"hostname"`
	Mounts      []ociMount        `json:"mounts"`
	Annotations map[string]string `json:"annotations"`
	Linux       ociLinux          `json:"linux"`
}

type ociProcess struct {
	User            ociUser   `json:"user"`
	Args            []string  `json:"args"`
	Env             []string  `json:"env"`
	Cwd             string    `json:"cwd"`
	Capabilities    ociCaps   `json:"capabilities"`
	Rlimits         []ociRlim `json:"rlimits"`
	NoNewPrivileges bool      `json:"noNewPrivileges"`
}

type ociUser struct {
	UID uint32 `json:"uid"`
	GID uint32 `json:"gid"`
}

// ociCaps: every set empty (non-nil so the JSON says [] explicitly).
type ociCaps struct {
	Bounding    []string `json:"bounding"`
	Effective   []string `json:"effective"`
	Inheritable []string `json:"inheritable"`
	Permitted   []string `json:"permitted"`
	Ambient     []string `json:"ambient"`
}

type ociRlim struct {
	Type string `json:"type"`
	Hard uint64 `json:"hard"`
	Soft uint64 `json:"soft"`
}

type ociRoot struct {
	Path     string `json:"path"`
	Readonly bool   `json:"readonly"`
}

type ociMount struct {
	Destination string   `json:"destination"`
	Type        string   `json:"type"`
	Source      string   `json:"source"`
	Options     []string `json:"options,omitempty"`
}

type ociLinux struct {
	CgroupsPath string       `json:"cgroupsPath"`
	Resources   ociResources `json:"resources"`
	Namespaces  []ociNS      `json:"namespaces"`
}

type ociResources struct {
	Memory ociMemory `json:"memory"`
	CPU    ociCPU    `json:"cpu"`
	Pids   ociPids   `json:"pids"`
}

type ociMemory struct {
	Limit int64 `json:"limit"`
	Swap  int64 `json:"swap"` // memory+swap; equal to Limit => no swap headroom
}

type ociCPU struct {
	Quota  int64  `json:"quota"`
	Period uint64 `json:"period"`
}

type ociPids struct {
	Limit int64 `json:"limit"`
}

type ociNS struct {
	Type string `json:"type"`
	Path string `json:"path,omitempty"`
}

// Fixed sandbox identity and environment.
const (
	SandboxUID   = 65534
	SandboxGID   = 65534
	cgroupParent = "/pa-sandbox"
	cpuPeriod    = 100000
	tmpBytes     = 64 << 20
)

var sandboxEnv = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + WorkDir, "LANG=C.UTF-8"}

// idleArgv is the fixed init process of every template: the sandbox idles
// until Exec. It is part of the template (coreutils), not caller input.
var idleArgv = []string{"/bin/sleep", "infinity"}

func emptyCaps() ociCaps {
	return ociCaps{Bounding: []string{}, Effective: []string{}, Inheritable: []string{}, Permitted: []string{}, Ambient: []string{}}
}

func rlimits(q Quota) []ociRlim {
	fsize := uint64(q.DiskBytes)
	return []ociRlim{
		{Type: "RLIMIT_NOFILE", Hard: 1024, Soft: 1024},
		{Type: "RLIMIT_CORE", Hard: 0, Soft: 0},
		{Type: "RLIMIT_FSIZE", Hard: fsize, Soft: fsize},
		{Type: "RLIMIT_NPROC", Hard: uint64(q.PIDs), Soft: uint64(q.PIDs)},
	}
}

var errSpec = errors.New("sandbox: cannot build spec")

// buildSpec derives the complete OCI spec of an instance from the fixed
// profile, the narrowed quota and supervisor-owned paths. Root is read-only,
// the process is non-root with no capabilities and no-new-privileges, the
// only writable locations are a size-capped /tmp and the per-lease /work
// scratch, and the network namespace is either fresh (none) or the
// per-lease egress namespace.
func buildSpec(spec InstanceSpec, rootfs string) (ociSpec, error) {
	if spec.Quota.Validate() != nil || spec.Scratch == "" || rootfs == "" || spec.Instance == "" {
		return ociSpec{}, errSpec
	}
	if (spec.Profile.Network == NetworkEgressGetHead) != (spec.Net != nil) {
		return ociSpec{}, errSpec
	}
	q := spec.Quota
	tmp := min(int64(tmpBytes), q.DiskBytes)
	netns := ociNS{Type: "network"}
	if spec.Net != nil {
		netns.Path = spec.Net.NetNSPath
	}
	return ociSpec{
		Version: "1.0.2",
		Process: ociProcess{
			User: ociUser{UID: SandboxUID, GID: SandboxGID}, Args: idleArgv, Env: sandboxEnv, Cwd: "/",
			Capabilities: emptyCaps(), Rlimits: rlimits(q), NoNewPrivileges: true,
		},
		Root:     ociRoot{Path: rootfs, Readonly: true},
		Hostname: "sandbox",
		Mounts: []ociMount{
			{Destination: "/proc", Type: "proc", Source: "proc"},
			{Destination: "/tmp", Type: "tmpfs", Source: "tmpfs",
				Options: []string{"nosuid", "nodev", "mode=1777", "size=" + strconv.FormatInt(tmp, 10)}},
			{Destination: WorkDir, Type: "bind", Source: spec.Scratch, Options: []string{"rbind", "rw", "nosuid", "nodev"}},
		},
		Annotations: map[string]string{"dev.pa.managed": "true", "dev.pa.profile": spec.Profile.ID,
			"dev.pa.template_digest": spec.Profile.TemplateDigest.String()},
		Linux: ociLinux{
			CgroupsPath: cgroupParent + "/" + spec.Instance + "/" + cgroupLeaf,
			Resources: ociResources{
				Memory: ociMemory{Limit: q.MemoryBytes, Swap: q.MemoryBytes},
				CPU:    ociCPU{Quota: q.CPUMillis * cpuPeriod / 1000, Period: cpuPeriod},
				Pids:   ociPids{Limit: q.PIDs},
			},
			Namespaces: []ociNS{{Type: "pid"}, {Type: "ipc"}, {Type: "uts"}, {Type: "mount"}, netns},
		},
	}, nil
}

// execProcess is the OCI process of an Exec: same fixed identity and
// limits, caller argv and a cwd inside /work.
func execProcess(q Quota, req ExecRequest) ociProcess {
	return ociProcess{
		User: ociUser{UID: SandboxUID, GID: SandboxGID}, Args: req.Argv, Env: sandboxEnv, Cwd: req.Cwd,
		Capabilities: emptyCaps(), Rlimits: rlimits(q), NoNewPrivileges: true,
	}
}

// runscGlobalArgs returns the fixed runsc global flags for a profile.
func runscGlobalArgs(stateRoot, platform string, p Profile) []string {
	network := "none"
	if p.Network == NetworkEgressGetHead {
		network = "sandbox"
	}
	return []string{"--root=" + stateRoot, "--platform=" + platform, "--network=" + network}
}
