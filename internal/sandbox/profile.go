// Package sandbox is the PA-08 sandbox supervisor (W0-04): fixed,
// root-owned sandbox templates run under gVisor runsc, durable fenced
// leases with a local hard TTL independent of the database, workspace
// import/export through refs only, and per-profile network enforcement.
//
// There is deliberately no API for caller-supplied images, commands at
// sandbox creation, host mounts, ports, privileges or network modes: the
// only inputs are a fixed profile ID, the run, a quota that can only narrow
// the profile's quota, a TTL bounded by the configured maximum and the
// caller's fence. Exec runs argv inside an existing offline/public sandbox
// with the profile's non-root identity, scratch cwd and quotas; it is not a
// host shell. The Docker socket is never used.
package sandbox

import (
	"errors"
	"regexp"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// Domain is the PA-08 execution domain (ADR-003).
type Domain string

const (
	DomainResearch Domain = "research" // controlled public retrieval
	DomainCode     Domain = "code"     // disposable offline code
	DomainAuth     Domain = "auth"     // optional authenticated browser (G4, not enabled)
)

// AllDomains lists every valid Domain.
func AllDomains() []Domain { return []Domain{DomainResearch, DomainCode, DomainAuth} }

// Valid reports whether d is a known domain.
func (d Domain) Valid() bool { return d == DomainResearch || d == DomainCode || d == DomainAuth }

// NetworkMode is the fixed network policy of a profile. It is a property of
// the profile, never of a request, and cannot change during a lease
// ("private code offline from lease creation").
type NetworkMode string

const (
	// NetworkNone: gVisor --network=none, loopback only. No route, no DNS.
	NetworkNone NetworkMode = "none"
	// NetworkEgressGetHead: a dedicated network namespace whose only
	// reachable endpoint is the egress proxy (GET/HEAD to public unicast).
	NetworkEgressGetHead NetworkMode = "egress_get_head"
)

// Valid reports whether m is a known network mode.
func (m NetworkMode) Valid() bool { return m == NetworkNone || m == NetworkEgressGetHead }

// Hard upper bounds for any quota (contracts.md proposed defaults where
// given: file 50 MiB, expanded 200 MiB). A profile quota must not exceed them.
const (
	MaxCPUMillis   = 4000
	MaxMemoryBytes = 2 << 30
	MaxPIDs        = 512
	MaxDiskBytes   = 200 << 20 // expanded workspace cap
	MaxOutputBytes = 8 << 20
	MaxWallSeconds = 15 * 60
	MaxFileBytes   = 50 << 20 // single imported/exported file cap
)

// Quota is the resource envelope of a lease. Every field is required and
// positive; a request quota must be Within the profile quota.
type Quota struct {
	CPUMillis   int64 `json:"cpu_millis"`   // cgroup CPU bandwidth, millicores
	MemoryBytes int64 `json:"memory_bytes"` // cgroup memory.max (swap equal: no swap headroom)
	PIDs        int64 `json:"pids"`         // cgroup pids.max
	DiskBytes   int64 `json:"disk_bytes"`   // scratch workspace size (host tmpfs size=)
	OutputBytes int64 `json:"output_bytes"` // per-exec stdout+stderr cap
	WallSeconds int64 `json:"wall_seconds"` // per-exec wall timeout cap
}

// ErrInvalidQuota is returned for a missing, non-positive or oversize quota.
var ErrInvalidQuota = errors.New("sandbox: invalid quota")

// Validate rejects non-positive values and values above the hard bounds.
func (q Quota) Validate() error {
	in := func(v, max int64) bool { return v > 0 && v <= max }
	if !in(q.CPUMillis, MaxCPUMillis) || !in(q.MemoryBytes, MaxMemoryBytes) || !in(q.PIDs, MaxPIDs) ||
		!in(q.DiskBytes, MaxDiskBytes) || !in(q.OutputBytes, MaxOutputBytes) || !in(q.WallSeconds, MaxWallSeconds) {
		return ErrInvalidQuota
	}
	return nil
}

// Within reports whether q is valid and does not exceed max in any field
// (a request can only narrow the profile quota).
func (q Quota) Within(max Quota) bool {
	return q.Validate() == nil && max.Validate() == nil &&
		q.CPUMillis <= max.CPUMillis && q.MemoryBytes <= max.MemoryBytes && q.PIDs <= max.PIDs &&
		q.DiskBytes <= max.DiskBytes && q.OutputBytes <= max.OutputBytes && q.WallSeconds <= max.WallSeconds
}

// Profile is one fixed, root-owned sandbox template (sandbox_profiles row).
type Profile struct {
	ID             string           `json:"id"`
	Revision       int64            `json:"revision"`
	Domain         Domain           `json:"domain"`
	Network        NetworkMode      `json:"network_policy_ref"`
	Template       string           `json:"template"` // template directory name under the supervisor template root
	TemplateDigest contracts.Digest `json:"template_digest"`
	Quota          Quota            `json:"quota"`
	ExecAllowed    bool             `json:"exec_allowed"`
	Enabled        bool             `json:"enabled"`
}

var identRe = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,62}$`)

// ErrInvalidProfile is returned for a malformed or unsafe profile.
var ErrInvalidProfile = errors.New("sandbox: invalid profile")

// Validate checks the profile shape and the PA-08 safety rules that can be
// decided statically: the auth domain is never enabled in this slice (G4),
// code profiles are always offline, and research never runs without the
// egress policy.
func (p Profile) Validate() error {
	if !identRe.MatchString(p.ID) || !identRe.MatchString(p.Template) || p.Revision < 1 || !p.Domain.Valid() ||
		!p.Network.Valid() || p.TemplateDigest.Validate() != nil || p.Quota.Validate() != nil {
		return ErrInvalidProfile
	}
	switch p.Domain {
	case DomainAuth:
		if p.Enabled {
			return ErrInvalidProfile
		}
	case DomainCode:
		if p.Network != NetworkNone {
			return ErrInvalidProfile
		}
	}
	return nil
}

// Fixed profile IDs (pa_ident form).
const (
	ProfileOfflineCode    = "offline_code"
	ProfilePublicResearch = "public_research"
	ProfileOfflineRender  = "offline_render"
)

// DefaultQuota is the initial, measured-in-dev-VM quota of the fixed
// profiles (W0-04 evidence); tune only with new measurements.
var DefaultQuota = Quota{
	CPUMillis:   1000,
	MemoryBytes: 512 << 20,
	PIDs:        128,
	DiskBytes:   200 << 20,
	OutputBytes: 1 << 20,
	WallSeconds: 120,
}

// FixedProfiles returns the three fixed templates. templates maps template
// name -> expected root-owned template digest; a profile whose template has
// no pinned digest is not returned (fail closed).
func FixedProfiles(templates map[string]contracts.Digest) []Profile {
	defs := []Profile{
		{ID: ProfileOfflineCode, Revision: 1, Domain: DomainCode, Network: NetworkNone, Template: "base",
			Quota: DefaultQuota, ExecAllowed: true, Enabled: true},
		{ID: ProfilePublicResearch, Revision: 1, Domain: DomainResearch, Network: NetworkEgressGetHead,
			Template: "base", Quota: DefaultQuota, ExecAllowed: true, Enabled: true},
		{ID: ProfileOfflineRender, Revision: 1, Domain: DomainResearch, Network: NetworkNone, Template: "base",
			Quota: DefaultQuota, ExecAllowed: true, Enabled: true},
	}
	var out []Profile
	for _, p := range defs {
		d, ok := templates[p.Template]
		if !ok {
			continue
		}
		p.TemplateDigest = d
		out = append(out, p)
	}
	return out
}

// Timing defaults (contracts.md: code/research TTL 5m, heartbeat 30s).
const (
	DefaultTTL         = 5 * time.Minute
	DefaultHeartbeat   = 30 * time.Second
	DefaultMaxLifetime = 30 * time.Minute // bounded wall deadline per lease
)
