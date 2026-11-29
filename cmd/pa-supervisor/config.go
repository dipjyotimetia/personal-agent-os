package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/sandbox"
)

// Config is the strict supervisor configuration file. It contains paths,
// pins and limits only; no secret and no DSN.
type Config struct {
	Journal            string                         `json:"journal"`
	StateDir           string                         `json:"state_dir"`
	Runsc              string                         `json:"runsc"`
	Platform           string                         `json:"platform"`
	Templates          map[string]sandbox.TemplatePin `json:"templates"`
	Socket             string                         `json:"socket"`
	BrokerUIDs         []uint32                       `json:"broker_uids"`
	OperatorUIDs       []uint32                       `json:"operator_uids"`
	MaxTTLSeconds      int64                          `json:"max_ttl_seconds"`
	MaxLifetimeSeconds int64                          `json:"max_lifetime_seconds"`
	ReapMillis         int64                          `json:"reap_millis"`
	MaxActive          int                            `json:"max_active"`
	Egress             EgressConfig                   `json:"egress"`
}

// EgressConfig configures the public-research egress path.
type EgressConfig struct {
	IPBin     string   `json:"ip_bin"`
	NftBin    string   `json:"nft_bin"`
	SysctlBin string   `json:"sysctl_bin"`
	ProxyPort uint16   `json:"proxy_port"`
	Ports     []uint16 `json:"allowed_ports"`
	// StaticHosts, when non-empty, replaces DNS with a fixed name->address
	// table (synthetic test environments without DNS). Every address is
	// still subject to the public-unicast check.
	StaticHosts map[string][]string `json:"static_hosts,omitempty"`
}

var errConfig = errors.New("pa-supervisor: invalid config")

// Validate rejects relative paths, unsafe limits and malformed pins.
func (c Config) Validate() error {
	for _, p := range []string{c.Journal, c.StateDir, c.Runsc, c.Socket, c.Egress.IPBin, c.Egress.NftBin, c.Egress.SysctlBin} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return errConfig
		}
	}
	if c.Platform != "systrap" && c.Platform != "kvm" {
		return errConfig
	}
	if len(c.Templates) == 0 {
		return errConfig
	}
	for _, pin := range c.Templates {
		if !filepath.IsAbs(pin.RootFS) || pin.Digest.Validate() != nil {
			return errConfig
		}
	}
	if len(c.BrokerUIDs) == 0 || c.MaxTTLSeconds < 1 || c.MaxTTLSeconds > int64(sandbox.DefaultTTL/time.Second) ||
		c.MaxLifetimeSeconds < c.MaxTTLSeconds || c.MaxLifetimeSeconds > 6*3600 ||
		c.ReapMillis < 50 || c.ReapMillis > 5000 || c.MaxActive < 1 || c.MaxActive > 16 {
		return errConfig
	}
	if len(c.Egress.Ports) == 0 {
		return errConfig
	}
	for _, p := range c.Egress.Ports {
		if p == 0 {
			return errConfig
		}
	}
	for _, addrs := range c.Egress.StaticHosts {
		if len(addrs) == 0 {
			return errConfig
		}
		for _, a := range addrs {
			if _, err := netip.ParseAddr(a); err != nil {
				return errConfig
			}
		}
	}
	return nil
}

func loadConfig(r io.Reader) (Config, error) {
	var c Config
	if err := contracts.DecodeStrict(r, &c); err != nil {
		return Config{}, err
	}
	return c, nil
}

// staticResolver answers only configured names.
type staticResolver map[string][]netip.Addr

func (s staticResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := s[host]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (c Config) resolver() interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
} {
	if len(c.Egress.StaticHosts) == 0 {
		return net.DefaultResolver
	}
	s := staticResolver{}
	for h, as := range c.Egress.StaticHosts {
		for _, a := range as {
			s[h] = append(s[h], netip.MustParseAddr(a))
		}
	}
	return s
}
