package main

import (
	"strings"
	"testing"
)

const goodConfig = `{
 "journal": "/var/lib/pa-supervisor/journal.json",
 "state_dir": "/var/lib/pa-supervisor",
 "runsc": "/usr/local/bin/runsc",
 "platform": "systrap",
 "templates": {"base": {"rootfs": "/var/lib/pa-supervisor/templates/base/rootfs",
   "digest": "4fa4b1b5e1a6f2e9ad6e1a6b7f0c6f7a8e1d2c3b4a5968778695a4b3c2d1e0f1"}},
 "socket": "/run/pa-supervisor/supervisor.sock",
 "broker_uids": [1001], "operator_uids": [0],
 "max_ttl_seconds": 300, "max_lifetime_seconds": 1800, "reap_millis": 1000, "max_active": 4,
 "egress": {"ip_bin": "/usr/sbin/ip", "nft_bin": "/usr/sbin/nft", "sysctl_bin": "/usr/sbin/sysctl",
   "proxy_port": 3128, "allowed_ports": [80, 443]}
}`

func TestPA08_SupervisorConfigStrict(t *testing.T) {
	c, err := loadConfig(strings.NewReader(goodConfig))
	if err != nil {
		t.Fatalf("good config: %v", err)
	}
	if c.Templates["base"].Digest.Validate() != nil {
		t.Fatal("digest not decoded")
	}
	for name, mut := range map[string]func(string) string{
		"unknown key": func(s string) string {
			return strings.Replace(s, `"platform"`, `"docker_socket": "/var/run/docker.sock", "platform"`, 1)
		},
		"image override": func(s string) string { return strings.Replace(s, `"platform"`, `"image": "x", "platform"`, 1) },
		"relative path":  func(s string) string { return strings.Replace(s, `"/usr/local/bin/runsc"`, `"runsc"`, 1) },
		"bad platform":   func(s string) string { return strings.Replace(s, `"systrap"`, `"ptrace-host"`, 1) },
		"ttl too long": func(s string) string {
			return strings.Replace(s, `"max_ttl_seconds": 300`, `"max_ttl_seconds": 301`, 1)
		},
		"no brokers": func(s string) string { return strings.Replace(s, `[1001]`, `[]`, 1) },
		"zero digest": func(s string) string {
			return strings.Replace(s, `4fa4b1b5e1a6f2e9ad6e1a6b7f0c6f7a8e1d2c3b4a5968778695a4b3c2d1e0f1`, strings.Repeat("0", 64), 1)
		},
		"dsn in config": func(s string) string {
			return strings.Replace(s, `"platform"`, `"database_url": "postgres://x", "platform"`, 1)
		},
		"bad static host": func(s string) string {
			return strings.Replace(s, `"allowed_ports"`, `"static_hosts": {"a": ["not-an-ip"]}, "allowed_ports"`, 1)
		},
	} {
		if _, err := loadConfig(strings.NewReader(mut(goodConfig))); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
