//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// NetnsConfig configures egress-profile network namespaces.
type NetnsConfig struct {
	IPBin, NftBin, SysctlBin string       // absolute paths of ip, nft, sysctl
	ProxyPort                uint16       // default 3128
	Base                     netip.Prefix // /24 pool of /30 links, default 10.231.0.0/24
	Proxy                    http.Handler // the egress policy handler (egress.Proxy)
	// Serve serves h on ln and returns a stop function; default http.Server.
	// Tests substitute it to simulate a proxy outage.
	Serve func(ln net.Listener, h http.Handler) (stop func())
}

// NetnsManager gives each egress lease its own network namespace connected
// by a veth /30 to the host, with no default route, IPv6 disabled and a
// host nftables policy (table inet pa_sandbox) that admits from the veth
// only TCP to that lease's own proxy listener; everything else from or to
// a sandbox veth (other host ports, DNS, forwarding to LAN/core/metadata,
// host-initiated connections, IPv6) is dropped and counted.
type NetnsManager struct {
	cfg   NetnsConfig
	mu    sync.Mutex
	slots map[int]contracts.UUID
	att   map[contracts.UUID]*attachment
}

type attachment struct {
	slot           int
	ns, host, peer string
	hostIP         netip.Addr
	stop           func()
}

// NftTable is the nftables table owned by the supervisor.
const NftTable = "pa_sandbox"

// nftRuleset is the fixed host policy; per-lease elements are added to
// proxy_ep only.
const nftRuleset = `table inet pa_sandbox {
	set proxy_ep { type ifname . ipv4_addr . inet_service; }
	chain input {
		type filter hook input priority -10; policy accept;
		iifname "pah*" ct state established,related accept
		iifname "pah*" meta nfproto ipv4 meta l4proto tcp iifname . ip daddr . tcp dport @proxy_ep ct state new accept
		iifname "pah*" counter drop
	}
	chain forward {
		type filter hook forward priority -10; policy accept;
		iifname "pah*" counter drop
		oifname "pah*" counter drop
	}
	chain output {
		type filter hook output priority -10; policy accept;
		oifname "pah*" ct state established,related accept
		oifname "pah*" counter drop
	}
}
`

// NewNetns validates config, removes stale managed namespaces/links and
// installs the fixed nftables policy.
func NewNetns(ctx context.Context, cfg NetnsConfig) (*NetnsManager, error) {
	if cfg.IPBin == "" || cfg.NftBin == "" || cfg.SysctlBin == "" || cfg.Proxy == nil {
		return nil, ErrConfig
	}
	if cfg.ProxyPort == 0 {
		cfg.ProxyPort = 3128
	}
	if !cfg.Base.IsValid() {
		cfg.Base = netip.MustParsePrefix("10.231.0.0/24")
	}
	if cfg.Base.Bits() != 24 || !cfg.Base.Addr().Is4() {
		return nil, ErrConfig
	}
	if cfg.Serve == nil {
		cfg.Serve = func(ln net.Listener, h http.Handler) func() {
			srv := &http.Server{Handler: h, MaxHeaderBytes: 32 << 10}
			go func() { _ = srv.Serve(ln) }()
			return func() { _ = srv.Close() }
		}
	}
	m := &NetnsManager{cfg: cfg, slots: map[int]contracts.UUID{}, att: map[contracts.UUID]*attachment{}}
	m.cleanupStale(ctx)
	_ = m.run(ctx, cfg.NftBin, "delete", "table", "inet", NftTable)
	cmd := exec.CommandContext(ctx, cfg.NftBin, "-f", "-")
	cmd.Stdin = strings.NewReader(nftRuleset)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("sandbox: install nftables policy: %v: %s", err, out)
	}
	return m, nil
}

func (m *NetnsManager) run(ctx context.Context, bin string, args ...string) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("sandbox: %s %s: %v: %s", bin, strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return nil
}

func (m *NetnsManager) cleanupStale(ctx context.Context) {
	out, err := exec.CommandContext(ctx, m.cfg.IPBin, "netns", "list").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			f := strings.Fields(line)
			if len(f) > 0 && strings.HasPrefix(f[0], "pa-") {
				_ = m.run(ctx, m.cfg.IPBin, "netns", "del", f[0])
			}
		}
	}
	out, err = exec.CommandContext(ctx, m.cfg.IPBin, "-o", "link", "show").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			f := strings.Fields(line)
			if len(f) > 1 {
				name := strings.SplitN(strings.TrimSuffix(f[1], ":"), "@", 2)[0]
				if strings.HasPrefix(name, "pah") {
					_ = m.run(ctx, m.cfg.IPBin, "link", "del", name)
				}
			}
		}
	}
}

func suffix(id contracts.UUID) string {
	s := strings.ReplaceAll(id.String(), "-", "")
	return s[len(s)-8:] // random bits of v4/v7
}

// Attach creates the lease namespace, veth link, firewall element and the
// lease's proxy listener.
func (m *NetnsManager) Attach(ctx context.Context, lease contracts.UUID) (NetAttachment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, dup := m.att[lease]; dup {
		return NetAttachment{}, ErrConfig
	}
	slot := -1
	for i := 0; i < 64; i++ {
		if _, used := m.slots[i]; !used {
			slot = i
			break
		}
	}
	if slot < 0 {
		return NetAttachment{}, errCapacity
	}
	sfx := suffix(lease)
	a := &attachment{slot: slot, ns: "pa-" + sfx, host: "pah" + sfx, peer: "pas" + sfx}
	b := m.cfg.Base.Addr().As4()
	b[3] = byte(slot*4 + 1)
	a.hostIP = netip.AddrFrom4(b)
	b[3] = byte(slot*4 + 2)
	peerIP := netip.AddrFrom4(b)
	ip := m.cfg.IPBin
	port := strconv.Itoa(int(m.cfg.ProxyPort))
	steps := [][]string{
		{ip, "netns", "add", a.ns},
		{ip, "link", "add", a.host, "type", "veth", "peer", "name", a.peer},
		{ip, "link", "set", a.peer, "netns", a.ns},
		{m.cfg.SysctlBin, "-q", "-w", "net.ipv6.conf." + a.host + ".disable_ipv6=1"},
		{ip, "addr", "add", a.hostIP.String() + "/30", "dev", a.host},
		{ip, "link", "set", a.host, "up"},
		{ip, "netns", "exec", a.ns, m.cfg.SysctlBin, "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"},
		{ip, "netns", "exec", a.ns, m.cfg.SysctlBin, "-q", "-w", "net.ipv6.conf.default.disable_ipv6=1"},
		{ip, "-n", a.ns, "addr", "add", peerIP.String() + "/30", "dev", a.peer},
		{ip, "-n", a.ns, "link", "set", "lo", "up"},
		{ip, "-n", a.ns, "link", "set", a.peer, "up"},
		{m.cfg.NftBin, "add", "element", "inet", NftTable, "proxy_ep",
			"{ " + a.host + " . " + a.hostIP.String() + " . " + port + " }"},
	}
	for _, s := range steps {
		if err := m.run(ctx, s[0], s[1:]...); err != nil {
			m.teardown(ctx, a)
			return NetAttachment{}, err
		}
	}
	ln, err := net.Listen("tcp4", netip.AddrPortFrom(a.hostIP, m.cfg.ProxyPort).String())
	if err != nil {
		m.teardown(ctx, a)
		return NetAttachment{}, err
	}
	a.stop = m.cfg.Serve(ln, m.cfg.Proxy)
	m.slots[slot] = lease
	m.att[lease] = a
	return NetAttachment{NetNSPath: "/var/run/netns/" + a.ns,
		ProxyURL: "http://" + netip.AddrPortFrom(a.hostIP, m.cfg.ProxyPort).String()}, nil
}

func (m *NetnsManager) teardown(ctx context.Context, a *attachment) {
	if a.stop != nil {
		a.stop()
	}
	port := strconv.Itoa(int(m.cfg.ProxyPort))
	_ = m.run(ctx, m.cfg.NftBin, "delete", "element", "inet", NftTable, "proxy_ep",
		"{ "+a.host+" . "+a.hostIP.String()+" . "+port+" }")
	_ = m.run(ctx, m.cfg.IPBin, "link", "del", a.host)
	_ = m.run(ctx, m.cfg.IPBin, "netns", "del", a.ns)
}

// Detach removes the lease's proxy listener, firewall element, link and
// namespace. Unknown leases are a no-op.
func (m *NetnsManager) Detach(ctx context.Context, lease contracts.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.att[lease]
	if !ok {
		return nil
	}
	m.teardown(ctx, a)
	delete(m.att, lease)
	delete(m.slots, a.slot)
	return nil
}

// ErrNotAttached is returned by HostIP for an unknown lease.
var ErrNotAttached = errors.New("sandbox: lease not attached")

// HostIP returns the host-side address of an attached lease.
func (m *NetnsManager) HostIP(lease contracts.UUID) (netip.Addr, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.att[lease]
	if !ok {
		return netip.Addr{}, ErrNotAttached
	}
	return a.hostIP, nil
}
