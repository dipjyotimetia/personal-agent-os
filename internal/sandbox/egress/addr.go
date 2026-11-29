// Package egress is the PA-08 controlled public-retrieval proxy for the
// public research sandbox domain (W0-04b).
//
// It is an HTTP forward proxy that permits only unauthenticated GET/HEAD to
// public unicast destinations on approved ports. It resolves each
// destination once, rejects the request if any resolved address is
// non-public (DNS rebinding with mixed answers), pins the connection to the
// resolved address (no second lookup), verifies the actually connected peer
// and, for https, verifies the certificate against the requested host name
// (SNI). CONNECT, WebSocket/Upgrade, request bodies, unsafe methods,
// credentials and cookies are denied. Redirects are never followed by the
// proxy: every hop is a new request that is checked again.
//
// The proxy is defence in depth behind the host firewall: a research
// sandbox's network namespace can reach only the proxy listener (W0-04b
// nftables rules), so ignoring proxy environment variables does not grant
// egress. Public GET can still have effects (PA-08 residual); this proxy
// restricts the method and destination class, not the semantics of a URL.
package egress

import "net/netip"

// deniedPrefixes are never valid egress destinations, in addition to every
// address that is not global unicast. IPv4-mapped/translated IPv6 forms are
// denied outright (they can smuggle IPv4 private targets).
var deniedPrefixes = mustPrefixes(
	// IPv4
	"0.0.0.0/8",       // "this network"
	"10.0.0.0/8",      // RFC 1918
	"100.64.0.0/10",   // CGNAT (RFC 6598)
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link-local, cloud metadata 169.254.169.254
	"172.16.0.0/12",   // RFC 1918
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // TEST-NET-1
	"192.88.99.0/24",  // 6to4 relay anycast
	"192.168.0.0/16",  // RFC 1918
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved, includes 255.255.255.255
	// IPv6
	"::/128",         // unspecified
	"::1/128",        // loopback
	"::ffff:0:0/96",  // IPv4-mapped
	"::/96",          // deprecated IPv4-compatible
	"64:ff9b::/96",   // NAT64 well-known (embeds IPv4)
	"64:ff9b:1::/48", // local-use NAT64
	"100::/64",       // discard-only
	"2001::/23",      // IETF protocol assignments (Teredo 2001::/32 etc.)
	"2001:db8::/32",  // documentation
	"2002::/16",      // 6to4 (embeds IPv4)
	"3fff::/20",      // documentation (RFC 9637)
	"5f00::/16",      // SRv6 SIDs
	"fc00::/7",       // unique local (ULA)
	"fe80::/10",      // link-local
	"fec0::/10",      // deprecated site-local
	"ff00::/8",       // multicast
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// AddrAllowed reports whether a is an acceptable public egress destination:
// valid, global unicast, without zone, not IPv4-mapped and outside every
// denied prefix (private, loopback, link-local/metadata, CGNAT, multicast,
// documentation, ULA, NAT64/6to4/Teredo translation ranges).
func AddrAllowed(a netip.Addr) bool {
	if !a.IsValid() || a.Zone() != "" || a.Is4In6() {
		return false
	}
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() ||
		a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range deniedPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
