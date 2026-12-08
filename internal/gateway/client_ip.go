package gateway

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"unicode/utf8"
)

// ParseTrustedProxies parses a comma-separated list of IP addresses and CIDRs,
// unmapping IPv4-mapped IPv6 addresses and CIDRs (e.g. ::ffff:10.0.0.0/104 -> 10.0.0.0/8).
func ParseTrustedProxies(raw string) ([]netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out []netip.Prefix
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("TRUSTED_PROXIES: invalid CIDR %q", item)
			}
			p = p.Masked()
			if addr := p.Addr(); addr.Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(addr.Unmap(), p.Bits()-96).Masked()
			}
			out = append(out, p)
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("TRUSTED_PROXIES: invalid IP %q", item)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

// isTrustedPeer reports whether the direct TCP peer of r is in trusted.
func isTrustedPeer(r *http.Request, trusted []netip.Prefix) bool {
	if len(trusted) == 0 {
		return false
	}
	peerHost := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		peerHost = host
	}
	peerAddr, err := netip.ParseAddr(peerHost)
	if err != nil {
		return false
	}
	return isTrusted(peerAddr.Unmap(), trusted)
}

// clientIP resolves the caller's IP: the TCP peer unless the peer is in trustedProxies,
// in which case X-Forwarded-For is walked right-to-left past trusted proxies.
func clientIP(r *http.Request, trusted []netip.Prefix) string {
	peerHost := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		peerHost = host
	}
	peerAddr, err := netip.ParseAddr(peerHost)
	if err != nil {
		return peerHost
	}
	peerAddr = peerAddr.Unmap()
	if len(trusted) == 0 || !isTrusted(peerAddr, trusted) {
		return peerAddr.String()
	}
	vals := r.Header.Values("X-Forwarded-For")
	if len(vals) == 0 {
		return peerAddr.String()
	}
	lastTrusted := peerAddr
	for hIdx := len(vals) - 1; hIdx >= 0; hIdx-- {
		parts := strings.Split(vals[hIdx], ",")
		for i := len(parts) - 1; i >= 0; i-- {
			s := trimASCII(parts[i])
			if !utf8.ValidString(s) {
				return lastTrusted.String()
			}
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return lastTrusted.String()
			}
			addr = addr.Unmap()
			if !isTrusted(addr, trusted) {
				return addr.String()
			}
			lastTrusted = addr
		}
	}
	return lastTrusted.String()
}

// urlScheme resolves the client-facing scheme ("https" or "http") matching
// plat5/services/gateway's TrustedProxies::url_scheme: when the direct TCP
// peer is in trusted, takes the rightmost comma-separated entry of the last
// X-Forwarded-Proto header (operating on raw bytes so obs-text 0x80..0xFF in
// earlier hops/headers never suppresses HSTS or exposes attacker headers);
// otherwise falls back to the accepted connection scheme (r.TLS != nil).
func urlScheme(r *http.Request, trusted []netip.Prefix) string {
	accepted := "http"
	if r.TLS != nil {
		accepted = "https"
	}
	if !isTrustedPeer(r, trusted) {
		return accepted
	}
	vals := r.Header.Values("X-Forwarded-Proto")
	if len(vals) == 0 {
		return accepted
	}
	last := vals[len(vals)-1]
	if idx := strings.LastIndexByte(last, ','); idx >= 0 {
		last = last[idx+1:]
	}
	hop := trimASCII(last)
	if !utf8.ValidString(hop) {
		return accepted
	}
	switch {
	case equalFoldASCII(hop, "https"):
		return "https"
	case equalFoldASCII(hop, "http"):
		return "http"
	default:
		return accepted
	}
}

func trimASCII(s string) string {
	start := 0
	for start < len(s) && isASCIIWhitespace(s[start]) {
		start++
	}
	end := len(s)
	for end > start && isASCIIWhitespace(s[end-1]) {
		end--
	}
	return s[start:end]
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\f' || b == '\r'
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func isTrusted(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
