package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// route is one way out: a tunnel, or the local network.
type route struct {
	rules        lineRules
	dial         dialFunc
	listenPacket listenPacketFunc
}

var directRoute = route{dial: (&net.Dialer{}).DialContext, listenPacket: listenDirectPacket}

type routes []route

// pick returns the first route whose rules take address. The last route takes
// whatever is left, regardless of its rules.
func (rs routes) pick(network, address string) *route {
	last := len(rs) - 1
	for i := range rs[:last] {
		if rs[i].rules.take(network, address) {
			return &rs[i]
		}
	}
	return &rs[last]
}

func (rs routes) dial(ctx context.Context, network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	return rs.pick(network, address).dial(ctx, network, address)
}

// directPacketConn sends datagrams to host:port addresses from a local socket.
type directPacketConn struct{ *net.UDPConn }

func listenDirectPacket(context.Context) (net.PacketConn, error) {
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	return directPacketConn{conn}, nil
}

func (c directPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
		return c.WriteToUDPAddrPort(b, ap)
	}
	// udpRelay relies on WriteTo not waiting, which resolving a name may do.
	b = bytes.Clone(b)
	go func() {
		if dst, err := net.ResolveUDPAddr("udp", addr.String()); err == nil {
			_, _ = c.UDPConn.WriteTo(b, dst)
		}
	}()
	return len(b), nil
}

// rawRules holds the routing rules of any line as the control plane sent them.
type rawRules struct {
	GlobalAccelerateConfig json.RawMessage `json:"global_accelerate_config,omitempty"`
	RedirectNets           json.RawMessage `json:"redirect_nets,omitempty"`
	ACCApps                json.RawMessage `json:"acc_apps,omitempty"`
	IgnoreNets             json.RawMessage `json:"ignore_nets,omitempty"`
	BypassApps             json.RawMessage `json:"bypass_apps,omitempty"`
	BlockApps              json.RawMessage `json:"block_apps,omitempty"`
}

func (r rawRules) parse() (rules lineRules, err error) {
	b, err := json.Marshal(r)
	if err != nil {
		return rules, err
	}
	return rules, json.Unmarshal(b, &rules)
}

// lineRules are the rules that decide which targets a line takes.
type lineRules struct {
	RedirectNets netSets `json:"redirect_nets"`
	ACCApps      netSet  `json:"acc_apps"`
	IgnoreNets   netSet  `json:"ignore_nets"`
	BypassApps   netSet  `json:"bypass_apps"`
}

func (r *lineRules) take(network, address string) bool {
	host, service, _ := net.SplitHostPort(address)
	port, err := strconv.ParseUint(service, 10, 16)
	if err != nil {
		return false
	}
	host = strings.TrimSuffix(host, ".")
	match := func(s netSet) bool { return s.match(network, host, uint16(port)) }
	return (match(r.ACCApps) || slices.ContainsFunc(r.RedirectNets, match)) &&
		!match(r.IgnoreNets) && !match(r.BypassApps)
}

// netSets is sent either as an array or as an object naming each set.
type netSets []netSet

func (s *netSets) UnmarshalJSON(b []byte) error {
	if b[0] == '[' {
		return json.Unmarshal(b, (*[]netSet)(s))
	}
	var named map[string]netSet
	err := json.Unmarshal(b, &named)
	*s = slices.Collect(maps.Values(named))
	return err
}

type netSet struct {
	Domains []netRule[domainPattern] `json:"domains"`
	IPs     []netRule[netip.Prefix]  `json:"ips"`
}

func (s netSet) match(network, host string, port uint16) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return slices.ContainsFunc(s.IPs, func(r netRule[netip.Prefix]) bool {
			return r.hasPort(network, port) && slices.ContainsFunc(r.List, func(p netip.Prefix) bool { return p.Contains(ip) })
		})
	}
	return slices.ContainsFunc(s.Domains, func(r netRule[domainPattern]) bool {
		return r.hasPort(network, port) && slices.ContainsFunc(r.List, func(p domainPattern) bool { return p.match(host, port) })
	})
}

// netRule is sent either as an object or as a bare string matching any port.
type netRule[T any] struct {
	List     []T         `json:"list"`
	TCPPorts []portRange `json:"tcp_ports"`
	UDPPorts []portRange `json:"udp_ports"`
}

func (r *netRule[T]) UnmarshalJSON(b []byte) error {
	if b[0] == '"' {
		anyPort := []portRange{{0, 65535}}
		*r = netRule[T]{List: make([]T, 1), TCPPorts: anyPort, UDPPorts: anyPort}
		return json.Unmarshal(b, &r.List[0])
	}
	type object netRule[T]
	return json.Unmarshal(b, (*object)(r))
}

func (r netRule[T]) hasPort(network string, port uint16) bool {
	ports := r.TCPPorts
	if network == "udp" {
		ports = r.UDPPorts
	}
	return slices.ContainsFunc(ports, func(p portRange) bool { return p.first <= port && port <= p.last })
}

// domainPattern is a domain, or "*." and the parent of the domains it matches,
// optionally followed by ":" and a port.
type domainPattern string

func (p domainPattern) match(host string, port uint16) bool {
	pattern := string(p)
	if strings.Contains(pattern, ":") {
		host = fmt.Sprintf("%s:%d", host, port)
	}
	if suffix, ok := strings.CutPrefix(pattern, "*"); ok {
		return len(host) > len(suffix) && strings.EqualFold(host[len(host)-len(suffix):], suffix)
	}
	return strings.EqualFold(host, pattern)
}

type portRange struct{ first, last uint16 }

func (r *portRange) UnmarshalText(b []byte) error {
	first, last, isRange := strings.Cut(string(b), "-")
	if !isRange {
		last = first
	}
	lo, err := strconv.ParseUint(first, 10, 16)
	if err != nil {
		return err
	}
	hi, err := strconv.ParseUint(last, 10, 16)
	if err != nil {
		return err
	}
	*r = portRange{uint16(lo), uint16(hi)}
	return nil
}
