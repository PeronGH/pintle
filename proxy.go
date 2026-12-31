package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/PeronGH/chisel/share/cio"
	"golang.org/x/sync/errgroup"
)

const (
	handshakeTimeout = 30 * time.Second
	dialTimeout      = 30 * time.Second
	udpIdleTimeout   = 60 * time.Second
	maxUDPPayload    = 65535
)

type (
	dialFunc         func(ctx context.Context, network, address string) (net.Conn, error)
	listenPacketFunc func(ctx context.Context) (net.PacketConn, error)
)

// serveMixedProxy serves SOCKS5 (TCP CONNECT + UDP ASSOCIATE) and HTTP proxy
// clients on ln and udpConn until ctx is done, reaching each target through out.
func serveMixedProxy(ctx context.Context, ln net.Listener, udpConn *net.UDPConn, out routes, logger *log.Logger) error {
	g, ctx := errgroup.WithContext(ctx)
	stopClose := context.AfterFunc(ctx, func() {
		_ = ln.Close()
		_ = udpConn.Close()
	})
	defer stopClose()

	httpServer := &http.Server{
		Handler:           newHTTPProxy(out.dial, logger),
		ReadHeaderTimeout: handshakeTimeout,
		ErrorLog:          logger,
	}
	httpLn := httpListener{Listener: ln, conns: make(chan net.Conn), done: ctx.Done()}
	go func() { _ = httpServer.Serve(httpLn) }()
	defer httpServer.Close()

	relay := newUDPRelay(udpConn, out, true, logger)
	defer relay.closeAll()
	assocs := newUDPAssociations(relay)

	g.Go(func() error {
		return serveSOCKS5UDP(ctx, udpConn, assocs)
	})
	g.Go(func() error {
		for {
			conn, err := ln.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
			go func() {
				peeked := peekedConn{TCPConn: conn.(*net.TCPConn), r: bufio.NewReader(conn)}
				_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
				first, err := peeked.r.Peek(1)
				if err != nil {
					_ = conn.Close()
					return
				}
				_ = conn.SetReadDeadline(time.Time{})
				if first[0] == 5 {
					serveSOCKS5Conn(ctx, peeked, assocs, out.dial, logger)
					return
				}
				select {
				case httpLn.conns <- peeked:
				case <-ctx.Done():
					_ = conn.Close()
				}
			}()
		}
	})
	return g.Wait()
}

// serveForward forwards both TCP connections on ln and UDP datagrams on udpConn
// to target until ctx is done.
func serveForward(ctx context.Context, ln net.Listener, udpConn *net.UDPConn, out routes, target string, logger *log.Logger) error {
	g, ctx := errgroup.WithContext(ctx)
	stopClose := context.AfterFunc(ctx, func() {
		_ = ln.Close()
		_ = udpConn.Close()
	})
	defer stopClose()

	g.Go(func() error {
		return serveTCPForward(ctx, ln, out.dial, target, logger)
	})
	g.Go(func() error {
		return serveUDPForward(ctx, udpConn, out, target, logger)
	})
	return g.Wait()
}

func serveTCPForward(ctx context.Context, ln net.Listener, dial dialFunc, target string, logger *log.Logger) error {
	for {
		src, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			defer src.Close()
			dst, err := dial(ctx, "tcp", target)
			if err != nil {
				logger.Printf("tcp forward %s -> %s: %v", ln.Addr(), target, err)
				return
			}
			defer dst.Close()
			cio.Pipe(src, dst)
		}()
	}
}

func serveUDPForward(ctx context.Context, udpConn *net.UDPConn, out routes, target string, logger *log.Logger) error {
	relay := newUDPRelay(udpConn, out, false, logger)
	defer relay.closeAll()

	buf := make([]byte, maxUDPPayload)
	for {
		n, peer, err := udpConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		relay.send(ctx, peer, target, buf[:n])
	}
}

const (
	socks5Version        = 0x05
	socks5MethodNoAuth   = 0x00
	socks5MethodNoAccept = 0xff
	socks5CmdConnect     = 0x01
	socks5CmdUDPAssoc    = 0x03
	socks5AtypIPv4       = 0x01
	socks5AtypDomain     = 0x03
	socks5AtypIPv6       = 0x04
	socks5RepSuccess     = 0x00
	socks5RepGeneralFail = 0x01
	socks5RepCmdUnsup    = 0x07
	socks5RepAtypUnsup   = 0x08

	socks5NoAddr = "0.0.0.0:0"
)

func serveSOCKS5Conn(ctx context.Context, conn peekedConn, assocs *udpAssociations, dial dialFunc, logger *log.Logger) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))

	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != socks5Version {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if !bytes.Contains(methods, []byte{socks5MethodNoAuth}) {
		_, _ = conn.Write([]byte{socks5Version, socks5MethodNoAccept})
		return
	}
	if _, err := conn.Write([]byte{socks5Version, socks5MethodNoAuth}); err != nil {
		return
	}

	var reqHdr [3]byte
	if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[0] != socks5Version {
		return
	}
	target, atypErr, err := readSOCKS5Addr(conn)
	if err != nil {
		if atypErr {
			_ = writeSOCKS5Reply(conn, socks5RepAtypUnsup, socks5NoAddr)
		}
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	switch reqHdr[1] {
	case socks5CmdConnect:
		dst, err := dial(ctx, "tcp", target)
		if err != nil {
			logger.Printf("socks5 connect %s: %v", target, err)
			_ = writeSOCKS5Reply(conn, socks5RepGeneralFail, socks5NoAddr)
			return
		}
		defer dst.Close()
		if err := writeSOCKS5Reply(conn, socks5RepSuccess, socks5NoAddr); err != nil {
			return
		}
		cio.Pipe(conn, dst)

	case socks5CmdUDPAssoc:
		clientIP := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		assocs.add(clientIP)
		defer assocs.remove(clientIP)

		// UDP is served on the same address as TCP.
		if err := writeSOCKS5Reply(conn, socks5RepSuccess, conn.LocalAddr().String()); err != nil {
			return
		}
		stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stopCancel()
		_, _ = io.Copy(io.Discard, conn)

	default:
		_ = writeSOCKS5Reply(conn, socks5RepCmdUnsup, socks5NoAddr)
	}
}

func readSOCKS5Addr(r io.Reader) (addr string, unsupportedAtyp bool, err error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", false, err
	}
	var host string
	switch atyp[0] {
	case socks5AtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", false, err
		}
		host = net.IP(ip[:]).String()
	case socks5AtypDomain:
		var ln [1]byte
		if _, err := io.ReadFull(r, ln[:]); err != nil {
			return "", false, err
		}
		domain := make([]byte, ln[0])
		if _, err := io.ReadFull(r, domain); err != nil {
			return "", false, err
		}
		host = string(domain)
	case socks5AtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", false, err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", true, errors.New("unsupported SOCKS5 address type")
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", false, err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), false, nil
}

func writeSOCKS5Reply(w io.Writer, rep byte, addr string) error {
	_, err := w.Write(appendSOCKS5Addr([]byte{socks5Version, rep, 0}, addr))
	return err
}

// appendSOCKS5Addr encodes addr, a valid host:port, as readSOCKS5Addr expects it.
func appendSOCKS5Addr(b []byte, addr string) []byte {
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.ParseUint(portStr, 10, 16)
	if ip, err := netip.ParseAddr(host); err != nil {
		b = append(b, socks5AtypDomain, byte(len(host)))
		b = append(b, host...)
	} else if ip = ip.Unmap(); ip.Is4() {
		b = append(append(b, socks5AtypIPv4), ip.AsSlice()...)
	} else {
		b = append(append(b, socks5AtypIPv6), ip.AsSlice()...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(port))
}

func serveSOCKS5UDP(ctx context.Context, udpConn *net.UDPConn, assocs *udpAssociations) error {
	buf := make([]byte, maxUDPPayload)
	for {
		n, peer, err := udpConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		target, payload, ok := parseSOCKS5UDP(buf[:n])
		if !ok {
			continue
		}
		assocs.send(ctx, peer, target, payload)
	}
}

func parseSOCKS5UDP(pkt []byte) (target string, payload []byte, ok bool) {
	if len(pkt) < 4 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
		return "", nil, false
	}
	r := bytes.NewReader(pkt[3:])
	target, _, err := readSOCKS5Addr(r)
	hdrLen := len(pkt) - r.Len()
	return target, pkt[hdrLen:], err == nil
}

type udpAssociations struct {
	mu     sync.Mutex
	counts map[netip.Addr]int
	relay  *udpRelay
}

func newUDPAssociations(relay *udpRelay) *udpAssociations {
	return &udpAssociations{
		counts: make(map[netip.Addr]int),
		relay:  relay,
	}
}

func (a *udpAssociations) add(ip netip.Addr) {
	a.mu.Lock()
	a.counts[ip]++
	a.mu.Unlock()
}

func (a *udpAssociations) remove(ip netip.Addr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.counts[ip]--
	if a.counts[ip] == 0 {
		delete(a.counts, ip)
		a.relay.closePeers(func(peer netip.Addr) bool { return peer == ip })
	}
}

// send relays a datagram from an associated peer. It holds the lock throughout
// so that remove cannot miss a session being created.
func (a *udpAssociations) send(ctx context.Context, peer netip.AddrPort, target string, payload []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.counts[peer.Addr().Unmap()] > 0 {
		a.relay.send(ctx, peer, target, payload)
	}
}

type udpTargetAddr string

func (udpTargetAddr) Network() string  { return "udp" }
func (a udpTargetAddr) String() string { return string(a) }

// udpRelay gives each local UDP peer one unconnected socket per route for all of
// its targets.
type udpRelay struct {
	udpConn *net.UDPConn
	out     routes
	socks5  bool // prefix replies with a SOCKS5 UDP header
	logger  *log.Logger

	mu       sync.Mutex
	sessions map[udpSession]net.PacketConn
}

type udpSession struct {
	peer netip.AddrPort
	via  *route
}

func newUDPRelay(udpConn *net.UDPConn, out routes, socks5 bool, logger *log.Logger) *udpRelay {
	return &udpRelay{
		udpConn:  udpConn,
		out:      out,
		socks5:   socks5,
		logger:   logger,
		sessions: make(map[udpSession]net.PacketConn),
	}
}

// send runs on the socket's read loop, so it relies on listenPacket and WriteTo
// not waiting for the tunnel to connect.
func (r *udpRelay) send(ctx context.Context, peer netip.AddrPort, target string, payload []byte) {
	session := udpSession{peer, r.out.pick("udp", target)}
	r.mu.Lock()
	pc := r.sessions[session]
	if pc == nil {
		var err error
		if pc, err = session.via.listenPacket(ctx); err != nil {
			r.mu.Unlock()
			r.logger.Printf("udp listen packet: %v", err)
			return
		}
		r.sessions[session] = pc
		go r.pumpReplies(session, pc)
	}
	r.mu.Unlock()
	_ = pc.SetReadDeadline(time.Now().Add(udpIdleTimeout))
	// A failed write may be the target's fault, so keep the session for the others.
	if _, err := pc.WriteTo(payload, udpTargetAddr(target)); err != nil {
		r.logger.Printf("udp write %s: %v", target, err)
	}
}

func (r *udpRelay) pumpReplies(session udpSession, pc net.PacketConn) {
	defer func() {
		r.mu.Lock()
		if r.sessions[session] == pc {
			delete(r.sessions, session)
		}
		r.mu.Unlock()
		_ = pc.Close()
	}()

	buf := make([]byte, maxUDPPayload)
	var framed []byte
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		_ = pc.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		reply := buf[:n]
		if r.socks5 {
			framed = appendSOCKS5Addr(append(framed[:0], 0, 0, 0), from.String())
			framed = append(framed, reply...)
			reply = framed
		}
		if _, err := r.udpConn.WriteToUDPAddrPort(reply, session.peer); err != nil {
			return
		}
	}
}

// closePeers closes the sessions of the peers selected by match.
func (r *udpRelay) closePeers(match func(netip.Addr) bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for session, pc := range r.sessions {
		if match(session.peer.Addr().Unmap()) {
			delete(r.sessions, session)
			_ = pc.Close()
		}
	}
}

func (r *udpRelay) closeAll() { r.closePeers(func(netip.Addr) bool { return true }) }

// httpListener yields the accepted connections that turned out to speak HTTP.
type httpListener struct {
	net.Listener
	conns chan net.Conn
	done  <-chan struct{}
}

func (l httpListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// peekedConn replays the bytes buffered in r by protocol detection.
type peekedConn struct {
	*net.TCPConn
	r *bufio.Reader
}

func (c peekedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// WriteTo shadows TCPConn.WriteTo, which would skip the buffered bytes.
func (c peekedConn) WriteTo(w io.Writer) (int64, error) { return c.r.WriteTo(w) }

func newHTTPProxy(dial dialFunc, logger *log.Logger) http.Handler {
	forward := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			// ReverseProxy drops query parameters that Go cannot parse, and
			// forwarding headers.
			r.Out.URL.RawQuery = r.In.URL.RawQuery
			for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				if values, ok := r.In.Header[name]; ok {
					r.Out.Header[name] = values
				}
			}
		},
		FlushInterval: -1, // do not hold back responses that arrive slowly
		Transport: &http.Transport{
			DialContext:         dial,
			DisableCompression:  true,
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     90 * time.Second,
		},
		ErrorLog: logger,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			forward.ServeHTTP(w, r)
			return
		}
		dst, err := dial(r.Context(), "tcp", r.Host)
		if err != nil {
			logger.Printf("http connect %s: %v", r.Host, err)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer dst.Close()
		src, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			logger.Printf("http connect %s: %v", r.Host, err)
			return
		}
		defer src.Close()
		if _, err := io.WriteString(src, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		if _, err := io.CopyN(dst, buf, int64(buf.Reader.Buffered())); err != nil {
			return
		}
		cio.Pipe(src, dst)
	})
}
