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

	"github.com/jpillora/chisel/share/cio"
	"golang.org/x/sync/errgroup"
)

const (
	handshakeTimeout = 30 * time.Second
	dialTimeout      = 30 * time.Second
	udpIdleTimeout   = 60 * time.Second
	maxUDPPayload    = 65535
)

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// serveMixedProxy serves SOCKS5 (TCP CONNECT + UDP ASSOCIATE) and HTTP proxy
// clients on ln and udpConn until ctx is done, connecting to targets with dial.
func serveMixedProxy(ctx context.Context, ln net.Listener, udpConn *net.UDPConn, dial dialFunc, logger *log.Logger) error {
	stopClose := context.AfterFunc(ctx, func() {
		_ = ln.Close()
		_ = udpConn.Close()
	})
	defer stopClose()

	dialWithTimeout := func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		return dial(ctx, network, address)
	}

	httpServer := &http.Server{
		Handler:           newHTTPProxy(dialWithTimeout, logger),
		ReadHeaderTimeout: handshakeTimeout,
		ErrorLog:          logger,
	}
	httpLn := httpListener{Listener: ln, conns: make(chan net.Conn), done: ctx.Done()}
	go func() { _ = httpServer.Serve(httpLn) }()

	udpPort := udpConn.LocalAddr().(*net.UDPAddr).Port
	relay := newUDPRelay(udpConn, dialWithTimeout, logger)
	defer relay.closeAll()
	assocs := newUDPAssociations(relay)

	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		return serveSOCKS5UDP(ctx, udpConn, assocs, relay)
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
					serveSOCKS5Conn(ctx, peeked, udpPort, assocs, dialWithTimeout, logger)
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
// to target via dial until ctx is done.
func serveForward(ctx context.Context, ln net.Listener, udpConn *net.UDPConn, dial dialFunc, target string, logger *log.Logger) error {
	stopClose := context.AfterFunc(ctx, func() {
		_ = ln.Close()
		_ = udpConn.Close()
	})
	defer stopClose()

	dialWithTimeout := func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		return dial(ctx, network, address)
	}

	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		return serveTCPForward(ctx, ln, dialWithTimeout, target, logger)
	})
	g.Go(func() error {
		return serveUDPForward(ctx, udpConn, dialWithTimeout, target, logger)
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

func serveUDPForward(ctx context.Context, udpConn *net.UDPConn, dial dialFunc, target string, logger *log.Logger) error {
	relay := newUDPRelay(udpConn, dial, logger)
	defer relay.closeAll()

	buf := make([]byte, maxUDPPayload)
	for {
		n, peerAddr, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		relay.send(ctx, peerAddr, target, nil, buf[:n])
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
)

func serveSOCKS5Conn(ctx context.Context, conn peekedConn, udpPort int, assocs *udpAssociations, dial dialFunc, logger *log.Logger) {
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
			_ = writeSOCKS5Reply(conn, socks5RepAtypUnsup, net.IPv4zero, 0)
		}
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	switch reqHdr[1] {
	case socks5CmdConnect:
		dst, err := dial(ctx, "tcp", target)
		if err != nil {
			logger.Printf("socks5 connect %s: %v", target, err)
			_ = writeSOCKS5Reply(conn, socks5RepGeneralFail, net.IPv4zero, 0)
			return
		}
		defer dst.Close()
		if err := writeSOCKS5Reply(conn, socks5RepSuccess, net.IPv4zero, 0); err != nil {
			return
		}
		cio.Pipe(conn, dst)

	case socks5CmdUDPAssoc:
		localIP := conn.LocalAddr().(*net.TCPAddr).IP
		clientIP := peerIPKey(conn.RemoteAddr().(*net.TCPAddr).IP)
		assocs.add(clientIP)
		defer assocs.remove(clientIP)

		if err := writeSOCKS5Reply(conn, socks5RepSuccess, localIP, udpPort); err != nil {
			return
		}
		stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stopCancel()
		_, _ = io.Copy(io.Discard, conn)

	default:
		_ = writeSOCKS5Reply(conn, socks5RepCmdUnsup, net.IPv4zero, 0)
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

func writeSOCKS5Reply(w io.Writer, rep byte, ip net.IP, port int) error {
	var buf [22]byte
	buf[0] = socks5Version
	buf[1] = rep
	buf[2] = 0
	var n int
	if ip4 := ip.To4(); ip4 != nil {
		buf[3] = socks5AtypIPv4
		copy(buf[4:8], ip4)
		binary.BigEndian.PutUint16(buf[8:10], uint16(port))
		n = 10
	} else {
		buf[3] = socks5AtypIPv6
		copy(buf[4:20], ip.To16())
		binary.BigEndian.PutUint16(buf[20:22], uint16(port))
		n = 22
	}
	_, err := w.Write(buf[:n])
	return err
}

func serveSOCKS5UDP(ctx context.Context, udpConn *net.UDPConn, assocs *udpAssociations, relay *udpRelay) error {
	buf := make([]byte, maxUDPPayload)
	for {
		n, peerAddr, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if !assocs.allowed(peerIPKey(peerAddr.IP)) {
			continue
		}
		target, hdr, payload, ok := parseSOCKS5UDP(buf[:n])
		if !ok {
			continue
		}
		relay.send(ctx, peerAddr, target, hdr, payload)
	}
}

func parseSOCKS5UDP(pkt []byte) (target string, hdr, payload []byte, ok bool) {
	if len(pkt) < 4 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
		return "", nil, nil, false
	}
	var (
		host   string
		hdrLen int
	)
	switch pkt[3] {
	case socks5AtypIPv4:
		if len(pkt) < 10 {
			return "", nil, nil, false
		}
		host = net.IP(pkt[4:8]).String()
		hdrLen = 10
	case socks5AtypDomain:
		if len(pkt) < 5 {
			return "", nil, nil, false
		}
		n := int(pkt[4])
		if len(pkt) < 5+n+2 {
			return "", nil, nil, false
		}
		host = string(pkt[5 : 5+n])
		hdrLen = 5 + n + 2
	case socks5AtypIPv6:
		if len(pkt) < 22 {
			return "", nil, nil, false
		}
		host = net.IP(pkt[4:20]).String()
		hdrLen = 22
	default:
		return "", nil, nil, false
	}
	port := binary.BigEndian.Uint16(pkt[hdrLen-2 : hdrLen])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), pkt[:hdrLen], pkt[hdrLen:], true
}

func peerIPKey(ip net.IP) netip.Addr {
	a, _ := netip.AddrFromSlice(ip)
	return a.Unmap()
}

type udpAssociations struct {
	mu     sync.RWMutex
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
	a.counts[ip]--
	empty := a.counts[ip] <= 0
	if empty {
		delete(a.counts, ip)
	}
	a.mu.Unlock()
	if empty {
		a.relay.closePeerIP(ip)
	}
}

func (a *udpAssociations) allowed(ip netip.Addr) bool {
	a.mu.RLock()
	ok := a.counts[ip] > 0
	a.mu.RUnlock()
	return ok
}

type udpSessionKey struct {
	peer   string
	target string
}

type udpSession struct {
	peerIP netip.Addr
	conn   net.Conn
}

type udpRelay struct {
	udpConn *net.UDPConn
	dial    dialFunc
	logger  *log.Logger

	mu       sync.Mutex
	sessions map[udpSessionKey]*udpSession
}

func newUDPRelay(udpConn *net.UDPConn, dial dialFunc, logger *log.Logger) *udpRelay {
	return &udpRelay{
		udpConn:  udpConn,
		dial:     dial,
		logger:   logger,
		sessions: make(map[udpSessionKey]*udpSession),
	}
}

func (r *udpRelay) send(ctx context.Context, peerAddr *net.UDPAddr, target string, replyPrefix, payload []byte) {
	key := udpSessionKey{peer: peerAddr.String(), target: target}

	r.mu.Lock()
	sess := r.sessions[key]
	r.mu.Unlock()

	if sess == nil {
		// Copy peerAddr and replyPrefix before launching async dialing/reading,
		// because the caller reuses its read buffer on the next ReadFromUDP.
		peerCopy := *peerAddr
		peerCopy.IP = append(net.IP(nil), peerAddr.IP...)
		prefixCopy := append([]byte(nil), replyPrefix...)
		payloadCopy := append([]byte(nil), payload...)

		go func() {
			dst, err := r.dial(ctx, "udp", target)
			if err != nil {
				r.logger.Printf("udp dial %s: %v", target, err)
				return
			}
			r.mu.Lock()
			existing := r.sessions[key]
			if existing == nil {
				existing = &udpSession{peerIP: peerIPKey(peerCopy.IP), conn: dst}
				r.sessions[key] = existing
			}
			r.mu.Unlock()
			if existing.conn != dst {
				_ = dst.Close()
			} else {
				go r.pumpReplies(key, dst, &peerCopy, prefixCopy)
			}
			r.writePayload(key, existing, payloadCopy)
		}()
		return
	}
	r.writePayload(key, sess, payload)
}

func (r *udpRelay) writePayload(key udpSessionKey, sess *udpSession, payload []byte) {
	_ = sess.conn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
	if _, err := sess.conn.Write(payload); err != nil {
		r.logger.Printf("udp write %s: %v", key.target, err)
		r.removeSession(key, sess)
	}
}

func (r *udpRelay) pumpReplies(key udpSessionKey, dst net.Conn, peerAddr *net.UDPAddr, replyPrefix []byte) {
	defer func() {
		r.mu.Lock()
		if cur := r.sessions[key]; cur != nil && cur.conn == dst {
			delete(r.sessions, key)
		}
		r.mu.Unlock()
		_ = dst.Close()
	}()

	prefixLen := len(replyPrefix)
	buf := make([]byte, prefixLen+maxUDPPayload)
	copy(buf, replyPrefix)

	for {
		_ = dst.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		n, err := dst.Read(buf[prefixLen:])
		if err != nil {
			return
		}
		if _, err := r.udpConn.WriteToUDP(buf[:prefixLen+n], peerAddr); err != nil {
			return
		}
	}
}

func (r *udpRelay) removeSession(key udpSessionKey, sess *udpSession) {
	r.mu.Lock()
	if cur := r.sessions[key]; cur == sess {
		delete(r.sessions, key)
	}
	r.mu.Unlock()
	_ = sess.conn.Close()
}

func (r *udpRelay) closePeerIP(ip netip.Addr) {
	r.mu.Lock()
	var conns []net.Conn
	for k, s := range r.sessions {
		if s.peerIP == ip {
			conns = append(conns, s.conn)
			delete(r.sessions, k)
		}
	}
	r.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (r *udpRelay) closeAll() {
	r.mu.Lock()
	conns := make([]net.Conn, 0, len(r.sessions))
	for k, s := range r.sessions {
		conns = append(conns, s.conn)
		delete(r.sessions, k)
	}
	r.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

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
			// ReverseProxy drops query parameters that Go cannot parse.
			r.Out.URL.RawQuery = r.In.URL.RawQuery
		},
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
