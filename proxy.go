package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/jpillora/chisel/share/cio"
)

const handshakeTimeout = 30 * time.Second

type mixedProxy struct {
	socksAddr string
	transport *http.Transport
	verbose   bool
}

func newMixedProxy(socksAddr string, verbose bool) *mixedProxy {
	p := &mixedProxy{
		socksAddr: socksAddr,
		verbose:   verbose,
	}
	p.transport = &http.Transport{
		DialContext:        p.dialSocks5,
		DisableCompression: true,
	}
	return p
}

func (p *mixedProxy) serve(ctx context.Context, ln net.Listener) error {
	defer p.transport.CloseIdleConnections()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go p.handleConn(ctx, conn)
	}
}

func (p *mixedProxy) handleConn(ctx context.Context, src net.Conn) {
	defer src.Close()
	_ = src.SetDeadline(time.Now().Add(handshakeTimeout))

	br := bufio.NewReader(src)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		p.handleSocks5(ctx, src, br)
		return
	}
	p.handleHTTP(ctx, src, br)
}

func (p *mixedProxy) handleSocks5(ctx context.Context, src net.Conn, br *bufio.Reader) {
	dialer := net.Dialer{Timeout: handshakeTimeout}
	dst, err := dialer.DialContext(ctx, "tcp", p.socksAddr)
	if err != nil {
		if p.verbose {
			log.Printf("socks5 upstream dial: %v", err)
		}
		return
	}
	defer dst.Close()
	_ = src.SetDeadline(time.Time{})
	cio.Pipe(&bufferedConn{Conn: src, r: br}, dst)
}

func (p *mixedProxy) handleHTTP(ctx context.Context, src net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method == http.MethodConnect {
		p.handleConnect(ctx, src, br, req)
		return
	}
	p.handleHTTPRequest(ctx, src, req)
}

func (p *mixedProxy) handleConnect(ctx context.Context, src net.Conn, br *bufio.Reader, req *http.Request) {
	target := req.Host
	if target == "" {
		_, _ = io.WriteString(src, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}
	dst, err := p.dialSocks5(ctx, "tcp", target)
	if err != nil {
		if p.verbose {
			log.Printf("http connect %s: %v", target, err)
		}
		_, _ = io.WriteString(src, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer dst.Close()
	if _, err := io.WriteString(src, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	_ = src.SetDeadline(time.Time{})
	cio.Pipe(&bufferedConn{Conn: src, r: br}, dst)
}

func (p *mixedProxy) handleHTTPRequest(ctx context.Context, src net.Conn, req *http.Request) {
	defer req.Body.Close()
	outReq := req.Clone(ctx)
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = req.Host
	}
	if outReq.URL.Host == "" {
		_, _ = io.WriteString(src, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("Proxy-Authorization")

	_ = src.SetDeadline(time.Time{})
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		if p.verbose {
			log.Printf("http proxy %s: %v", outReq.URL, err)
		}
		_, _ = io.WriteString(src, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer resp.Body.Close()
	resp.Close = true
	if err := resp.Write(src); err != nil && p.verbose {
		log.Printf("http write response %s: %v", outReq.URL, err)
	}
}

// dialSocks5 performs RFC 1928 no-auth TCP CONNECT and returns the underlying
// net.Conn directly so TCP half-close (CloseWrite) is preserved.
func (p *mixedProxy) dialSocks5(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("unsupported network %q", network)
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}

	dialer := net.Dialer{Timeout: handshakeTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", p.socksAddr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := socks5Handshake(conn, host, uint16(port)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if !stop() {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func socks5Handshake(conn net.Conn, host string, port uint16) error {
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var method [2]byte
	if _, err := io.ReadFull(conn, method[:]); err != nil {
		return err
	}
	if method != [2]byte{5, 0} {
		return fmt.Errorf("unexpected SOCKS5 method reply %v", method)
	}

	var req bytes.Buffer
	req.Write([]byte{5, 1, 0})
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req.WriteByte(1)
			req.Write(v4)
		} else {
			req.WriteByte(4)
			req.Write(ip.To16())
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return fmt.Errorf("invalid SOCKS5 hostname %q", host)
		}
		req.WriteByte(3)
		req.WriteByte(byte(len(host)))
		req.WriteString(host)
	}
	_ = binary.Write(&req, binary.BigEndian, port)
	if _, err := conn.Write(req.Bytes()); err != nil {
		return err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != 5 {
		return errors.New("invalid SOCKS5 reply version")
	}
	var addrLen int
	switch hdr[3] {
	case 1:
		addrLen = 4
	case 4:
		addrLen = 16
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(conn, n[:]); err != nil {
			return err
		}
		addrLen = int(n[0])
	default:
		return fmt.Errorf("invalid SOCKS5 reply address type %d", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(addrLen+2)); err != nil {
		return err
	}
	if hdr[1] != 0 {
		return fmt.Errorf("SOCKS5 connect failed (code %d)", hdr[1])
	}
	return nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}

func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return fmt.Errorf("CloseWrite not supported on %T", c.Conn)
}
