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
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jpillora/chisel/share/cnet"
)

// dialFakeTarget connects to a target that echoes the exact address requested.
func dialFakeTarget(_ context.Context, network, address string) (net.Conn, error) {
	if strings.HasPrefix(address, "fail.invalid:") {
		return nil, errors.New("rejected")
	}
	if network == "udp" {
		srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, err
		}
		go func() {
			defer srv.Close()
			buf := make([]byte, 2048)
			for {
				_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, peer, err := srv.ReadFromUDP(buf)
				if err != nil {
					return
				}
				reply := fmt.Appendf(nil, "udp[%s]:%s", address, buf[:n])
				_, _ = srv.WriteToUDP(reply, peer)
			}
		}()
		return net.Dial("udp", srv.LocalAddr().String())
	}
	ln, err := net.Listen(network, "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	conn, err := net.Dial(network, ln.Addr().String())
	if err != nil {
		return nil, err
	}
	target, err := ln.Accept()
	if err != nil {
		return nil, err
	}
	go serveFakeTarget(target, address)
	return cnet.NewRWCConn(conn), nil // as chisel's DialContext does
}

func serveFakeTarget(c net.Conn, address string) {
	defer c.Close()
	if strings.HasSuffix(address, ":80") {
		httpReq, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		body := fmt.Sprintf("http[%s]%s", address, httpReq.URL.RequestURI())
		_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		return
	}
	payload, _ := io.ReadAll(c)
	_, _ = fmt.Fprintf(c, "tunnel[%s]:%s", address, payload)
}

func listenSharedTCPUDP(t *testing.T) (net.Listener, *net.UDPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: tcpAddr.IP, Port: tcpAddr.Port})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	return ln, udpConn
}

type fakePacketMsg struct {
	addr    net.Addr
	payload []byte
}

type fakePacketConn struct {
	ch        chan fakePacketMsg
	closed    chan struct{}
	closeOnce sync.Once
	mu        sync.Mutex
	deadline  time.Time
}

func newFakePacketConn() *fakePacketConn {
	return &fakePacketConn{
		ch:     make(chan fakePacketMsg, 16),
		closed: make(chan struct{}),
	}
}

func (c *fakePacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	replyAddr := addr
	if host, portStr, err := net.SplitHostPort(addr.String()); err == nil {
		if ip := net.ParseIP(host); ip != nil {
			if port, err := strconv.Atoi(portStr); err == nil {
				replyAddr = &net.UDPAddr{IP: ip, Port: port}
			}
		}
	}
	c.ch <- fakePacketMsg{
		addr:    replyAddr,
		payload: fmt.Appendf(nil, "udp[%s]:%s", addr.String(), b),
	}
	return len(b), nil
}

func (c *fakePacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	c.mu.Lock()
	dl := c.deadline
	c.mu.Unlock()
	var timerC <-chan time.Time
	if !dl.IsZero() {
		rem := time.Until(dl)
		if rem <= 0 {
			return 0, nil, os.ErrDeadlineExceeded
		}
		t := time.NewTimer(rem)
		defer t.Stop()
		timerC = t.C
	}
	select {
	case msg := <-c.ch:
		return copy(b, msg.payload), msg.addr, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case <-timerC:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *fakePacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}
func (c *fakePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10000}
}
func (c *fakePacketConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }
func (c *fakePacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}
func (c *fakePacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestMixedProxySocks5AndHTTP(t *testing.T) {
	ln, udpConn := listenSharedTCPUDP(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var packetConns atomic.Int32
	listenPacket := func(context.Context) (net.PacketConn, error) {
		packetConns.Add(1)
		return newFakePacketConn(), nil
	}
	go func() {
		done <- serveMixedProxy(ctx, ln, udpConn, dialFakeTarget, listenPacket, log.New(t.Output(), "", 0))
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	mixedAddr := ln.Addr().String()

	t.Run("SOCKS5 domain connect", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", mixedAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write([]byte{5, 1, 0})
		var m [2]byte
		if _, err := io.ReadFull(c, m[:]); err != nil || m != [2]byte{5, 0} {
			t.Fatalf("method reply: %v %v", m, err)
		}
		var req bytes.Buffer
		host := "app.internal"
		req.Write([]byte{5, 1, 0, 3, byte(len(host))})
		req.WriteString(host)
		_ = binary.Write(&req, binary.BigEndian, uint16(443))
		_, _ = c.Write(req.Bytes())
		var rep [10]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0 {
			t.Fatalf("connect reply: %v %v", rep, err)
		}
		_, _ = c.Write([]byte("ping"))
		_ = c.(*net.TCPConn).CloseWrite()
		got, err := io.ReadAll(c)
		if err != nil {
			t.Fatal(err)
		}
		if want := "tunnel[app.internal:443]:ping"; string(got) != want {
			t.Fatalf("got %q, want %q", string(got), want)
		}
	})

	t.Run("SOCKS5 UDP associate on shared port", func(t *testing.T) {
		// Unassociated UDP datagram should be ignored.
		unassoc, err := net.DialTimeout("udp", mixedAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer unassoc.Close()
		var pkt bytes.Buffer
		pkt.Write([]byte{0, 0, 0, 1, 8, 8, 8, 8, 0, 53})
		pkt.WriteString("unassoc")
		_, _ = unassoc.Write(pkt.Bytes())
		_ = unassoc.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
		buf := make([]byte, 256)
		if n, err := unassoc.Read(buf); err == nil {
			t.Fatalf("expected unassociated UDP to be dropped, got %q", buf[:n])
		}

		// Establish SOCKS5 UDP ASSOCIATE over TCP.
		ctrl, err := net.DialTimeout("tcp", mixedAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer ctrl.Close()
		_, _ = ctrl.Write([]byte{5, 1, 0})
		var m [2]byte
		if _, err := io.ReadFull(ctrl, m[:]); err != nil || m != [2]byte{5, 0} {
			t.Fatalf("method reply: %v %v", m, err)
		}
		_, _ = ctrl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
		var rep [10]byte
		if _, err := io.ReadFull(ctrl, rep[:]); err != nil || rep[1] != 0 || rep[3] != 1 {
			t.Fatalf("udp associate reply: %v %v", rep, err)
		}
		bndAddr := net.JoinHostPort(net.IP(rep[4:8]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(rep[8:10]))))
		if bndAddr != mixedAddr {
			t.Fatalf("BND addr = %q, want shared %q", bndAddr, mixedAddr)
		}

		uc, err := net.DialTimeout("udp", bndAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer uc.Close()

		// Send domain-addressed UDP datagram.
		var dgram bytes.Buffer
		host := "dns.google"
		dgram.Write([]byte{0, 0, 0, 3, byte(len(host))})
		dgram.WriteString(host)
		_ = binary.Write(&dgram, binary.BigEndian, uint16(53))
		hdrLen := dgram.Len()
		dgram.WriteString("query")
		if _, err := uc.Write(dgram.Bytes()); err != nil {
			t.Fatal(err)
		}
		_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := uc.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(buf[:hdrLen], dgram.Bytes()[:hdrLen]) {
			t.Fatalf("SOCKS5 UDP reply header mismatch: got %x, want %x", buf[:hdrLen], dgram.Bytes()[:hdrLen])
		}
		if want := "udp[dns.google:53]:query"; string(buf[hdrLen:n]) != want {
			t.Fatalf("UDP reply payload = %q, want %q", buf[hdrLen:n], want)
		}

		// Send an IPv4-addressed UDP datagram from the same socket; it should
		// reuse the same PacketConn rather than opening a second one.
		ipHdr := []byte{0, 0, 0, 1, 8, 8, 8, 8, 0, 53}
		if _, err := uc.Write(append(bytes.Clone(ipHdr), "second"...)); err != nil {
			t.Fatal(err)
		}
		_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err = uc.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(buf[:len(ipHdr)], ipHdr) {
			t.Fatalf("SOCKS5 UDP IPv4 reply header mismatch: got %x, want %x", buf[:len(ipHdr)], ipHdr)
		}
		if want := "udp[8.8.8.8:53]:second"; string(buf[len(ipHdr):n]) != want {
			t.Fatalf("UDP IPv4 reply payload = %q, want %q", buf[len(ipHdr):n], want)
		}
		if got := packetConns.Load(); got != 1 {
			t.Fatalf("expected 1 PacketConn reused across targets, got %d", got)
		}
	})

	t.Run("HTTP CONNECT tunnel", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", mixedAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = io.WriteString(c, "CONNECT service.internal:8443 HTTP/1.1\r\nHost: service.internal:8443\r\n\r\nhello-")
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT status: %d", resp.StatusCode)
		}
		_, _ = c.Write([]byte("connect"))
		_ = c.(*net.TCPConn).CloseWrite()
		got, err := io.ReadAll(br)
		if err != nil {
			t.Fatal(err)
		}
		if want := "tunnel[service.internal:8443]:hello-connect"; string(got) != want {
			t.Fatalf("got %q, want %q", string(got), want)
		}
	})

	t.Run("HTTP CONNECT dial failure returns 502", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", mixedAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = io.WriteString(c, "CONNECT fail.invalid:443 HTTP/1.1\r\nHost: fail.invalid:443\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("status: got %d, want 502", resp.StatusCode)
		}
	})

	t.Run("Plain HTTP proxy request", func(t *testing.T) {
		proxyURL, _ := url.Parse("http://" + mixedAddr)
		client := &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		}
		resp, err := client.Get("http://web.internal/status?a;b=%zz")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if want := "http[web.internal:80]/status?a;b=%zz"; string(body) != want {
			t.Fatalf("got %q, want %q", string(body), want)
		}
	})
}

func TestServeForwardTCPAndUDP(t *testing.T) {
	ln, udpConn := listenSharedTCPUDP(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveForward(ctx, ln, udpConn, dialFakeTarget, "db.internal:5432", log.New(t.Output(), "", 0))
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})

	addr := ln.Addr().String()

	// TCP forward on the shared port.
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("hello"))
	_ = c.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if want := "tunnel[db.internal:5432]:hello"; string(got) != want {
		t.Fatalf("tcp got %q, want %q", string(got), want)
	}

	// UDP forward on the same shared port.
	uc, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	if _, err := uc.Write([]byte("dgram")); err != nil {
		t.Fatal(err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, err := uc.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if want := "udp[db.internal:5432]:dgram"; string(buf[:n]) != want {
		t.Fatalf("udp got %q, want %q", buf[:n], want)
	}
}

func TestServeReturnsWhenOneSocketFails(t *testing.T) {
	logger := log.New(t.Output(), "", 0)
	for name, serve := range map[string]func(net.Listener, *net.UDPConn) error{
		"mixed": func(ln net.Listener, udpConn *net.UDPConn) error {
			return serveMixedProxy(t.Context(), ln, udpConn, dialFakeTarget, func(context.Context) (net.PacketConn, error) {
				return newFakePacketConn(), nil
			}, logger)
		},
		"forward": func(ln net.Listener, udpConn *net.UDPConn) error {
			return serveForward(t.Context(), ln, udpConn, dialFakeTarget, "db.internal:5432", logger)
		},
	} {
		t.Run(name, func(t *testing.T) {
			ln, udpConn := listenSharedTCPUDP(t)
			_ = udpConn.Close()
			if err := serve(ln, udpConn); err == nil {
				t.Fatal("expected the UDP read error")
			}
		})
	}
}
