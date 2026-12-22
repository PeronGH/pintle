package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"
)

// startFakeSocks5 runs a minimal RFC 1928 SOCKS5 server whose replies identify
// the exact destination requested (without local DNS resolution).
func startFakeSocks5(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeSocks5Conn(c)
		}
	}()
	return ln.Addr().String()
}

func serveFakeSocks5Conn(c net.Conn) {
	defer c.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	_, _ = c.Write([]byte{5, 0})

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 5 || req[1] != 1 {
		return
	}
	var host string
	switch req[3] {
	case 1:
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return
		}
		name := make([]byte, n[0])
		if _, err := io.ReadFull(c, name); err != nil {
			return
		}
		host = string(name)
	default:
		_, _ = c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	if host == "fail.invalid" {
		_, _ = c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})

	if port == 80 {
		br := bufio.NewReader(c)
		httpReq, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		body := fmt.Sprintf("http[%s]%s", target, httpReq.URL.Path)
		_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		return
	}
	payload, _ := io.ReadAll(c)
	_, _ = fmt.Fprintf(c, "tunnel[%s]:%s", target, string(payload))
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func TestMixedProxySocks5AndHTTP(t *testing.T) {
	socksAddr := startFakeSocks5(t)
	mp := newMixedProxy(socksAddr, false)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- mp.serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		_ = <-done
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

	t.Run("HTTP CONNECT tunnel", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", mixedAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = io.WriteString(c, "CONNECT service.internal:8443 HTTP/1.1\r\nHost: service.internal:8443\r\n\r\n")
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT status: %d", resp.StatusCode)
		}
		_, _ = c.Write([]byte("hello-connect"))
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
		resp, err := client.Get("http://web.internal/status")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if want := "http[web.internal:80]/status"; string(body) != want {
			t.Fatalf("got %q, want %q", string(body), want)
		}
	})
}
