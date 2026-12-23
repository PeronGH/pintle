package main

import (
	"bufio"
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"time"

	"github.com/armon/go-socks5"
	"github.com/jpillora/chisel/share/cio"
)

const (
	handshakeTimeout = 30 * time.Second
	dialTimeout      = 30 * time.Second
)

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// serveMixedProxy serves SOCKS5 and HTTP proxy clients on ln until ctx is done,
// connecting to their targets with dial.
func serveMixedProxy(ctx context.Context, ln net.Listener, dial dialFunc, logger *log.Logger) error {
	context.AfterFunc(ctx, func() { _ = ln.Close() })

	dialWithTimeout := func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		return dial(ctx, network, address)
	}
	socksServer, err := socks5.New(&socks5.Config{
		Resolver: remoteResolver{},
		Dial:     dialWithTimeout,
		Logger:   logger,
	})
	if err != nil {
		return err
	}
	httpServer := &http.Server{
		Handler:           newHTTPProxy(dialWithTimeout, logger),
		ReadHeaderTimeout: handshakeTimeout,
		ErrorLog:          logger,
	}
	httpLn := httpListener{Listener: ln, conns: make(chan net.Conn), done: ctx.Done()}
	go func() { _ = httpServer.Serve(httpLn) }()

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
				_ = socksServer.ServeConn(peeked)
				return
			}
			select {
			case httpLn.conns <- peeked:
			case <-ctx.Done():
				_ = conn.Close()
			}
		}()
	}
}

// serveTCPForward forwards accepted TCP connections on ln to target via dial
// until ctx is done.
func serveTCPForward(ctx context.Context, ln net.Listener, dial dialFunc, target string, logger *log.Logger) error {
	context.AfterFunc(ctx, func() { _ = ln.Close() })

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
			dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
			dst, err := dial(dialCtx, "tcp", target)
			cancel()
			if err != nil {
				logger.Printf("tcp forward %s -> %s: %v", ln.Addr(), target, err)
				return
			}
			defer dst.Close()
			cio.Pipe(src, dst)
		}()
	}
}

// remoteResolver leaves hostnames unresolved so the POP resolves them.
type remoteResolver struct{}

func (remoteResolver) Resolve(ctx context.Context, _ string) (context.Context, net.IP, error) {
	return ctx, nil, nil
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
