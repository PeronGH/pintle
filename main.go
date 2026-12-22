package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	chclient "github.com/jpillora/chisel/client"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:1080", "local mixed SOCKS5 + HTTP proxy address (empty disables)")
	server := flag.String("server", "", "Yunshu POP URL, for example https://pop.example.com:2117")
	line := flag.String("line", "ia", "tunnel line: ia or pa")
	tokenFile := flag.String("token-file", "", "path to file containing the control-plane JWT")
	userAttrFile := flag.String("user-attr-file", "", "optional JSON file for SSH user_attr request")
	fingerprint := flag.String("fingerprint", "", "optional POP SSH host key SHA-256 fingerprint")
	sni := flag.String("sni", "", "TLS ServerName override (defaults to sp.eagleyun.cn)")
	host := flag.String("host", "", "optional HTTP Host header override")
	tlsCA := flag.String("tls-ca", "", "optional root CA PEM bundle")
	tlsSkipVerify := flag.Bool("tls-skip-verify", false, "skip TLS certificate verification")
	upstreamProxy := flag.String("proxy", "", "optional HTTP or SOCKS5 proxy URL to reach the POP")
	keepAlive := flag.Duration("keepalive", 10*time.Second, "SSH keepalive ping interval (0 disables)")
	verbose := flag.Bool("v", false, "enable verbose logging")
	var remotes []string
	flag.Func("remote", "additional direct Chisel TCP remote, for example 127.0.0.1:18080:example.com:443 (repeatable)", func(value string) error {
		remotes = append(remotes, value)
		return nil
	})
	flag.Parse()

	if *server == "" {
		fatal(errors.New("-server is required"))
	}
	if *tokenFile == "" {
		fatal(errors.New("-token-file is required"))
	}
	token, err := os.ReadFile(*tokenFile)
	if err != nil {
		fatal(err)
	}
	var userAttr json.RawMessage
	if *userAttrFile != "" {
		userAttr, err = os.ReadFile(*userAttrFile)
		if err != nil {
			fatal(err)
		}
	}

	var (
		mixedLn   net.Listener
		socksAddr string
	)
	if *listen != "" {
		mixedLn, err = net.Listen("tcp", *listen)
		if err != nil {
			fatal(fmt.Errorf("listen %s: %w", *listen, err))
		}
		defer mixedLn.Close()
		socksAddr, err = reserveLoopbackAddr()
		if err != nil {
			fatal(err)
		}
		remotes = append(remotes, socksAddr+":socks")
	}

	headers := http.Header{}
	if *host != "" {
		headers.Set("Host", *host)
	}
	client, err := chclient.NewClient(&chclient.Config{
		Server:        *server,
		Fingerprint:   *fingerprint,
		KeepAlive:     *keepAlive,
		MaxRetryCount: -1,
		Proxy:         *upstreamProxy,
		Remotes:       remotes,
		Headers:       headers,
		TLS: chclient.TLSConfig{
			SkipVerify: *tlsSkipVerify,
			CA:         *tlsCA,
			ServerName: *sni,
		},
		Yunshu: &chclient.YunshuConfig{
			Token:    strings.TrimSpace(string(token)),
			Line:     *line,
			UserAttr: userAttr,
		},
		Verbose: *verbose,
	})
	if err != nil {
		fatal(err)
	}
	client.Debug = *verbose

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := client.Start(ctx); err != nil {
		fatal(err)
	}

	errCh := make(chan error, 2)
	go func() { errCh <- client.Wait() }()

	if mixedLn != nil {
		mp := newMixedProxy(socksAddr, *verbose)
		log.Printf("mixed proxy listening on %s (SOCKS5 + HTTP CONNECT)", mixedLn.Addr())
		go func() { errCh <- mp.serve(ctx, mixedLn) }()
	}

	if err := <-errCh; err != nil && ctx.Err() == nil {
		stop()
		_ = client.Close()
		fatal(err)
	}
	stop()
	_ = client.Close()
}

func reserveLoopbackAddr() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr, nil
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
