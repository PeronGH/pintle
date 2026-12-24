package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	chclient "github.com/jpillora/chisel/client"
	"github.com/spf13/cobra"
	"golang.org/x/sync/errgroup"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := newRootCmd().ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var authPath string

	rootCmd := &cobra.Command{
		Use:           "yunshu",
		Short:         "EagleCloud Yunshu CLI client and mixed SOCKS5/HTTP proxy",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.PersistentFlags().StringVar(&authPath, "auth", defaultAuthFile, "path to auth JSON file")
	rootCmd.AddCommand(newListenCmd(&authPath), newPingCmd(&authPath), newLoginCmd(&authPath), newServersCmd(&authPath), newNACCmd(&authPath))
	return rootCmd
}

func newListenCmd(authPath *string) *cobra.Command {
	var opts listenOptions

	cmd := &cobra.Command{
		Use:   "listen <listen>=<line>[@<server>][/<remote>]...",
		Short: "Listen on local ports forwarding over Yunshu POP tunnels",
		Long: `Listen on one or more local ports (TCP and UDP) forwarding over Yunshu POP tunnels.

Each argument has the form <listen>=<line>[@<server>][/<remote>]:
  <listen>  local port (e.g. 1080 -> 127.0.0.1:1080) or host:port
  <line>    tunnel line: ia, ga, or pa
  <server>  optional POP server override (defaults to fastest TLS handshake)
  <remote>  optional host:port for direct TCP+UDP forwarding (omit for mixed SOCKS5+HTTP proxy with UDP associate)

Listeners sharing the same <line> and <server> reuse a single tunnel.`,
		Example: `  yunshu listen 1080=ga 1081=pa
  yunshu listen 0.0.0.0:1080=ga@198.51.100.10:2115 1081=pa
  yunshu listen 1081=pa 18080=pa/app.internal:443`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			specs, err := parseListenSpecs(args)
			if err != nil {
				return err
			}
			opts.AuthPath = *authPath
			opts.Specs = specs
			return runListen(cmd.Context(), opts)
		},
	}

	cmd.Flags().StringVar(&opts.UpstreamProxy, "proxy", "", "optional HTTP or SOCKS5 proxy URL to reach POPs")
	cmd.Flags().BoolVarP(&opts.Verbose, "verbose", "v", false, "enable verbose logging")
	return cmd
}

func newPingCmd(authPath *string) *cobra.Command {
	var opts pingOptions

	cmd := &cobra.Command{
		Use:   "ping <line>[@<server>] <host>",
		Short: "Send ICMPv4 echo requests through a Yunshu POP tunnel",
		Example: `  yunshu ping ga 8.8.8.8
  yunshu ping pa app.internal -c 4
  yunshu ping ia@198.51.100.10:2115 dns.google`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			line, server, err := parseLineServer(args[0])
			if err != nil {
				return err
			}
			host := strings.TrimSpace(args[1])
			if host == "" || strings.ContainsAny(host, ", \t\r\n") {
				return fmt.Errorf("invalid host %q", args[1])
			}
			opts.AuthPath = *authPath
			opts.Line = line
			opts.Server = server
			opts.Host = host
			opts.Out = cmd.OutOrStdout()
			return runPing(cmd.Context(), opts)
		},
	}

	cmd.Flags().IntVarP(&opts.Count, "count", "c", 0, "stop after sending count packets (0 for unlimited)")
	cmd.Flags().DurationVarP(&opts.Interval, "interval", "i", time.Second, "wait interval between sending packets")
	cmd.Flags().DurationVarP(&opts.Timeout, "timeout", "W", 3*time.Second, "time to wait for replies after the last packet")
	cmd.Flags().StringVar(&opts.UpstreamProxy, "proxy", "", "optional HTTP or SOCKS5 proxy URL to reach POPs")
	cmd.Flags().BoolVarP(&opts.Verbose, "verbose", "v", false, "enable verbose logging")
	return cmd
}

func newLoginCmd(authPath *string) *cobra.Command {
	var opts loginOptions

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate via browser SSO and write auth JSON",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts.Out = cmd.OutOrStdout()
			return runLogin(cmd.Context(), *authPath, opts)
		},
	}

	cmd.Flags().StringVar(&opts.ControlServer, "server", "", "control-plane URL, e.g. https://ztna.example.com:8443")
	cmd.Flags().StringVar(&opts.CorpCode, "corp", "", "enterprise corp code")
	cmd.Flags().StringVar(&opts.DeviceID, "device-id", "", "device ID UUID (reuses existing auth or generates one)")
	cmd.Flags().StringVar(&opts.SourceID, "source-id", "", "identity source ID (auto-selected when unique)")
	cmd.Flags().DurationVar(&opts.Timeout, "timeout", 5*time.Minute, "maximum wait time for browser SSO completion")
	cmd.Flags().BoolVar(&opts.NoBrowser, "no-browser", false, "do not attempt to launch a local browser")
	cmd.Flags().BoolVarP(&opts.Force, "force", "f", false, "force a fresh browser SSO login even if existing auth is valid")
	return cmd
}

func runLogin(ctx context.Context, authPath string, opts loginOptions) error {
	prev, err := loadAuth(authPath)
	if errors.Is(err, os.ErrNotExist) {
		prev = &Auth{}
	} else if err != nil {
		return err
	}
	opts.ControlServer = cmp.Or(opts.ControlServer, prev.ControlServer)
	opts.CorpCode = cmp.Or(opts.CorpCode, prev.CorpCode)
	opts.DeviceID = cmp.Or(opts.DeviceID, prev.DeviceID)
	opts.SourceID = cmp.Or(opts.SourceID, prev.SourceID)

	if !opts.Force && prev.Token != "" {
		cc, err := newControlClient(opts.ControlServer, opts.DeviceID, prev.Token)
		if err != nil {
			return err
		}
		target := Auth{ControlServer: cc.baseURL, CorpCode: opts.CorpCode, SourceID: opts.SourceID, DeviceID: opts.DeviceID, Token: prev.Token}
		if target == *prev {
			if _, err := cc.fetchUserAttr(ctx); err == nil {
				fmt.Fprintf(opts.Out, "Reusing valid auth from %s (%s)\n", authPath, prev.summary())
				return nil
			}
		}
	}

	auth, err := runLoginFlow(ctx, opts)
	if err != nil {
		return err
	}
	if err := saveAuth(authPath, auth); err != nil {
		return err
	}
	fmt.Fprintf(opts.Out, "Saved auth to %s (%s)\n", authPath, auth.summary())
	return nil
}

func newServersCmd(authPath *string) *cobra.Command {
	return &cobra.Command{
		Use:   "servers",
		Short: "List available IA/GA and PA POP servers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			auth, err := loadAuth(*authPath)
			if err != nil {
				return err
			}
			cc, err := auth.controlClient()
			if err != nil {
				return err
			}
			var (
				ia, pa       []POP
				iaErr, paErr error
				wg           sync.WaitGroup
			)
			wg.Go(func() { ia, iaErr = cc.fetchIAAndGAPOPs(cmd.Context()) })
			wg.Go(func() { pa, paErr = cc.fetchPAPOPs(cmd.Context()) })
			wg.Wait()
			if iaErr != nil && paErr != nil {
				return errors.Join(iaErr, paErr)
			}
			for _, err := range []error{iaErr, paErr} {
				if err != nil {
					fmt.Fprintln(cmd.ErrOrStderr(), "warning:", err)
				}
			}

			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "LINE\tSERVER\tCLUSTER\tREGION")
			writeRows := func(line string, pops []POP) {
				for _, p := range pops {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", line, p.Server, cmp.Or(p.Cluster, "-"), cmp.Or(p.Region, "-"))
				}
			}
			writeRows("ia/ga", ia)
			writeRows("pa", pa)
			return tw.Flush()
		},
	}
}

func newNACCmd(authPath *string) *cobra.Command {
	var accountVersion string

	cmd := &cobra.Command{
		Use:   "nac",
		Short: "Fetch 802.1X (NAC) wired and Wi-Fi connection profiles",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			auth, err := loadAuth(*authPath)
			if err != nil {
				return err
			}
			cc, err := auth.controlClient()
			if err != nil {
				return err
			}
			profile, err := cc.fetchNACProfile(cmd.Context(), accountVersion)
			if err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(profile)
		},
	}

	cmd.Flags().StringVar(&accountVersion, "account-version", "", "optional account_version query parameter (e.g. v2)")
	return cmd
}

type listenSpec struct {
	Listen string
	Line   string
	Server string
	Remote string
}

type listenOptions struct {
	AuthPath      string
	Specs         []listenSpec
	UpstreamProxy string
	Verbose       bool
}

type tunnelKey struct {
	line   string
	server string
}

func parseListenSpecs(args []string) ([]listenSpec, error) {
	specs := make([]listenSpec, 0, len(args))
	seen := make(map[string]struct{}, len(args))
	for _, raw := range args {
		spec, err := parseListenSpec(raw)
		if err != nil {
			return nil, err
		}
		if _, port, _ := net.SplitHostPort(spec.Listen); port != "0" {
			if _, dup := seen[spec.Listen]; dup {
				return nil, fmt.Errorf("duplicate listen address %q", spec.Listen)
			}
			seen[spec.Listen] = struct{}{}
		}
		specs = append(specs, spec)
	}
	return specs, nil
}

func parseListenSpec(raw string) (listenSpec, error) {
	listenPart, rhs, ok := strings.Cut(raw, "=")
	if !ok {
		return listenSpec{}, fmt.Errorf("invalid spec %q (expected <listen>=<line>[@<server>][/<remote>])", raw)
	}
	listenAddr, err := parseListenAddr(listenPart)
	if err != nil {
		return listenSpec{}, fmt.Errorf("invalid spec %q: %w", raw, err)
	}

	var targetPart, remote string
	if _, rest, hasAt := strings.Cut(rhs, "@"); hasAt {
		searchFrom := 0
		if i := strings.Index(rest, "://"); i >= 0 {
			searchFrom = i + 3
		}
		targetPart = rhs
		if rel := strings.IndexByte(rest[searchFrom:], '/'); rel >= 0 {
			idx := len(rhs) - len(rest) + searchFrom + rel
			targetPart = rhs[:idx]
			remote = rhs[idx+1:]
			if remote == "" {
				return listenSpec{}, fmt.Errorf("invalid spec %q: empty remote target", raw)
			}
		}
	} else {
		var hasSlash bool
		targetPart, remote, hasSlash = strings.Cut(rhs, "/")
		if hasSlash && remote == "" {
			return listenSpec{}, fmt.Errorf("invalid spec %q: empty remote target", raw)
		}
	}

	line, server, err := parseLineServer(targetPart)
	if err != nil {
		return listenSpec{}, fmt.Errorf("invalid spec %q: %w", raw, err)
	}
	if remote != "" {
		host, port, err := net.SplitHostPort(remote)
		if err != nil || host == "" || port == "" {
			return listenSpec{}, fmt.Errorf("invalid spec %q: invalid remote %q (expected host:port)", raw, remote)
		}
	}
	return listenSpec{
		Listen: listenAddr,
		Line:   line,
		Server: server,
		Remote: remote,
	}, nil
}

func parseLineServer(raw string) (line, server string, err error) {
	linePart, rest, hasAt := strings.Cut(raw, "@")
	line = strings.TrimSpace(linePart)
	switch line {
	case "ia", "ga", "pa":
	default:
		return "", "", fmt.Errorf("unsupported line %q (expected ia, ga, or pa)", line)
	}
	if !hasAt {
		return line, "", nil
	}
	server = strings.TrimRight(strings.TrimSpace(rest), "/")
	if server == "" {
		return "", "", errors.New("empty POP server after '@'")
	}
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	if _, err := popDialAddr(server); err != nil {
		return "", "", err
	}
	return line, server, nil
}

func parseListenAddr(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("empty listen address")
	}
	if port, err := strconv.Atoi(raw); err == nil {
		if port < 0 || port > 65535 {
			return "", fmt.Errorf("invalid port %q", raw)
		}
		return net.JoinHostPort("127.0.0.1", raw), nil
	}
	_, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", fmt.Errorf("invalid listen address %q: %w", raw, err)
	}
	if port, err := strconv.Atoi(portStr); err != nil || port < 0 || port > 65535 {
		return "", fmt.Errorf("invalid listen port %q", raw)
	}
	return raw, nil
}

func runListen(ctx context.Context, opts listenOptions) error {
	auth, err := loadAuth(opts.AuthPath)
	if err != nil {
		return err
	}
	cc, err := auth.controlClient()
	if err != nil {
		return err
	}

	type tunnelGroup struct {
		key    tunnelKey
		specs  []listenSpec
		client *chclient.Client
	}
	var (
		groups   []*tunnelGroup
		byKey    = make(map[tunnelKey]*tunnelGroup)
		needIAGA bool
		needPA   bool
	)
	for _, s := range opts.Specs {
		key := tunnelKey{line: s.Line, server: s.Server}
		grp, ok := byKey[key]
		if !ok {
			grp = &tunnelGroup{key: key}
			byKey[key] = grp
			groups = append(groups, grp)
			if s.Line == "pa" {
				needPA = true
			} else {
				needIAGA = true
			}
		}
		grp.specs = append(grp.specs, s)
	}

	var (
		userAttr json.RawMessage
		iaPOPs   []POP
		paPOPs   []POP
	)
	fetchGroup, fetchCtx := errgroup.WithContext(ctx)
	fetchGroup.Go(func() error {
		var err error
		userAttr, err = cc.fetchUserAttr(fetchCtx)
		return err
	})
	if needIAGA {
		fetchGroup.Go(func() error {
			var err error
			iaPOPs, err = cc.fetchIAAndGAPOPs(fetchCtx)
			return err
		})
	}
	if needPA {
		fetchGroup.Go(func() error {
			var err error
			paPOPs, err = cc.fetchPAPOPs(fetchCtx)
			return err
		})
	}
	if err := fetchGroup.Wait(); err != nil {
		return err
	}

	for _, grp := range groups {
		pops, fetchPOPs := iaPOPs, cc.fetchIAAndGAPOPs
		if grp.key.line == "pa" {
			pops, fetchPOPs = paPOPs, cc.fetchPAPOPs
		}
		grp.client, err = newTunnelClient(auth.Token, userAttr, grp.key.line, grp.key.server, opts.UpstreamProxy, opts.Verbose, pops, fetchPOPs)
		if err != nil {
			return err
		}
	}

	type boundListener struct {
		ln   net.Listener
		udp  *net.UDPConn
		spec listenSpec
		grp  *tunnelGroup
	}
	bound := make([]boundListener, 0, len(opts.Specs))
	closeBound := func() {
		for _, b := range bound {
			_ = b.ln.Close()
			_ = b.udp.Close()
		}
	}
	for _, grp := range groups {
		for _, spec := range grp.specs {
			ln, err := net.Listen("tcp", spec.Listen)
			if err != nil {
				closeBound()
				return err
			}
			tcpAddr := ln.Addr().(*net.TCPAddr)
			udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: tcpAddr.IP, Port: tcpAddr.Port, Zone: tcpAddr.Zone})
			if err != nil {
				_ = ln.Close()
				closeBound()
				return err
			}
			bound = append(bound, boundListener{ln: ln, udp: udpConn, spec: spec, grp: grp})
		}
	}

	logger := log.New(io.Discard, "", 0)
	if opts.Verbose {
		logger = log.Default()
	}

	g, ctx := errgroup.WithContext(ctx)
	for _, b := range bound {
		if b.spec.Remote == "" {
			log.Printf("listening on %s (%s, SOCKS5+HTTP, TCP+UDP)", b.ln.Addr(), b.grp.key.line)
			g.Go(func() error { return serveMixedProxy(ctx, b.ln, b.udp, b.grp.client.DialContext, logger) })
		} else {
			log.Printf("listening on %s -> %s (%s, TCP+UDP)", b.ln.Addr(), b.spec.Remote, b.grp.key.line)
			g.Go(func() error { return serveForward(ctx, b.ln, b.udp, b.grp.client.DialContext, b.spec.Remote, logger) })
		}
	}
	for _, grp := range groups {
		if err := grp.client.Start(ctx); err != nil {
			closeBound()
			return err
		}
		g.Go(grp.client.Wait)
	}
	return g.Wait()
}

func fetchTunnelConfig(ctx context.Context, cc *controlClient, line string) (json.RawMessage, []POP, func(context.Context) ([]POP, error), error) {
	fetchPOPs := cc.fetchIAAndGAPOPs
	if line == "pa" {
		fetchPOPs = cc.fetchPAPOPs
	}
	var (
		userAttr json.RawMessage
		pops     []POP
	)
	g, fetchCtx := errgroup.WithContext(ctx)
	g.Go(func() error {
		var err error
		userAttr, err = cc.fetchUserAttr(fetchCtx)
		return err
	})
	g.Go(func() error {
		var err error
		pops, err = fetchPOPs(fetchCtx)
		return err
	})
	if err := g.Wait(); err != nil {
		return nil, nil, nil, err
	}
	return userAttr, pops, fetchPOPs, nil
}

func newTunnelClient(token string, userAttr json.RawMessage, line, serverOverride, upstreamProxy string, verbose bool, pops []POP, fetchPOPs func(context.Context) ([]POP, error)) (*chclient.Client, error) {
	pop, err := selectPOP(pops, line, serverOverride)
	if err != nil {
		return nil, err
	}
	var dialTLS dialFunc
	if serverOverride == "" && upstreamProxy == "" {
		// Chisel calls this for every (re)connect, so each one races the latest POPs.
		dialTLS = func(ctx context.Context, _, _ string) (net.Conn, error) {
			if latest, err := fetchPOPs(ctx); err == nil && len(latest) > 0 {
				pops = latest
			}
			pop, conn, err := racePOPs(ctx, pops)
			if err == nil {
				log.Printf("%s: connecting via %s", line, pop.Server)
			}
			return conn, err
		}
	}
	client, err := chclient.NewClient(&chclient.Config{
		Server:           pop.Server,
		KeepAlive:        10 * time.Second,
		MaxRetryCount:    -1,
		MaxRetryInterval: 30 * time.Second,
		Proxy:            upstreamProxy,
		DialTLSContext:   dialTLS,
		TLS: chclient.TLSConfig{
			SkipVerify: true,
			ServerName: pop.SNI,
		},
		Yunshu: &chclient.YunshuConfig{
			Token:    token,
			Line:     line,
			UserAttr: userAttr,
		},
	})
	if err != nil {
		return nil, err
	}
	client.Debug = verbose
	return client, nil
}
