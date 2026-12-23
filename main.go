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
	rootCmd.AddCommand(newListenCmd(&authPath), newLoginCmd(&authPath), newServersCmd(&authPath), newNACCmd(&authPath))
	return rootCmd
}

func newListenCmd(authPath *string) *cobra.Command {
	var opts listenOptions

	cmd := &cobra.Command{
		Use:   "listen <listen>=<line>[@<server>][/<remote>]...",
		Short: "Listen on local ports forwarding over Yunshu POP tunnels",
		Long: `Listen on one or more local ports forwarding over Yunshu POP tunnels.

Each argument has the form <listen>=<line>[@<server>][/<remote>]:
  <listen>  local port (e.g. 1080 -> 127.0.0.1:1080) or host:port
  <line>    tunnel line: ia, ga, or pa
  <server>  optional POP server override (defaults to fastest TLS handshake)
  <remote>  optional host:port for direct TCP forwarding (omit for mixed SOCKS5+HTTP proxy)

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

func newLoginCmd(authPath *string) *cobra.Command {
	var (
		opts  loginOptions
		force bool
	)

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate via browser SSO and write auth JSON",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts.Out = cmd.OutOrStdout()
			return runLogin(cmd.Context(), *authPath, opts, force)
		},
	}

	cmd.Flags().StringVar(&opts.ControlServer, "server", "", "control-plane URL, e.g. https://ztna.example.com:8443")
	cmd.Flags().StringVar(&opts.CorpCode, "corp", "", "enterprise corp code")
	cmd.Flags().StringVar(&opts.DeviceID, "device-id", "", "device ID UUID (reuses existing auth or generates one)")
	cmd.Flags().StringVar(&opts.SourceID, "source-id", "", "identity source ID (auto-selected when unique)")
	cmd.Flags().DurationVar(&opts.Timeout, "timeout", 5*time.Minute, "maximum wait time for browser SSO completion")
	cmd.Flags().BoolVar(&opts.NoBrowser, "no-browser", false, "do not attempt to launch a local browser")
	cmd.Flags().BoolVarP(&force, "force", "f", false, "force a fresh browser SSO login even if existing auth is valid")
	return cmd
}

func runLogin(ctx context.Context, authPath string, opts loginOptions, force bool) error {
	opts.Out = cmp.Or[io.Writer](opts.Out, os.Stdout)
	prev, err := loadAuth(authPath)
	if errors.Is(err, os.ErrNotExist) {
		prev = &Auth{}
	} else if err != nil {
		return err
	}
	opts.ControlServer = cmp.Or(strings.TrimSpace(opts.ControlServer), prev.ControlServer)
	opts.CorpCode = cmp.Or(strings.TrimSpace(opts.CorpCode), prev.CorpCode)
	opts.DeviceID = cmp.Or(strings.TrimSpace(opts.DeviceID), prev.DeviceID)
	opts.SourceID = cmp.Or(strings.TrimSpace(opts.SourceID), prev.SourceID)

	if !force && strings.TrimSpace(prev.Token) != "" {
		if prevCC, ok := reusableAuthClient(prev, opts); ok {
			_, err := prevCC.fetchUserAttr(ctx)
			if err == nil {
				fmt.Fprintf(opts.Out, "Reusing valid auth from %s (%s)\n", authPath, prev.summary())
				return nil
			}
			if !isAuthError(err) {
				return err
			}
			cleared := *prev
			cleared.Token = ""
			if err := saveAuth(authPath, &cleared); err != nil {
				return err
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

func reusableAuthClient(prev *Auth, opts loginOptions) (*controlClient, bool) {
	if strings.TrimSpace(opts.CorpCode) != strings.TrimSpace(prev.CorpCode) ||
		strings.TrimSpace(opts.DeviceID) != strings.TrimSpace(prev.DeviceID) ||
		strings.TrimSpace(opts.SourceID) != strings.TrimSpace(prev.SourceID) {
		return nil, false
	}
	prevCC, err := prev.controlClient()
	if err != nil {
		return nil, false
	}
	targetCC, err := newControlClient(opts.ControlServer, opts.DeviceID, "")
	if err != nil || prevCC.baseURL != targetCC.baseURL {
		return nil, false
	}
	return prevCC, true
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

	var line, server, remote string
	if linePart, rest, hasAt := strings.Cut(rhs, "@"); hasAt {
		line = linePart
		searchFrom := 0
		if i := strings.Index(rest, "://"); i >= 0 {
			searchFrom = i + 3
		}
		server = rest
		if rel := strings.IndexByte(rest[searchFrom:], '/'); rel >= 0 {
			idx := searchFrom + rel
			server = rest[:idx]
			remote = rest[idx+1:]
			if remote == "" {
				return listenSpec{}, fmt.Errorf("invalid spec %q: empty remote target", raw)
			}
		}
		server = strings.TrimRight(strings.TrimSpace(server), "/")
		if server == "" {
			return listenSpec{}, fmt.Errorf("invalid spec %q: empty POP server after '@'", raw)
		}
		if !strings.Contains(server, "://") {
			server = "https://" + server
		}
		if _, err := popDialAddr(server); err != nil {
			return listenSpec{}, fmt.Errorf("invalid spec %q: %w", raw, err)
		}
	} else {
		var hasSlash bool
		line, remote, hasSlash = strings.Cut(rhs, "/")
		if hasSlash && remote == "" {
			return listenSpec{}, fmt.Errorf("invalid spec %q: empty remote target", raw)
		}
	}

	line = strings.TrimSpace(line)
	switch line {
	case "ia", "ga", "pa":
	default:
		return listenSpec{}, fmt.Errorf("invalid spec %q: unsupported line %q (expected ia, ga, or pa)", raw, line)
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
		pop, err := selectPOP(pops, grp.key.line, grp.key.server)
		if err != nil {
			return err
		}
		var dialTLS dialFunc
		if grp.key.server == "" && opts.UpstreamProxy == "" {
			// Chisel calls this for every (re)connect, so each one races the latest POPs.
			dialTLS = func(ctx context.Context, _, _ string) (net.Conn, error) {
				if latest, err := fetchPOPs(ctx); err == nil && len(latest) > 0 {
					pops = latest
				}
				pop, conn, err := racePOPs(ctx, pops)
				if err == nil {
					log.Printf("%s: connecting via %s", grp.key.line, pop.Server)
				}
				return conn, err
			}
		}
		grp.client, err = chclient.NewClient(&chclient.Config{
			Server:           pop.Server,
			KeepAlive:        10 * time.Second,
			MaxRetryCount:    -1,
			MaxRetryInterval: 30 * time.Second,
			Proxy:            opts.UpstreamProxy,
			DialTLSContext:   dialTLS,
			TLS: chclient.TLSConfig{
				SkipVerify: true,
				ServerName: pop.SNI,
			},
			Yunshu: &chclient.YunshuConfig{
				Token:    auth.Token,
				Line:     grp.key.line,
				UserAttr: userAttr,
			},
		})
		if err != nil {
			return err
		}
		grp.client.Debug = opts.Verbose
	}

	type boundListener struct {
		ln   net.Listener
		spec listenSpec
		grp  *tunnelGroup
	}
	bound := make([]boundListener, 0, len(opts.Specs))
	for _, grp := range groups {
		for _, spec := range grp.specs {
			ln, err := net.Listen("tcp", spec.Listen)
			if err != nil {
				for _, b := range bound {
					_ = b.ln.Close()
				}
				return err
			}
			bound = append(bound, boundListener{ln: ln, spec: spec, grp: grp})
		}
	}

	logger := log.New(io.Discard, "", 0)
	if opts.Verbose {
		logger = log.Default()
	}

	g, ctx := errgroup.WithContext(ctx)
	for _, b := range bound {
		if b.spec.Remote == "" {
			log.Printf("listening on %s (%s, SOCKS5+HTTP)", b.ln.Addr(), b.grp.key.line)
			g.Go(func() error { return serveMixedProxy(ctx, b.ln, b.grp.client.DialContext, logger) })
		} else {
			log.Printf("listening on %s -> %s (%s)", b.ln.Addr(), b.spec.Remote, b.grp.key.line)
			g.Go(func() error { return serveTCPForward(ctx, b.ln, b.grp.client.DialContext, b.spec.Remote, logger) })
		}
	}
	for _, grp := range groups {
		if err := grp.client.Start(ctx); err != nil {
			for _, b := range bound {
				_ = b.ln.Close()
			}
			return err
		}
		g.Go(grp.client.Wait)
	}
	return g.Wait()
}
