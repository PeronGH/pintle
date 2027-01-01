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
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	chclient "github.com/PeronGH/chisel/client"
	"github.com/spf13/cobra"
	"golang.org/x/sync/errgroup"
)

func main() {
	signals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) { // nohup
		signals = append(signals, syscall.SIGHUP)
	}
	ctx, stop := signal.NotifyContext(context.Background(), signals...)
	defer stop()
	if err := newRootCmd().ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var authPath string

	rootCmd := &cobra.Command{
		Use:           "pintle",
		Short:         "Unofficial EagleCloud Yunshu CLI client and mixed SOCKS5/HTTP proxy",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.PersistentFlags().StringVar(&authPath, "auth", defaultAuthPath(), "path to auth JSON file")
	rootCmd.AddCommand(newListenCmd(&authPath), newTrayCmd(&authPath), newPingCmd(&authPath), newLoginCmd(&authPath), newWhoamiCmd(&authPath), newDeviceCmd(&authPath), newPortalCmd(&authPath), newServersCmd(&authPath), newRulesCmd(&authPath), newNACCmd(&authPath))
	return rootCmd
}

func newListenCmd(authPath *string) *cobra.Command {
	var opts listenOptions

	cmd := &cobra.Command{
		Use:   "listen <listen>=<target>[+<target>...][/<remote>]...",
		Short: "Listen on local ports forwarding over Yunshu POP tunnels",
		Long: `Listen on one or more local ports (TCP and UDP) forwarding over Yunshu POP tunnels.

Each argument has the form <listen>=<target>[+<target>...][/<remote>]:
  <listen>  local port (e.g. 1080 -> 127.0.0.1:1080), host:port, or "system"
  <target>  <line>[:<groups>][@<server>], or "direct" to bypass the tunnels
  <line>    tunnel line: ia, ga, or pa
  <groups>  optional comma-separated PA connection group names or IDs (pa only)
  <server>  optional POP server override (defaults to fastest TLS handshake)
  <remote>  optional host:port for direct TCP+UDP forwarding (omit for mixed SOCKS5+HTTP proxy with UDP associate)

Equal targets reuse a single tunnel.

With several targets, each takes what its line's rules cover (see "pintle rules"), in order,
and the last one takes everything else. The rules are loaded once at startup:
  - A target is taken if redirect_nets or acc_apps cover it and ignore_nets or bypass_apps do not.
    Other rules have no effect, so ga takes only its acc_apps unless it comes last.
  - Domain rules need the client to send host names (e.g. socks5h), and IP rules only match
    literal addresses, because pintle does not resolve names to match rules.

"system" listens on ` + systemProxyAddr + ` and registers it as the current user's system proxy.
On exit the system proxy is turned off; earlier settings are not restored. If pintle was
killed, run it again to replace or clear what it left behind. macOS needs an admin account.`,
		Example: `  pintle listen 1080=ga 1081=pa
  pintle listen system=pa+ga
  pintle listen system=pa:us+direct 1081=ga
  pintle listen 1081=pa 1082=pa:us 1083=pa:hk
  pintle listen 0.0.0.0:1080=ga@198.51.100.10:2115 18080=pa/app.internal:443`,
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
		Use:   "ping <line>[:<groups>][@<server>] <host>",
		Short: "Send ICMPv4 echo requests through a Yunshu POP tunnel",
		Example: `  pintle ping ga 8.8.8.8
  pintle ping pa app.internal -c 4
  pintle ping ia@198.51.100.10:2115 dns.google`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			target, err := parseTunnelTarget(args[0])
			if err != nil {
				return err
			}
			host := strings.TrimSpace(args[1])
			if host == "" || strings.ContainsAny(host, ", \t\r\n") {
				return fmt.Errorf("invalid host %q", args[1])
			}
			opts.AuthPath = *authPath
			opts.Target = target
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

func newWhoamiCmd(authPath *string) *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Verify saved credentials and show the logged-in user",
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
			info, err := cc.fetchUserInfo(cmd.Context())
			if err != nil {
				return err
			}
			var depts []string
			for _, d := range info.Departments {
				if name := strings.TrimSpace(d.Name); name != "" {
					depts = append(depts, name)
				}
			}

			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			rows := [][2]string{
				{"User", cmp.Or(strings.TrimSpace(info.DisplayName), strings.TrimSpace(info.UserName), strings.TrimSpace(info.EmployeeName))},
				{"Email", strings.TrimSpace(info.Email)},
				{"Mobile", strings.TrimSpace(info.Mobile)},
				{"Employee", strings.TrimSpace(info.EmployeeID)},
				{"Department", strings.Join(depts, ", ")},
				{"Corp", auth.CorpCode},
				{"Server", auth.ControlServer},
				{"Device", auth.DeviceID},
			}
			for _, row := range rows {
				if row[1] != "" {
					fmt.Fprintf(tw, "%s:\t%s\n", row[0], row[1])
				}
			}
			return tw.Flush()
		},
	}
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func newDeviceCmd(authPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "device",
		Short: "Show how the control plane sees this device (raw JSON)",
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
				wg      sync.WaitGroup
				attr    json.RawMessage
				attrErr error
				terms   []json.RawMessage
				termErr error
			)
			wg.Go(func() { attr, attrErr = cc.fetchUserAttr(cmd.Context()) })
			wg.Go(func() { terms, termErr = cc.fetchTerminals(cmd.Context()) })
			wg.Wait()

			if attrErr != nil && termErr != nil {
				return errors.Join(attrErr, termErr)
			}
			if err := errors.Join(attrErr, termErr); err != nil {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning:", err)
			}
			out := struct {
				Attributes json.RawMessage `json:"attributes,omitempty"`
				Terminal   json.RawMessage `json:"terminal,omitempty"`
			}{
				Attributes: attr,
				Terminal:   selectSelfTerminal(terms, cc.deviceID),
			}
			return writeJSON(cmd.OutOrStdout(), out)
		},
	}

	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List all devices registered to the account (raw JSON)",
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
			terms, err := cc.fetchTerminals(cmd.Context())
			if err != nil {
				return err
			}
			if terms == nil {
				terms = []json.RawMessage{}
			}
			return writeJSON(cmd.OutOrStdout(), terms)
		},
	})
	return cmd
}

func newPortalCmd(authPath *string) *cobra.Command {
	var noBrowser bool

	cmd := &cobra.Command{
		Use:   "portal",
		Short: "Open an enterprise web portal page with a one-time SSO link",
	}
	cmd.PersistentFlags().BoolVar(&noBrowser, "no-browser", false, "print the URL without launching a local browser")

	for _, p := range [][2]string{
		{"workbench", "Open the application workbench"},
		{"software", "Open the enterprise software center"},
		{"permission", "Open the permission request page"},
		{"isolation", "Open the file isolation box page"},
		{"guest", "Open the guest access application page"},
	} {
		name := p[0]
		cmd.AddCommand(&cobra.Command{
			Use:   name,
			Short: p[1],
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
				urls, err := cc.fetchPortalURLs(cmd.Context())
				if err != nil {
					return err
				}
				target := urls.page(name)
				if target == "" {
					return fmt.Errorf("control plane did not return a URL for portal page %q", name)
				}
				fmt.Fprintln(cmd.OutOrStdout(), target)
				if !noBrowser {
					openBrowser(target)
				}
				return nil
			},
		})
	}
	return cmd
}

func newServersCmd(authPath *string) *cobra.Command {
	return &cobra.Command{
		Use:   "servers",
		Short: "List available IA, GA, and PA POP servers and PA connection groups",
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
			configs, err := cc.fetchLines(cmd.Context(), tunnelLines)
			if len(configs) == 0 {
				return err
			}
			if err != nil {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning:", err)
			}

			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "LINE\tSERVER\tCLUSTER\tREGION")
			for _, line := range tunnelLines {
				for _, p := range configs[line].POPs {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", line, p.Server, cmp.Or(p.Cluster, "-"), cmp.Or(p.Region, "-"))
				}
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			if groups := configs["pa"].ConnGroups; len(groups) > 0 {
				fmt.Fprintln(tw, "\nPA GROUP\tTYPE\tREGION\tID")
				for _, g := range groups {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", g.Name, cmp.Or(g.Type, "-"), cmp.Or(g.Region, "-"), g.GroupID)
				}
			}
			return tw.Flush()
		},
	}
}

func newRulesCmd(authPath *string) *cobra.Command {
	return &cobra.Command{
		Use:       "rules [ia|ga|pa]...",
		Short:     "Fetch routing and bypass rules from the control plane (all lines by default)",
		Args:      cobra.OnlyValidArgs,
		ValidArgs: tunnelLines,
		RunE: func(cmd *cobra.Command, lines []string) error {
			if len(lines) == 0 {
				lines = tunnelLines
			}
			auth, err := loadAuth(*authPath)
			if err != nil {
				return err
			}
			cc, err := auth.controlClient()
			if err != nil {
				return err
			}
			configs, err := cc.fetchLines(cmd.Context(), lines)
			if len(configs) == 0 {
				return err
			}
			if err != nil {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning:", err)
			}
			rules := make(map[string]rawRules, len(configs))
			for line, cfg := range configs {
				rules[line] = cfg.Rules
			}
			return writeJSON(cmd.OutOrStdout(), rules)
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
			return writeJSON(cmd.OutOrStdout(), profile)
		},
	}

	cmd.Flags().StringVar(&accountVersion, "account-version", "", "optional account_version query parameter (e.g. v2)")
	return cmd
}

// tunnelTarget identifies a tunnel. Listeners with equal targets share one.
type tunnelTarget struct {
	Line   string
	Groups string // comma-separated PA connection group names or IDs
	Server string
}

func (t tunnelTarget) String() string {
	if t.Groups == "" {
		return t.Line
	}
	return t.Line + ":" + t.Groups
}

type tunnelOptions struct {
	AuthPath      string
	UpstreamProxy string
	Verbose       bool
	OnConnState   func(line string, pop POP, connected bool, err error) // optional
}

// systemListen is the listen address that registers the listener as the system proxy.
const systemListen = "system"

// systemProxyAddr is where systemListen listens. Its port is unassigned by IANA and below
// the ranges that systems pick ephemeral ports from.
const systemProxyAddr = "127.0.0.1:17468"

// directLine is the listen target that bypasses the tunnels.
const directLine = "direct"

// targetChain lists where a listener sends traffic: each target takes what its
// line's rules cover, and the last one takes the rest.
type targetChain []tunnelTarget

func (c targetChain) String() string {
	names := make([]string, len(c))
	for i, target := range c {
		names[i] = target.String()
	}
	return strings.Join(names, "+")
}

type listenSpec struct {
	Listen  string // host:port or systemListen
	Targets targetChain
	Remote  string
}

type listenOptions struct {
	tunnelOptions
	Specs []listenSpec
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
		return listenSpec{}, fmt.Errorf("invalid spec %q (expected <listen>=<target>[+<target>...][/<remote>])", raw)
	}
	listenAddr, err := parseListenAddr(listenPart)
	if err != nil {
		return listenSpec{}, fmt.Errorf("invalid spec %q: %w", raw, err)
	}

	// The remote starts at the first slash after any server URL's "://".
	hostStart := 0
	if i := strings.LastIndex(rhs, "://"); i >= 0 {
		hostStart = i + len("://")
	}
	chain, remote := rhs, ""
	if i := strings.IndexByte(rhs[hostStart:], '/'); i >= 0 {
		chain, remote = rhs[:hostStart+i], rhs[hostStart+i+1:]
		if remote == "" {
			return listenSpec{}, fmt.Errorf("invalid spec %q: empty remote target", raw)
		}
	}

	targets, err := parseTargetChain(chain)
	if err != nil {
		return listenSpec{}, fmt.Errorf("invalid spec %q: %w", raw, err)
	}
	if remote != "" {
		if listenAddr == systemListen {
			return listenSpec{}, fmt.Errorf("invalid spec %q: the system proxy cannot have a remote target", raw)
		}
		host, port, err := net.SplitHostPort(remote)
		if err != nil || host == "" || port == "" {
			return listenSpec{}, fmt.Errorf("invalid spec %q: invalid remote %q (expected host:port)", raw, remote)
		}
	}
	return listenSpec{
		Listen:  listenAddr,
		Targets: targets,
		Remote:  remote,
	}, nil
}

func parseTargetChain(raw string) (targetChain, error) {
	parts := strings.Split(raw, "+")
	chain := make(targetChain, len(parts))
	for i, part := range parts {
		if part == directLine {
			if i < len(parts)-1 {
				return nil, fmt.Errorf("%q takes all remaining traffic, so it must come last", directLine)
			}
			chain[i].Line = directLine
			continue
		}
		var err error
		if chain[i], err = parseTunnelTarget(part); err != nil {
			return nil, err
		}
	}
	return chain, nil
}

func parseTunnelTarget(raw string) (tunnelTarget, error) {
	linePart, server, hasServer := strings.Cut(raw, "@")
	line, groups, hasGroups := strings.Cut(strings.TrimSpace(linePart), ":")
	if !slices.Contains(tunnelLines, line) {
		return tunnelTarget{}, fmt.Errorf("unsupported line %q (expected ia, ga, or pa)", line)
	}
	if hasGroups {
		if line != "pa" {
			return tunnelTarget{}, fmt.Errorf("connection groups are only supported on line \"pa\", not %q", line)
		}
		if slices.Contains(strings.Split(groups, ","), "") {
			return tunnelTarget{}, fmt.Errorf("empty connection group in %q", linePart)
		}
	}
	target := tunnelTarget{Line: line, Groups: groups}
	if !hasServer {
		return target, nil
	}
	server = strings.TrimRight(strings.TrimSpace(server), "/")
	if server == "" {
		return tunnelTarget{}, errors.New("empty POP server after '@'")
	}
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	if _, err := popDialAddr(server); err != nil {
		return tunnelTarget{}, err
	}
	target.Server = server
	return target, nil
}

func parseListenAddr(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("empty listen address")
	}
	if raw == systemListen {
		return raw, nil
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
	type boundListener struct {
		ln   net.Listener
		udp  *net.UDPConn
		out  routes
		spec listenSpec
	}
	bound := make([]boundListener, 0, len(opts.Specs))
	defer func() {
		for _, b := range bound {
			_ = b.ln.Close()
			_ = b.udp.Close()
		}
	}()
	var targets []tunnelTarget
	for _, spec := range opts.Specs {
		addr := spec.Listen
		if addr == systemListen {
			addr = systemProxyAddr
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		tcpAddr := ln.Addr().(*net.TCPAddr)
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: tcpAddr.IP, Port: tcpAddr.Port, Zone: tcpAddr.Zone})
		if err != nil {
			_ = ln.Close()
			return err
		}
		bound = append(bound, boundListener{ln: ln, udp: udpConn, spec: spec})
		if spec.Listen == systemListen {
			// Clear what a killed run left behind now, in case this one fails to start.
			// Holding the port rules out that it belongs to a live run.
			if err := clearSystemProxy(); err != nil {
				return fmt.Errorf("clear system proxy: %w", err)
			}
		}
		for _, target := range spec.Targets {
			if target.Line != directLine && !slices.Contains(targets, target) {
				targets = append(targets, target)
			}
		}
	}
	clients, err := newTunnelClients(ctx, opts.tunnelOptions, targets)
	if err != nil {
		return err
	}

	for i, spec := range opts.Specs {
		out := make(routes, len(spec.Targets))
		for i, target := range spec.Targets {
			if target.Line == directLine {
				out[i] = directRoute
				continue
			}
			client := clients[slices.Index(targets, target)]
			out[i] = route{dial: client.DialContext, listenPacket: client.ListenPacket}
			if i == len(out)-1 {
				continue // takes the rest whatever its rules
			}
			if out[i].rules, err = client.rules.parse(); err != nil {
				return fmt.Errorf("parse %s rules: %w", target.Line, err)
			}
		}
		bound[i].out = out
	}

	logger := log.New(io.Discard, "", 0)
	if opts.Verbose {
		logger = log.Default()
	}

	g, ctx := errgroup.WithContext(ctx)
	for _, b := range bound {
		if b.spec.Remote == "" {
			log.Printf("listening on %s (%s, SOCKS5+HTTP, TCP+UDP)", b.ln.Addr(), b.spec.Targets)
			g.Go(func() error {
				return serveMixedProxy(ctx, b.ln, b.udp, b.out, logger)
			})
		} else {
			log.Printf("listening on %s -> %s (%s, TCP+UDP)", b.ln.Addr(), b.spec.Remote, b.spec.Targets)
			g.Go(func() error {
				return serveForward(ctx, b.ln, b.udp, b.out, b.spec.Remote, logger)
			})
		}
	}
	for _, client := range clients {
		if err := client.Start(ctx); err != nil {
			return err
		}
		g.Go(client.Wait)
	}
	for _, b := range bound {
		if b.spec.Listen == systemListen {
			g.Go(func() error {
				return holdSystemProxy(ctx, b.ln.Addr().String())
			})
		}
	}
	return g.Wait()
}

// holdSystemProxy keeps addr registered as the system proxy until ctx is done.
func holdSystemProxy(ctx context.Context, addr string) error {
	if err := setSystemProxy(addr); err != nil {
		return errors.Join(fmt.Errorf("set system proxy: %w", err), clearSystemProxy())
	}
	log.Printf("system proxy set to %s", addr)
	<-ctx.Done()
	if err := clearSystemProxy(); err != nil {
		return fmt.Errorf("clear system proxy: %w", err)
	}
	log.Print("system proxy cleared")
	return nil
}

type tunnelClient struct {
	*chclient.Client
	rules rawRules
}

// newTunnelClients returns an unstarted client for each target.
func newTunnelClients(ctx context.Context, opts tunnelOptions, targets []tunnelTarget) ([]tunnelClient, error) {
	auth, err := loadAuth(opts.AuthPath)
	if err != nil {
		return nil, err
	}
	cc, err := auth.controlClient()
	if err != nil {
		return nil, err
	}

	lines := make([]string, len(targets))
	for i, target := range targets {
		lines[i] = target.Line
	}
	slices.Sort(lines)
	lines = slices.Compact(lines)

	var (
		userAttr json.RawMessage
		configs  map[string]lineConfig
	)
	g, fetchCtx := errgroup.WithContext(ctx)
	g.Go(func() (err error) {
		userAttr, err = cc.fetchUserAttr(fetchCtx)
		return err
	})
	g.Go(func() (err error) {
		configs, err = cc.fetchLines(fetchCtx, lines)
		return err
	})
	if err := g.Wait(); err != nil {
		return nil, err
	}

	clients := make([]tunnelClient, len(targets))
	for i, target := range targets {
		cfg := configs[target.Line]
		client, err := newTunnelClient(cc, opts, target, cfg, userAttr)
		if err != nil {
			return nil, err
		}
		clients[i] = tunnelClient{client, cfg.Rules}
	}
	return clients, nil
}

func newTunnelClient(cc *controlClient, opts tunnelOptions, target tunnelTarget, cfg lineConfig, userAttr json.RawMessage) (*chclient.Client, error) {
	extraInfo, err := connGroupsExtraInfo(target.Groups, cfg.ConnGroups)
	if err != nil {
		return nil, err
	}
	pop, err := selectPOP(cfg.POPs, target.Line, target.Server)
	if err != nil {
		return nil, err
	}
	var dialTLS dialFunc
	if target.Server == "" && opts.UpstreamProxy == "" {
		// Chisel calls this for every (re)connect, so each one races the latest POPs.
		dialTLS = func(ctx context.Context, _, _ string) (net.Conn, error) {
			if latest, err := cc.fetchLine(ctx, target.Line); err == nil && len(latest.POPs) > 0 {
				cfg = latest
			}
			winner, conn, err := racePOPs(ctx, cfg.POPs)
			if err == nil {
				pop = winner
				log.Printf("%s: connecting via %s", target, pop.Server)
			}
			return conn, err
		}
	}
	client, err := chclient.NewClient(&chclient.Config{
		Server:           pop.Server,
		KeepAlive:        10 * time.Second,
		MaxRetryCount:    -1,
		MaxRetryInterval: 5 * time.Second,
		Proxy:            opts.UpstreamProxy,
		DialTLSContext:   dialTLS,
		OnConnState: func(connected bool, err error) {
			if opts.OnConnState != nil {
				opts.OnConnState(target.Line, pop, connected, err)
			}
		},
		TLS: chclient.TLSConfig{
			SkipVerify: true,
		},
		Yunshu: &chclient.YunshuConfig{
			Token:     cc.token,
			Line:      target.Line,
			UserAttr:  userAttr,
			ExtraInfo: extraInfo,
		},
	})
	if err != nil {
		return nil, err
	}
	client.Debug = opts.Verbose
	return client, nil
}
