package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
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
	cmd.Flags().DurationVar(&opts.RefreshInterval, "refresh-interval", defaultRefreshInterval, "interval for refreshing POP lists and user attributes in memory")
	cmd.Flags().IntVar(&opts.MaxRetries, "max-retries", defaultMaxRetries, "maximum consecutive reconnect retries per tunnel before closing its listeners")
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
			prev, err := loadAuth(*authPath)
			if errors.Is(err, os.ErrNotExist) {
				prev = &Auth{}
			} else if err != nil {
				return err
			}
			opts.ControlServer = cmp.Or(opts.ControlServer, prev.ControlServer)
			opts.CorpCode = cmp.Or(opts.CorpCode, prev.CorpCode)
			opts.DeviceID = cmp.Or(opts.DeviceID, prev.DeviceID)
			opts.SourceID = cmp.Or(opts.SourceID, prev.SourceID)
			opts.Out = cmd.OutOrStdout()

			auth, err := runLoginFlow(cmd.Context(), opts)
			if err != nil {
				return err
			}
			if err := saveAuth(*authPath, auth); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Saved auth to %s (%s)\n", *authPath, auth.summary())
			return nil
		},
	}

	cmd.Flags().StringVar(&opts.ControlServer, "server", "", "control-plane URL, e.g. https://ztna.example.com:8443")
	cmd.Flags().StringVar(&opts.CorpCode, "corp", "", "enterprise corp code")
	cmd.Flags().StringVar(&opts.DeviceID, "device-id", "", "device ID UUID (reuses existing auth or generates one)")
	cmd.Flags().StringVar(&opts.SourceID, "source-id", "", "identity source ID (auto-selected when unique)")
	cmd.Flags().DurationVar(&opts.Timeout, "timeout", 5*time.Minute, "maximum wait time for browser SSO completion")
	cmd.Flags().BoolVar(&opts.NoBrowser, "no-browser", false, "do not attempt to launch a local browser")
	return cmd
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
	AuthPath        string
	Specs           []listenSpec
	RefreshInterval time.Duration
	MaxRetries      int
	UpstreamProxy   string
	Verbose         bool

	// Test hooks; zero values use production defaults.
	minBackoff     time.Duration
	maxBackoff     time.Duration
	stableDuration time.Duration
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
