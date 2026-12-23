package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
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
	rootCmd.AddCommand(newConnectCmd(&authPath), newLoginCmd(&authPath), newServersCmd(&authPath), newNACCmd(&authPath))
	return rootCmd
}

func newConnectCmd(authPath *string) *cobra.Command {
	var opts connectOptions

	cmd := &cobra.Command{
		Use:   "connect",
		Short: "Connect to a POP tunnel and expose a local mixed SOCKS5/HTTP proxy",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts.AuthPath = *authPath
			return runConnect(cmd.Context(), opts)
		},
	}

	cmd.Flags().StringVar(&opts.Line, "line", "", "tunnel line: ia, ga, or pa (required)")
	cmd.Flags().StringVar(&opts.Listen, "listen", "127.0.0.1:1080", "local mixed SOCKS5 + HTTP proxy address (empty disables)")
	cmd.Flags().StringVar(&opts.Server, "server", "", "POP server override (defaults to fastest TLS handshake for --line)")
	cmd.Flags().StringArrayVar(&opts.Remotes, "remote", nil, "additional direct Chisel TCP remote, e.g. 127.0.0.1:18080:example.com:443 (repeatable)")
	cmd.Flags().StringVar(&opts.UpstreamProxy, "proxy", "", "optional HTTP or SOCKS5 proxy URL to reach the POP")
	cmd.Flags().BoolVarP(&opts.Verbose, "verbose", "v", false, "enable verbose logging")
	_ = cmd.MarkFlagRequired("line")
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

type connectOptions struct {
	AuthPath      string
	Listen        string
	Line          string
	Server        string
	Remotes       []string
	UpstreamProxy string
	Verbose       bool
}

func runConnect(ctx context.Context, opts connectOptions) error {
	auth, err := loadAuth(opts.AuthPath)
	if err != nil {
		return err
	}
	cc, err := auth.controlClient()
	if err != nil {
		return err
	}

	var (
		userAttr json.RawMessage
		pops     []POP
	)
	fetchGroup, fetchCtx := errgroup.WithContext(ctx)
	fetchGroup.Go(func() error {
		var err error
		userAttr, err = cc.fetchUserAttr(fetchCtx)
		return err
	})
	fetchGroup.Go(func() error {
		var err error
		pops, err = cc.fetchPOPs(fetchCtx, opts.Line)
		return err
	})
	if err := fetchGroup.Wait(); err != nil {
		return err
	}

	var (
		pop        POP
		dialTLSCtx func(context.Context, string, string) (net.Conn, error)
	)
	if opts.Server != "" || opts.UpstreamProxy != "" || len(pops) <= 1 {
		pop, err = selectPOP(pops, opts.Line, opts.Server)
		if err != nil {
			return err
		}
	} else {
		var firstConn net.Conn
		pop, firstConn, err = racePOPs(ctx, pops)
		if err != nil {
			return err
		}
		tlsDialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: dialTimeout},
			Config:    popTLSConfig(pop),
		}
		var closeUnused func()
		dialTLSCtx, closeUnused = reuseFirstConn(firstConn, tlsDialer.DialContext)
		defer closeUnused()
	}
	client, err := chclient.NewClient(&chclient.Config{
		Server:           pop.Server,
		KeepAlive:        10 * time.Second,
		MaxRetryCount:    -1,
		MaxRetryInterval: 30 * time.Second,
		Proxy:            opts.UpstreamProxy,
		Remotes:          opts.Remotes,
		DialTLSContext:   dialTLSCtx,
		TLS: chclient.TLSConfig{
			SkipVerify: true,
			ServerName: pop.SNI,
		},
		Yunshu: &chclient.YunshuConfig{
			Token:    auth.Token,
			Line:     opts.Line,
			UserAttr: userAttr,
		},
	})
	if err != nil {
		return err
	}
	client.Debug = opts.Verbose

	g, ctx := errgroup.WithContext(ctx)
	if opts.Listen != "" {
		ln, err := net.Listen("tcp", opts.Listen)
		if err != nil {
			return err
		}
		logger := log.New(io.Discard, "", 0)
		if opts.Verbose {
			logger = log.Default()
		}
		log.Printf("mixed proxy listening on %s (SOCKS5 + HTTP)", ln.Addr())
		g.Go(func() error { return serveMixedProxy(ctx, ln, client.DialContext, logger) })
	}

	log.Printf("connecting to %s (line=%s)", pop.Server, opts.Line)
	if err := client.Start(ctx); err != nil {
		return err
	}
	g.Go(client.Wait)
	return g.Wait()
}
