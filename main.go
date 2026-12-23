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
	var opts proxyOptions

	rootCmd := &cobra.Command{
		Use:           "yunshu",
		Short:         "EagleCloud Yunshu CLI client and mixed SOCKS5/HTTP proxy",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runProxy(cmd.Context(), opts)
		},
	}

	rootCmd.PersistentFlags().StringVar(&opts.StatePath, "state", defaultStateFile, "path to state JSON file")
	rootCmd.PersistentFlags().BoolVarP(&opts.Verbose, "verbose", "v", false, "enable verbose logging")

	rootCmd.Flags().StringVar(&opts.Listen, "listen", "127.0.0.1:1080", "local mixed SOCKS5 + HTTP proxy address (empty disables)")
	rootCmd.Flags().StringVar(&opts.Line, "line", "ia", "tunnel line: ia, ga, or pa")
	rootCmd.Flags().StringVar(&opts.Server, "server", "", "POP server override (defaults to first POP for --line in state)")
	rootCmd.Flags().StringArrayVar(&opts.Remotes, "remote", nil, "additional direct Chisel TCP remote, e.g. 127.0.0.1:18080:example.com:443 (repeatable)")
	rootCmd.Flags().StringVar(&opts.UpstreamProxy, "proxy", "", "optional HTTP or SOCKS5 proxy URL to reach the POP")

	rootCmd.AddCommand(newLoginCmd(&opts.StatePath), newRefreshCmd(&opts.StatePath), newServersCmd(&opts.StatePath), newNACCmd(&opts.StatePath))
	return rootCmd
}

func newLoginCmd(statePath *string) *cobra.Command {
	var opts loginOptions

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate via browser SSO and write state JSON",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			prev, err := loadState(*statePath)
			if errors.Is(err, os.ErrNotExist) {
				prev = &State{}
			} else if err != nil {
				return err
			}
			opts.ControlServer = cmp.Or(opts.ControlServer, prev.ControlServer)
			opts.CorpCode = cmp.Or(opts.CorpCode, prev.CorpCode)
			opts.DeviceID = cmp.Or(opts.DeviceID, prev.DeviceID)
			opts.SourceID = cmp.Or(opts.SourceID, prev.SourceID)
			opts.Out = cmd.OutOrStdout()
			opts.ErrOut = cmd.ErrOrStderr()

			state, err := runLoginFlow(cmd.Context(), opts)
			if err != nil {
				return err
			}
			state.preserveFingerprints(prev)
			if err := saveState(*statePath, state); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Saved state to %s (%s)\n", *statePath, state.summary())
			return nil
		},
	}

	cmd.Flags().StringVar(&opts.ControlServer, "server", "", "control-plane URL, e.g. https://ztna.example.com:8443")
	cmd.Flags().StringVar(&opts.CorpCode, "corp", "", "enterprise corp code")
	cmd.Flags().StringVar(&opts.DeviceID, "device-id", "", "device ID UUID (reuses existing state or generates one)")
	cmd.Flags().StringVar(&opts.SourceID, "source-id", "", "identity source ID (auto-selected when unique)")
	cmd.Flags().DurationVar(&opts.Timeout, "timeout", 5*time.Minute, "maximum wait time for browser SSO completion")
	cmd.Flags().BoolVar(&opts.NoBrowser, "no-browser", false, "do not attempt to launch a local browser")
	return cmd
}

func newRefreshCmd(statePath *string) *cobra.Command {
	return &cobra.Command{
		Use:   "refresh",
		Short: "Refresh user attributes and POP lists using the saved token",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			prev, err := loadState(*statePath)
			if err != nil {
				return err
			}
			next, err := refreshState(cmd.Context(), prev, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			if err := saveState(*statePath, next); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Refreshed %s (%s)\n", *statePath, next.summary())
			return nil
		},
	}
}

func newServersCmd(statePath *string) *cobra.Command {
	return &cobra.Command{
		Use:   "servers",
		Short: "List IA/GA and PA POP servers stored in state JSON",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			state, err := loadState(*statePath)
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "LINE\tSERVER\tCLUSTER\tREGION")
			writeRows := func(line string, pops []POP) {
				for _, p := range pops {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", line, p.Server, cmp.Or(p.Cluster, "-"), cmp.Or(p.Region, "-"))
				}
			}
			writeRows("ia/ga", state.IA)
			writeRows("pa", state.PA)
			return tw.Flush()
		},
	}
}

func newNACCmd(statePath *string) *cobra.Command {
	var accountVersion string

	cmd := &cobra.Command{
		Use:   "nac",
		Short: "Fetch 802.1X (NAC) wired and Wi-Fi connection profiles",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			state, err := loadState(*statePath)
			if err != nil {
				return err
			}
			cc, err := newControlClient(state.ControlServer, state.DeviceID, state.Token)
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

type proxyOptions struct {
	StatePath     string
	Listen        string
	Line          string
	Server        string
	Remotes       []string
	UpstreamProxy string
	Verbose       bool
}

func runProxy(ctx context.Context, opts proxyOptions) error {
	state, err := loadState(opts.StatePath)
	if err != nil {
		return err
	}
	pop, err := state.selectPOP(opts.Line, opts.Server)
	if err != nil {
		return err
	}
	client, err := chclient.NewClient(&chclient.Config{
		Server:           pop.Server,
		Fingerprint:      pop.Fingerprint,
		KeepAlive:        10 * time.Second,
		MaxRetryCount:    -1,
		MaxRetryInterval: 30 * time.Second,
		Proxy:            opts.UpstreamProxy,
		Remotes:          opts.Remotes,
		TLS: chclient.TLSConfig{
			SkipVerify: true,
			ServerName: pop.SNI,
		},
		Yunshu: &chclient.YunshuConfig{
			Token:    state.Token,
			Line:     opts.Line,
			UserAttr: state.UserAttr,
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
