package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	chclient "github.com/jpillora/chisel/client"
	"github.com/spf13/cobra"
)

const defaultKeepAlive = 10 * time.Second

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var (
		statePath     string
		verbose       bool
		listen        string
		line          string
		server        string
		remotes       []string
		upstreamProxy string
	)

	rootCmd := &cobra.Command{
		Use:           "yunshu",
		Short:         "EagleCloud Yunshu CLI client and mixed SOCKS5/HTTP proxy",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runProxy(cmd.Context(), proxyOptions{
				StatePath:     statePath,
				Listen:        listen,
				Line:          line,
				Server:        server,
				Remotes:       remotes,
				UpstreamProxy: upstreamProxy,
				Verbose:       verbose,
			})
		},
	}

	rootCmd.PersistentFlags().StringVar(&statePath, "state", defaultStateFile, "path to state JSON file")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "enable verbose logging")

	rootCmd.Flags().StringVar(&listen, "listen", "127.0.0.1:1080", "local mixed SOCKS5 + HTTP proxy address (empty disables)")
	rootCmd.Flags().StringVar(&line, "line", "ia", "tunnel line: ia or pa")
	rootCmd.Flags().StringVar(&server, "server", "", "POP server override (defaults to first POP for --line in state)")
	rootCmd.Flags().StringArrayVar(&remotes, "remote", nil, "additional direct Chisel TCP remote, e.g. 127.0.0.1:18080:example.com:443 (repeatable)")
	rootCmd.Flags().StringVar(&upstreamProxy, "proxy", "", "optional HTTP or SOCKS5 proxy URL to reach the POP")

	rootCmd.AddCommand(newLoginCmd(&statePath), newRefreshCmd(&statePath), newServersCmd(&statePath), newNACCmd(&statePath))
	return rootCmd
}

func newLoginCmd(statePath *string) *cobra.Command {
	var (
		controlServer string
		corpCode      string
		deviceID      string
		sourceID      string
		timeout       time.Duration
		noBrowser     bool
	)

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate via browser SSO and write state JSON",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			prev, err := loadState(*statePath)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if prev != nil {
				if controlServer == "" {
					controlServer = prev.ControlServer
				}
				if corpCode == "" {
					corpCode = prev.CorpCode
				}
				if deviceID == "" {
					deviceID = prev.DeviceID
				}
				if sourceID == "" {
					sourceID = prev.SourceID
				}
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			state, err := runLoginFlow(ctx, loginOptions{
				ControlServer: controlServer,
				CorpCode:      corpCode,
				DeviceID:      deviceID,
				SourceID:      sourceID,
				Timeout:       timeout,
				NoBrowser:     noBrowser,
				Out:           cmd.OutOrStdout(),
				ErrOut:        cmd.ErrOrStderr(),
			})
			if err != nil {
				return err
			}
			state.preserveFingerprints(prev)
			if err := saveState(*statePath, state); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Saved state to %s (corp=%s, device_id=%s, ia=%d POPs, pa=%d POPs, conn_groups=%d)\n",
				*statePath, state.CorpCode, state.DeviceID, len(state.IA), len(state.PA), len(state.ConnGroups))
			return nil
		},
	}

	cmd.Flags().StringVar(&controlServer, "server", "", "control-plane URL, e.g. https://ztna.example.com:8443")
	cmd.Flags().StringVar(&corpCode, "corp", "", "enterprise corp code")
	cmd.Flags().StringVar(&deviceID, "device-id", "", "device ID UUID (reuses existing state or generates one)")
	cmd.Flags().StringVar(&sourceID, "source-id", "", "identity source ID (auto-selected when unique)")
	cmd.Flags().DurationVar(&timeout, "timeout", 5*time.Minute, "maximum wait time for browser SSO completion")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "do not attempt to launch a local browser")
	return cmd
}

func newRefreshCmd(statePath *string) *cobra.Command {
	return &cobra.Command{
		Use:   "refresh",
		Short: "Refresh user attributes and POP lists using the saved token",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			prev, err := loadRequiredState(*statePath)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			next, err := refreshState(ctx, prev, nil, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			if err := saveState(*statePath, next); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Refreshed %s (corp=%s, device_id=%s, ia=%d POPs, pa=%d POPs, conn_groups=%d)\n",
				*statePath, next.CorpCode, next.DeviceID, len(next.IA), len(next.PA), len(next.ConnGroups))
			return nil
		},
	}
}

func newServersCmd(statePath *string) *cobra.Command {
	return &cobra.Command{
		Use:   "servers",
		Short: "List IA and PA POP servers stored in state JSON",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			state, err := loadState(*statePath)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("state file %s not found (run \"yunshu login\" first)", *statePath)
				}
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "LINE\tSERVER\tCLUSTER\tREGION")
			writeRows := func(line string, pops []POP) {
				for _, p := range pops {
					cluster := p.Cluster
					if cluster == "" {
						cluster = "-"
					}
					region := p.Region
					if region == "" {
						region = "-"
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", line, p.Server, cluster, region)
				}
			}
			writeRows("ia", state.IA)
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
			state, err := loadRequiredState(*statePath)
			if err != nil {
				return err
			}
			controlServer, err := normalizeControlServer(state.ControlServer)
			if err != nil {
				return err
			}

			cc := &controlClient{
				baseURL:  controlServer,
				deviceID: state.DeviceID,
				token:    strings.TrimSpace(state.Token),
				http:     &http.Client{Timeout: 30 * time.Second},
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

func loadRequiredState(path string) (*State, error) {
	state, err := loadState(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("state file %s not found (run \"yunshu login\" first)", path)
		}
		return nil, err
	}
	if strings.TrimSpace(state.Token) == "" {
		return nil, fmt.Errorf("state file %s has no token (run \"yunshu login\" first)", path)
	}
	return state, nil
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

func runProxy(parentCtx context.Context, opts proxyOptions) error {
	state, err := loadRequiredState(opts.StatePath)
	if err != nil {
		return err
	}
	pop, err := state.selectPOP(opts.Line, opts.Server)
	if err != nil {
		return err
	}

	remotes := append([]string(nil), opts.Remotes...)
	var (
		mixedLn   net.Listener
		socksAddr string
	)
	if opts.Listen != "" {
		mixedLn, err = net.Listen("tcp", opts.Listen)
		if err != nil {
			return fmt.Errorf("listen %s: %w", opts.Listen, err)
		}
		defer mixedLn.Close()
		socksAddr, err = reserveLoopbackAddr()
		if err != nil {
			return err
		}
		remotes = append(remotes, socksAddr+":socks")
	}

	client, err := chclient.NewClient(&chclient.Config{
		Server:        pop.Server,
		Fingerprint:   pop.Fingerprint,
		KeepAlive:     defaultKeepAlive,
		MaxRetryCount: -1,
		Proxy:         opts.UpstreamProxy,
		Remotes:       remotes,
		TLS: chclient.TLSConfig{
			SkipVerify: true,
			ServerName: pop.SNI,
		},
		Yunshu: &chclient.YunshuConfig{
			Token:    strings.TrimSpace(state.Token),
			Line:     opts.Line,
			UserAttr: state.UserAttr,
		},
		Verbose: opts.Verbose,
	})
	if err != nil {
		return err
	}
	client.Debug = opts.Verbose

	ctx, stop := signal.NotifyContext(parentCtx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Printf("connecting to %s (line=%s)", pop.Server, opts.Line)
	if err := client.Start(ctx); err != nil {
		return err
	}

	errCh := make(chan error, 2)
	go func() { errCh <- client.Wait() }()

	if mixedLn != nil {
		mp := newMixedProxy(socksAddr, opts.Verbose)
		log.Printf("mixed proxy listening on %s (SOCKS5 + HTTP CONNECT)", mixedLn.Addr())
		go func() { errCh <- mp.serve(ctx, mixedLn) }()
	}

	err = <-errCh
	stop()
	_ = client.Close()
	if err != nil && ctx.Err() == nil {
		return err
	}
	return nil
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
