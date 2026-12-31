package main

import (
	"context"
	_ "embed"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gogpu/systray"
	"github.com/spf13/cobra"
)

// trayListen is fixed so that the system proxy stays valid when the target changes.
const trayListen = "127.0.0.1:1080"

//go:embed tray.png
var trayIcon []byte

func newTrayCmd(authPath *string) *cobra.Command {
	var foreground bool

	cmd := &cobra.Command{
		Use:   "tray [<target>[+<target>...]]...",
		Short: "Control a local proxy from a system tray icon",
		Long: `Serve a mixed SOCKS5+HTTP proxy on ` + trayListen + `, controlled from a system tray icon.

The command returns once the tray runs in the background. Its menu shows the latest log
message, switches between the given targets (see "pintle listen"), registers the proxy as
the system proxy, and logs in again with the saved settings. It starts on the first target.

Switching targets drops open connections. Choosing Off, logging in again, and quitting turn
the system proxy off; earlier settings are not restored. If pintle was killed, which logging
out of the desktop may do, tick and untick "System proxy" to clear what it left behind.`,
		Example: `  pintle tray
  pintle tray pa:us+direct ga`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				args = []string{"pa+ga", "pa+direct", "pa", "ga", "ia"}
			}
			chains := make([]targetChain, len(args))
			for i, arg := range args {
				var err error
				if chains[i], err = parseTargetChain(arg); err != nil {
					return err
				}
			}
			if _, err := loadAuth(*authPath); err != nil {
				return err
			}
			if foreground {
				return runTray(cmd.Context(), *authPath, chains)
			}

			exe, err := os.Executable()
			if err != nil {
				return err
			}
			child := exec.Command(exe, append([]string{"tray", "--foreground", "--auth", *authPath, "--"}, args...)...)
			child.SysProcAttr = detachedProcAttr
			return child.Start()
		},
	}

	cmd.Flags().BoolVar(&foreground, "foreground", false, "stay attached to the terminal and log to it")
	return cmd
}

func runTray(ctx context.Context, authPath string, chains []targetChain) error {
	ctx, quit := context.WithCancel(ctx)
	defer quit()

	icon, err := systray.New(nil)
	if err != nil {
		return err
	}
	t := trayControl{
		authPath: authPath,
		chains:   chains,
		changed:  make(chan struct{}, 1),
		login:    make(chan struct{}, 1),
	}
	// Menu callbacks must not block, and one pending signal is enough.
	signal := func(ch chan struct{}) func() {
		return func() {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}

	menu := systray.NewMenu()
	status := menu.Add("Starting...", nil)
	status.SetDisabled(true)
	menu.AddSeparator()
	t.off = menu.AddRadio("target", "Off", signal(t.changed))
	for _, chain := range chains {
		t.targets = append(t.targets, menu.AddRadio("target", chain.String(), signal(t.changed)))
	}
	t.targets[0].SetChecked(true)
	menu.AddSeparator()
	t.system = menu.AddCheckbox("System proxy", false, signal(t.changed))
	menu.AddSeparator()
	menu.Add("Log in again", signal(t.login))
	menu.Add("Quit", quit)
	icon.SetIcon(trayIcon).SetTemplateIcon(trayIcon).SetTooltip("pintle").SetMenu(menu).Show()

	log.SetFlags(log.Ltime)
	log.SetOutput(io.MultiWriter(labelWriter{status}, os.Stderr))

	var wg sync.WaitGroup
	wg.Go(func() {
		defer icon.Remove() // ends icon.Run
		t.run(ctx)
	})
	err = icon.Run()
	quit()
	wg.Wait()
	return err
}

// labelWriter shows each write as the label of a menu item.
type labelWriter struct{ item *systray.MenuItem }

func (w labelWriter) Write(p []byte) (int, error) {
	w.item.SetLabel(strings.Join(strings.Fields(string(p)), " "))
	return len(p), nil
}

// trayControl makes the proxy follow the menu, whose items hold the wanted state.
type trayControl struct {
	authPath string
	chains   []targetChain
	targets  []*systray.MenuItem // one for each chain, in a radio group with off
	off      *systray.MenuItem
	system   *systray.MenuItem
	changed  chan struct{}
	login    chan struct{}
}

func (t *trayControl) run(ctx context.Context) {
	const none = -1
	var (
		session   task // serves the current target or logs in
		loggingIn bool
		current   = none // index of the target when the session started
		system    task   // holds the system proxy
	)
	defer session.stop()
	defer system.stop()
	for {
		if selected := slices.IndexFunc(t.targets, (*systray.MenuItem).IsChecked); selected != current {
			session.stop()
			current, loggingIn = selected, false
			if selected != none {
				session.start(ctx, func(ctx context.Context) error {
					return runListen(ctx, listenOptions{
						tunnelOptions: tunnelOptions{AuthPath: t.authPath},
						Specs:         []listenSpec{{Listen: trayListen, Targets: t.chains[selected]}},
					})
				})
			}
		}
		if !t.system.IsChecked() || current == none || loggingIn {
			system.stop()
		} else if system.done == nil {
			system.start(ctx, func(ctx context.Context) error {
				return holdSystemProxy(ctx, trayListen)
			})
		}

		select {
		case <-ctx.Done():
			return
		case <-t.changed:
		case <-t.login:
			// The browser must not depend on a tunnel that may need this login.
			system.stop()
			session.stop()
			loggingIn = true
			session.start(ctx, func(ctx context.Context) error {
				return runLogin(ctx, t.authPath, loginOptions{Timeout: 5 * time.Minute, Force: true, Out: log.Writer()})
			})
		case <-session.done:
			system.stop() // first, so that the menu keeps showing why the session failed
			if session.stop() {
				t.off.SetChecked(true)
			}
			current, loggingIn = none, false
		case <-system.done:
			if system.stop() {
				t.system.SetChecked(false)
			}
		}
	}
}

// task is a cancelable goroutine. The zero task is not running.
type task struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error // valid once done is closed
}

func (t *task) start(ctx context.Context, run func(context.Context) error) {
	ctx, t.cancel = context.WithCancel(ctx)
	t.done = make(chan struct{})
	go func() {
		defer close(t.done)
		t.err = run(ctx)
	}()
}

// stop ends the task if it is running, and logs and reports whether it failed.
func (t *task) stop() (failed bool) {
	if t.done == nil {
		return false
	}
	t.cancel()
	<-t.done
	err := t.err
	*t = task{}
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	log.Print(err)
	return true
}
