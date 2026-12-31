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

// trayListen is fixed so that the system proxy stays valid when the route changes.
const trayListen = "127.0.0.1:1080"

// trayRoutes send what PA's rules cover to PA and the rest elsewhere.
var trayRoutes = []struct{ label, rest string }{
	{"PA+Direct", directLine},
	{"PA+GA", "ga"},
	{"PA+IA", "ia"},
}

//go:embed tray.png
var trayIcon []byte

func newTrayCmd(authPath *string) *cobra.Command {
	var foreground bool

	cmd := &cobra.Command{
		Use:   "tray",
		Short: "Control a local proxy from a system tray icon",
		Long: `Serve a mixed SOCKS5+HTTP proxy on ` + trayListen + `, controlled from a system tray icon.

The command returns once the tray runs in the background. Its menu shows the latest log
message, chooses the route, registers the proxy as the system proxy, and logs in again with
the saved settings. The routes work like the targets of "pintle listen". Each line picks its
fastest node unless one is pinned. The tray starts on the first route with no node pinned.

Changing the route or a node it uses drops open connections. Choosing Off, logging in again,
and quitting turn the system proxy off; earlier settings are not restored. If pintle was
killed, which logging out of the desktop may do, tick and untick "System proxy" to clear what
it left behind.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := loadAuth(*authPath); err != nil {
				return err
			}
			if foreground {
				return runTray(cmd.Context(), *authPath)
			}

			exe, err := os.Executable()
			if err != nil {
				return err
			}
			child := exec.Command(exe, "tray", "--foreground", "--auth", *authPath)
			child.SysProcAttr = detachedProcAttr
			return child.Start()
		},
	}

	cmd.Flags().BoolVar(&foreground, "foreground", false, "stay attached to the terminal and log to it")
	return cmd
}

func runTray(ctx context.Context, authPath string) error {
	ctx, quit := context.WithCancel(ctx)
	defer quit()

	icon, err := systray.New(nil)
	if err != nil {
		return err
	}
	menu := systray.NewMenu()
	t := trayControl{
		authPath: authPath,
		lines:    make(map[string]*trayLine),
		redraw:   func() { icon.SetMenu(menu) },
		changed:  make(chan struct{}, 1),
		login:    make(chan struct{}, 1),
	}

	status := menu.Add("Starting...", nil)
	status.SetDisabled(true)
	menu.AddSeparator()
	t.off = menu.AddRadio("route", "Off", notify(t.changed))
	for _, route := range trayRoutes {
		t.routes = append(t.routes, menu.AddRadio("route", route.label, notify(t.changed)))
	}
	t.routes[0].SetChecked(true)
	menu.AddSeparator()
	for _, line := range []string{"pa", "ga", "ia"} {
		nodes := systray.NewMenu()
		nodes.AddRadio("node", "Auto", notify(t.changed)).SetChecked(true)
		t.lines[line] = &trayLine{
			label: strings.ToUpper(line) + " node",
			menu:  nodes,
			pins:  make(map[string]*systray.MenuItem),
		}
		t.lines[line].item = menu.AddSubmenu(t.lines[line].label, nodes)
	}
	menu.AddSeparator()
	t.system = menu.AddCheckbox("System proxy", false, notify(t.changed))
	menu.AddSeparator()
	menu.Add("Log in again", notify(t.login))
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

// notify returns a menu callback, which must not block. One pending signal is enough.
func notify(ch chan struct{}) func() {
	return func() {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// labelWriter shows each write as the label of a menu item.
type labelWriter struct{ item *systray.MenuItem }

func (w labelWriter) Write(p []byte) (int, error) {
	w.item.SetLabel(strings.Join(strings.Fields(string(p)), " "))
	return len(p), nil
}

// trayLine is the submenu that picks a line's node.
type trayLine struct {
	label string
	item  *systray.MenuItem // opens menu and shows the state of the line's tunnel
	menu  *systray.Menu
	pins  map[string]*systray.MenuItem // by POP server
}

func (l *trayLine) showState(state string) {
	l.item.SetLabel(l.label + " (" + state + ")")
}

// trayControl makes the proxy follow the menu, whose items hold the wanted state.
type trayControl struct {
	authPath string
	routes   []*systray.MenuItem // one for each of trayRoutes, in a radio group with off
	off      *systray.MenuItem
	lines    map[string]*trayLine
	redraw   func() // shows items added to submenus
	system   *systray.MenuItem
	changed  chan struct{}
	login    chan struct{}
}

// selected returns the targets of the chosen route, or nil for Off.
func (t *trayControl) selected() targetChain {
	i := slices.IndexFunc(t.routes, (*systray.MenuItem).IsChecked)
	if i < 0 {
		return nil
	}
	chain := targetChain{{Line: "pa"}, {Line: trayRoutes[i].rest}}
	for i := range chain {
		if line := t.lines[chain[i].Line]; line != nil {
			for server, item := range line.pins {
				if item.IsChecked() {
					chain[i].Server = server
				}
			}
		}
	}
	return chain
}

// serve runs the proxy over chain and shows the state of its tunnels.
func (t *trayControl) serve(ctx context.Context, chain targetChain) error {
	for _, target := range chain {
		if line := t.lines[target.Line]; line != nil {
			line.showState("connecting")
			defer line.item.SetLabel(line.label)
		}
	}
	return runListen(ctx, listenOptions{
		tunnelOptions: tunnelOptions{
			AuthPath: t.authPath,
			OnConnState: func(line string, connected bool, err error) {
				if connected {
					t.lines[line].showState("connected")
					return
				}
				reason, _, _ := strings.Cut(err.Error(), "\n") // one line for each POP tried
				t.lines[line].showState("reconnecting: " + reason)
			},
		},
		Specs: []listenSpec{{Listen: trayListen, Targets: chain}},
	})
}

func (t *trayControl) fetchNodes(ctx context.Context) (map[string]lineConfig, error) {
	auth, err := loadAuth(t.authPath)
	if err != nil {
		return nil, err
	}
	cc, err := auth.controlClient()
	if err != nil {
		return nil, err
	}
	return cc.fetchLines(ctx, tunnelLines)
}

// addNodes offers the nodes in configs that the submenus lack.
func (t *trayControl) addNodes(configs map[string]lineConfig) {
	for name, cfg := range configs {
		line := t.lines[name]
		for _, pop := range cfg.POPs {
			if line.pins[pop.Server] != nil {
				continue
			}
			label := strings.TrimPrefix(pop.Server, "https://")
			if pop.Region != "" {
				label += " (" + pop.Region + ")"
			}
			line.pins[pop.Server] = line.menu.AddRadio("node", label, notify(t.changed))
		}
	}
	t.redraw()
}

func (t *trayControl) run(ctx context.Context) {
	var (
		session   task // serves the current route or logs in
		loggingIn bool
		current   targetChain // selected when the session started
		system    task        // holds the system proxy
		nodes     task        // fetches configs
		configs   map[string]lineConfig
	)
	defer nodes.stop()
	defer session.stop()
	defer system.stop()
	for {
		if selected := t.selected(); !slices.Equal(selected, current) {
			session.stop()
			current, loggingIn = selected, false
			if selected != nil {
				session.start(ctx, func(ctx context.Context) error { return t.serve(ctx, selected) })
				nodes.stop()
				nodes.start(ctx, func(ctx context.Context) (err error) {
					configs, err = t.fetchNodes(ctx)
					return err
				})
			}
		}
		if !t.system.IsChecked() || current == nil || loggingIn {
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
			current, loggingIn = nil, false
		case <-nodes.done:
			nodes.stop()
			t.addNodes(configs)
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
