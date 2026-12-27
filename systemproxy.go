//go:build !windows

package main

import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strings"
)

// setSystemProxy registers the mixed proxy at addr for the current user.
func setSystemProxy(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if runtime.GOOS == "darwin" {
		return networkSetup([]string{"-setwebproxy", "-setsecurewebproxy", "-setsocksfirewallproxy"}, host, port)
	}

	gnome, kde := hasCommand("gsettings"), kdeConfigCommand()
	if !gnome && kde == "" {
		return errors.New("neither gsettings (GNOME) nor kwriteconfig (KDE) found")
	}
	var cmds [][]string
	if gnome {
		for _, scheme := range []string{"http", "https", "socks"} {
			schema := "org.gnome.system.proxy." + scheme
			cmds = append(cmds,
				[]string{"gsettings", "set", schema, "host", host},
				[]string{"gsettings", "set", schema, "port", port})
		}
		cmds = append(cmds, gnomeProxyMode("manual"))
	}
	if kde != "" {
		cmds = append(cmds,
			kdeProxySetting(kde, "httpProxy", "http://"+addr),
			kdeProxySetting(kde, "httpsProxy", "http://"+addr),
			kdeProxySetting(kde, "socksProxy", "socks://"+addr),
			kdeProxySetting(kde, "ProxyType", "1"),
			kdeReloadProxy)
	}
	return runCommands(cmds)
}

// clearSystemProxy turns the system proxy off. It does not restore earlier settings.
func clearSystemProxy() error {
	if runtime.GOOS == "darwin" {
		return networkSetup([]string{"-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate"}, "off")
	}
	var cmds [][]string
	if hasCommand("gsettings") {
		cmds = append(cmds, gnomeProxyMode("none"))
	}
	if kde := kdeConfigCommand(); kde != "" {
		cmds = append(cmds, kdeProxySetting(kde, "ProxyType", "0"), kdeReloadProxy)
	}
	return runCommands(cmds)
}

// networkSetup runs networksetup with each flag on every enabled network
// service, so the proxy still applies after switching networks.
func networkSetup(flags []string, args ...string) error {
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return fmt.Errorf("list network services: %w", err)
	}
	var cmds [][]string
	for service := range strings.Lines(string(out)) {
		// Disabled services are marked with an asterisk, which the header explains.
		if strings.Contains(service, "*") {
			continue
		}
		for _, flag := range flags {
			cmds = append(cmds, append([]string{"networksetup", flag, strings.TrimSpace(service)}, args...))
		}
	}
	return runCommands(cmds)
}

func gnomeProxyMode(mode string) []string {
	return []string{"gsettings", "set", "org.gnome.system.proxy", "mode", mode}
}

func kdeConfigCommand() string {
	for _, name := range []string{"kwriteconfig6", "kwriteconfig5"} {
		if hasCommand(name) {
			return name
		}
	}
	return ""
}

func kdeProxySetting(command, key, value string) []string {
	return []string{command, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", key, value}
}

var kdeReloadProxy = []string{"dbus-send", "--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:"}

func hasCommand(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// runCommands runs every command even if some fail, so clearing undoes as much as it can.
func runCommands(cmds [][]string) error {
	var errs []error
	for _, args := range cmds {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out))))
		}
	}
	return errors.Join(errs...)
}
