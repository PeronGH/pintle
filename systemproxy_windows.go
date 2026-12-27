package main

import "github.com/sagernet/sing/common/wininet"

// setSystemProxy registers only the HTTP side of the mixed proxy at addr, because
// WinINet's SOCKS support is limited to SOCKS4.
func setSystemProxy(addr string) error {
	return wininet.SetSystemProxy("http://"+addr, "")
}

// clearSystemProxy turns the system proxy off. It does not restore earlier settings.
func clearSystemProxy() error {
	return wininet.ClearSystemProxy()
}
