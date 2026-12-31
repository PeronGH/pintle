//go:build !windows

package main

import "syscall"

var detachedProcAttr = &syscall.SysProcAttr{Setsid: true}
