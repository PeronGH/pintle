//go:build !windows

package main

import (
	"os"
	"syscall"
)

var detachedProcAttr = &syscall.SysProcAttr{Setsid: true}

const errFileLocked = syscall.EWOULDBLOCK

// lockFile creates path if needed and locks it until the file is closed or the process ends.
func lockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
