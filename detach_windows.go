package main

import (
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

var detachedProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS}

const errFileLocked = windows.ERROR_SHARING_VIOLATION

// lockFile creates path if needed and locks it until the file is closed or the process ends.
func lockFile(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	const shareNothing = 0
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE, shareNothing, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}
