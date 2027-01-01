package main

import (
	"syscall"

	"golang.org/x/sys/windows"
)

var detachedProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS}
