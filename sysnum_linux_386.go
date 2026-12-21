//go:build linux && 386

package main

const (
	mmsgSupported = true
	sysRecvmmsg   = uintptr(337)
)
