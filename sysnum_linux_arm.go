//go:build linux && arm

package main

const (
	mmsgSupported = true
	sysRecvmmsg   = uintptr(365)
)
