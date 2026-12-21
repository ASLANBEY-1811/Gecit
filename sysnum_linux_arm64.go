//go:build linux && arm64

package main

const (
	mmsgSupported = true
	sysRecvmmsg   = uintptr(243)
)
