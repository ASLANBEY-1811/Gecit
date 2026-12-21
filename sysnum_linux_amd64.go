//go:build linux && amd64

package main

const (
	mmsgSupported = true
	sysRecvmmsg   = uintptr(299)
)
