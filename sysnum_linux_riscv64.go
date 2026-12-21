//go:build linux && riscv64

package main

const (
	mmsgSupported = true
	sysRecvmmsg   = uintptr(243)
)
