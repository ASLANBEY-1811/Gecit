//go:build linux && !amd64 && !386 && !arm && !arm64 && !riscv64

package main

// Bu mimaride toplu UDP kapalı; tekli gönderime düşülür.
const (
	mmsgSupported = false
	sysRecvmmsg   = uintptr(0)
)
