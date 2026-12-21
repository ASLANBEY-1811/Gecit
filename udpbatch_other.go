//go:build !linux

package main

import (
	"net"
	"net/netip"
)

type udpBatch struct{ conn *net.UDPConn }

func newUDPBatch(c *net.UDPConn, n int) *udpBatch { return &udpBatch{conn: c} }

func (b *udpBatch) ReadBatch(bufs [][]byte, sizes []int, srcs []netip.AddrPort) (int, error) {
	n, a, err := b.conn.ReadFromUDPAddrPort(bufs[0])
	sizes[0], srcs[0] = n, a
	return 1, err
}
