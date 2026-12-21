//go:build linux

package main

// Linux'ta tek sistem çağrısıyla çok sayıda UDP paketi alma (recvmmsg). Paket başına sistem çağrısı maliyetini düşürür.

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

type mmsghdr struct {
	hdr syscall.Msghdr
	n   uint32
	_   [unsafe.Sizeof(uintptr(0)) - 4]byte // 64 bitte hizalama
}

func setIovlen(h *syscall.Msghdr, n int) {
	switch p := any(&h.Iovlen).(type) {
	case *uint64:
		*p = uint64(n)
	case *uint32:
		*p = uint32(n)
	}
}

type udpBatch struct {
	rc    syscall.RawConn
	conn  *net.UDPConn
	rmsgs []mmsghdr
	riov  []syscall.Iovec
	rsa   []syscall.RawSockaddrInet4
}

func newUDPBatch(c *net.UDPConn, n int) *udpBatch {
	// root olarak çalışırken çekirdeğin rmem_max/wmem_max sınırını aş (yüksek hızda kayıp olmasın).
	if rc, err := c.SyscallConn(); err == nil {
		rc.Control(func(fd uintptr) {
			syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, 8<<20)
			syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUFFORCE, 8<<20)
		})
	}
	rc, err := c.SyscallConn()
	if err != nil || !mmsgSupported {
		return &udpBatch{conn: c}
	}
	return &udpBatch{rc: rc, conn: c,
		rmsgs: make([]mmsghdr, n), riov: make([]syscall.Iovec, n), rsa: make([]syscall.RawSockaddrInet4, n)}
}

// ReadBatch, bufs'a en çok len(bufs) paket okur; boyutları ve kaynakları doldurur.
func (b *udpBatch) ReadBatch(bufs [][]byte, sizes []int, srcs []netip.AddrPort) (int, error) {
	if b.rc == nil {
		n, a, err := b.conn.ReadFromUDPAddrPort(bufs[0])
		sizes[0], srcs[0] = n, a
		return 1, err
	}
	cnt := min(len(bufs), len(b.rmsgs))
	for i := 0; i < cnt; i++ {
		b.riov[i].Base = &bufs[i][0]
		b.riov[i].SetLen(len(bufs[i]))
		b.rmsgs[i] = mmsghdr{}
		b.rmsgs[i].hdr.Name = (*byte)(unsafe.Pointer(&b.rsa[i]))
		b.rmsgs[i].hdr.Namelen = uint32(syscall.SizeofSockaddrInet4)
		b.rmsgs[i].hdr.Iov = &b.riov[i]
		setIovlen(&b.rmsgs[i].hdr, 1)
	}
	var got int
	var serr error
	err := b.rc.Read(func(fd uintptr) bool {
		r, _, e := syscall.Syscall6(sysRecvmmsg, fd, uintptr(unsafe.Pointer(&b.rmsgs[0])), uintptr(cnt), syscall.MSG_DONTWAIT, 0, 0)
		if e == syscall.EAGAIN || e == syscall.EWOULDBLOCK {
			return false
		}
		if e != 0 {
			serr = e
		}
		got = int(r)
		return true
	})
	if err != nil {
		return 0, err
	}
	if serr != nil {
		return 0, serr
	}
	for i := 0; i < got; i++ {
		sizes[i] = int(b.rmsgs[i].n)
		if b.rmsgs[i].hdr.Flags&syscall.MSG_TRUNC != 0 {
			sizes[i] = 0 // kesilmiş paket: yok say
		}
		sa := &b.rsa[i]
		port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
		srcs[i] = netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), port)
	}
	return got, nil
}
