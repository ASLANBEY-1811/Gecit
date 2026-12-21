//go:build linux

// nettool: uçtan uca testler için küçük ağ aracı (ip komutu yoksa).
//
//	nettool veth <ad> <eş-ad> <eş-netns-yolu>
//	nettool addr <arayüz> <cidr>
//	nettool up <arayüz>
//	nettool route <hedef-cidr> <ağ-geçidi>
package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"unsafe"
)

func attr(typ uint16, data []byte) []byte {
	l := 4 + len(data)
	b := make([]byte, (l+3)&^3)
	binary.NativeEndian.PutUint16(b, uint16(l))
	binary.NativeEndian.PutUint16(b[2:], typ)
	copy(b[4:], data)
	return b
}

func req(typ, flags uint16, body []byte) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, syscall.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	msg := make([]byte, 16+len(body))
	binary.NativeEndian.PutUint32(msg, uint32(len(msg)))
	binary.NativeEndian.PutUint16(msg[4:], typ)
	binary.NativeEndian.PutUint16(msg[6:], flags|syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	copy(msg[16:], body)
	if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	n, _, err := syscall.Recvfrom(fd, buf, 0)
	if err != nil {
		return err
	}
	if n >= 20 {
		if c := int32(binary.NativeEndian.Uint32(buf[16:])); c != 0 {
			return syscall.Errno(-c)
		}
	}
	return nil
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "nettool:", err)
		os.Exit(1)
	}
}

func main() {
	a := os.Args[1:]
	switch a[0] {
	case "veth":
		f, err := os.Open(a[3])
		must(err)
		var nsfd [4]byte
		binary.NativeEndian.PutUint32(nsfd[:], uint32(f.Fd()))
		peer := make([]byte, 16) // ifinfomsg
		peer = append(peer, attr(syscall.IFLA_IFNAME, append([]byte(a[2]), 0))...)
		peer = append(peer, attr(28 /*IFLA_NET_NS_FD*/, nsfd[:])...)
		data := attr(1 /*VETH_INFO_PEER*/, peer)
		linkinfo := append(attr(1 /*IFLA_INFO_KIND*/, []byte("veth")), attr(2 /*IFLA_INFO_DATA*/, data)...)
		body := make([]byte, 16)
		body = append(body, attr(syscall.IFLA_IFNAME, append([]byte(a[1]), 0))...)
		body = append(body, attr(18 /*IFLA_LINKINFO*/, linkinfo)...)
		must(req(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, body))
	case "addr":
		ifi, err := net.InterfaceByName(a[1])
		must(err)
		p := netip.MustParsePrefix(a[2])
		body := make([]byte, 8)
		body[0], body[1] = syscall.AF_INET, byte(p.Bits())
		binary.NativeEndian.PutUint32(body[4:], uint32(ifi.Index))
		ip := p.Addr().AsSlice()
		body = append(body, attr(syscall.IFA_LOCAL, ip)...)
		body = append(body, attr(syscall.IFA_ADDRESS, ip)...)
		must(req(syscall.RTM_NEWADDR, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, body))
	case "up":
		s, _ := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
		var ifr [40]byte
		copy(ifr[:15], a[1])
		syscall.Syscall(syscall.SYS_IOCTL, uintptr(s), 0x8913, uintptr(unsafe.Pointer(&ifr)))
		binary.NativeEndian.PutUint16(ifr[16:], binary.NativeEndian.Uint16(ifr[16:])|syscall.IFF_UP)
		_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(s), 0x8914, uintptr(unsafe.Pointer(&ifr)))
		if e != 0 {
			must(e)
		}
	case "route":
		p := netip.MustParsePrefix(a[1])
		gw := netip.MustParseAddr(a[2])
		body := make([]byte, 12)
		body[0], body[1], body[4], body[5], body[6], body[7] = syscall.AF_INET, byte(p.Bits()), syscall.RT_TABLE_MAIN, syscall.RTPROT_STATIC, 0, syscall.RTN_UNICAST
		if p.Bits() > 0 {
			body = append(body, attr(syscall.RTA_DST, p.Addr().AsSlice())...)
		}
		body = append(body, attr(syscall.RTA_GATEWAY, gw.AsSlice())...)
		must(req(syscall.RTM_NEWROUTE, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, body))
	case "show":
		ifs, _ := net.Interfaces()
		for _, i := range ifs {
			ad, _ := i.Addrs()
			fmt.Println(i.Name, i.Flags, ad)
		}
		b, _ := os.ReadFile("/proc/net/route")
		fmt.Print(string(b))
	}
}
