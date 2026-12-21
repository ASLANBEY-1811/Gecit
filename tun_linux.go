//go:build linux

package main

// Linux TUN cihazı ve ağ yapılandırması: harici "ip" komutu gerekmez,
// doğrudan ioctl ve netlink kullanılır.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	iffTUN       = 0x0001
	iffNoPI      = 0x1000
	tunSetIFF    = 0x400454ca
	siocGIFFLAGS = 0x8913
	siocSIFFLAGS = 0x8914
	siocSIFMTU   = 0x8922
)

type linuxTun struct {
	f     *os.File
	name  string
	index int
}

func (t *linuxTun) Read(p []byte) (int, error)  { return t.f.Read(p) }
func (t *linuxTun) Write(p []byte) (int, error) { return t.f.Write(p) }
func (t *linuxTun) Close() error                { return t.f.Close() }

type ifreq struct {
	name [16]byte
	data [24]byte
}

func ioctl(fd int, req uintptr, arg unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(arg)); e != 0 {
		return e
	}
	return nil
}

func openTun(name string, addr netip.Prefix, mtu int) (*linuxTun, error) {
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("/dev/net/tun açılamadı (root gerekli): %w", err)
	}
	var ifr ifreq
	copy(ifr.name[:15], name)
	binary.NativeEndian.PutUint16(ifr.data[:2], iffTUN|iffNoPI)
	// Arayüz meşgulse (ör. önceki örnek kapanıyor) birkaç saniye yeniden dene.
	var serr error
	for try := 0; try < 20; try++ {
		if serr = ioctl(fd, tunSetIFF, unsafe.Pointer(&ifr)); serr != syscall.EBUSY {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if serr != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF (%s başka bir Geçit tarafından kullanılıyor olabilir): %w", name, serr)
	}
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	t := &linuxTun{f: os.NewFile(uintptr(fd), "tun"), name: strings.TrimRight(string(ifr.name[:]), "\x00")}
	ifi, err := net.InterfaceByName(t.name)
	if err != nil {
		t.Close()
		return nil, err
	}
	t.index = ifi.Index
	if err := setMTUUp(t.name, mtu); err != nil {
		t.Close()
		return nil, err
	}
	if err := nlAddr(t.index, addr); err != nil {
		t.Close()
		return nil, fmt.Errorf("adres atanamadı: %w", err)
	}
	return t, nil
}

func setMTUUp(name string, mtu int) error {
	s, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(s)
	var ifr ifreq
	copy(ifr.name[:15], name)
	binary.NativeEndian.PutUint32(ifr.data[:4], uint32(mtu))
	if err := ioctl(s, siocSIFMTU, unsafe.Pointer(&ifr)); err != nil {
		return fmt.Errorf("MTU: %w", err)
	}
	if err := ioctl(s, siocGIFFLAGS, unsafe.Pointer(&ifr)); err != nil {
		return err
	}
	fl := binary.NativeEndian.Uint16(ifr.data[:2]) | syscall.IFF_UP | syscall.IFF_RUNNING
	binary.NativeEndian.PutUint16(ifr.data[:2], fl)
	return ioctl(s, siocSIFFLAGS, unsafe.Pointer(&ifr))
}

// ---- netlink ----

func rtattr(typ uint16, data []byte) []byte {
	l := 4 + len(data)
	b := make([]byte, (l+3)&^3)
	binary.NativeEndian.PutUint16(b[0:], uint16(l))
	binary.NativeEndian.PutUint16(b[2:], typ)
	copy(b[4:], data)
	return b
}

func nlRequest(typ, flags uint16, body []byte) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	msg := make([]byte, 16+len(body))
	binary.NativeEndian.PutUint32(msg[0:], uint32(len(msg)))
	binary.NativeEndian.PutUint16(msg[4:], typ)
	binary.NativeEndian.PutUint16(msg[6:], flags|syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	binary.NativeEndian.PutUint32(msg[8:], 1)
	copy(msg[16:], body)
	if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	n, _, err := syscall.Recvfrom(fd, buf, 0)
	if err != nil {
		return err
	}
	if n < 20 || binary.NativeEndian.Uint16(buf[4:]) != syscall.NLMSG_ERROR {
		return errors.New("beklenmeyen netlink yanıtı")
	}
	if code := int32(binary.NativeEndian.Uint32(buf[16:])); code != 0 {
		return syscall.Errno(-code)
	}
	return nil
}

func family(a netip.Addr) byte {
	if a.Is4() {
		return syscall.AF_INET
	}
	return syscall.AF_INET6
}

func nlAddr(index int, p netip.Prefix) error {
	body := make([]byte, 8)
	body[0] = family(p.Addr())
	body[1] = byte(p.Bits())
	binary.NativeEndian.PutUint32(body[4:], uint32(index))
	ip := p.Addr().AsSlice()
	body = append(body, rtattr(syscall.IFA_LOCAL, ip)...)
	body = append(body, rtattr(syscall.IFA_ADDRESS, ip)...)
	err := nlRequest(syscall.RTM_NEWADDR, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, body)
	if errors.Is(err, syscall.EEXIST) {
		return nil
	}
	return err
}

// Route: hedef ağ, isteğe bağlı ağ geçidi ve çıkış arayüzü.
type Route struct {
	Dst   netip.Prefix
	Gw    netip.Addr
	Index int
}

func routeMsg(r Route) []byte {
	body := make([]byte, 12)
	body[0] = family(r.Dst.Addr())
	body[1] = byte(r.Dst.Bits())
	body[4] = syscall.RT_TABLE_MAIN
	body[5] = syscall.RTPROT_STATIC
	if r.Gw.IsValid() {
		body[6] = syscall.RT_SCOPE_UNIVERSE
	} else {
		body[6] = syscall.RT_SCOPE_LINK
	}
	body[7] = syscall.RTN_UNICAST
	body = append(body, rtattr(syscall.RTA_DST, r.Dst.Masked().Addr().AsSlice())...)
	if r.Gw.IsValid() {
		body = append(body, rtattr(syscall.RTA_GATEWAY, r.Gw.AsSlice())...)
	}
	if r.Index > 0 {
		var oif [4]byte
		binary.NativeEndian.PutUint32(oif[:], uint32(r.Index))
		body = append(body, rtattr(syscall.RTA_OIF, oif[:])...)
	}
	return body
}

func addRoute(r Route) error {
	err := nlRequest(syscall.RTM_NEWROUTE, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, routeMsg(r))
	if errors.Is(err, syscall.EEXIST) {
		return nil
	}
	return err
}

func delRoute(r Route) error {
	return nlRequest(syscall.RTM_DELROUTE, 0, routeMsg(r))
}

// defaultRoute, /proc/net/route'tan IPv4 varsayılan ağ geçidini okur.
func defaultRoute() (gw netip.Addr, ifname string, err error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return gw, "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // başlık
	best := uint32(1<<32 - 1)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 8 || fl[1] != "00000000" || fl[7] != "00000000" {
			continue
		}
		var metric uint32
		fmt.Sscan(fl[6], &metric)
		if metric > best {
			continue
		}
		b, e := hex.DecodeString(fl[2])
		if e != nil || len(b) != 4 {
			continue
		}
		best = metric
		gw = netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]})
		ifname = fl[0]
	}
	if ifname == "" {
		return gw, "", errors.New("varsayılan rota bulunamadı")
	}
	if gw.IsUnspecified() {
		gw = netip.Addr{}
	}
	return gw, ifname, nil
}

func ifIndex(name string) int {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return 0
	}
	return ifi.Index
}
