//go:build darwin

package main

// macOS: çekirdeğin yerleşik utun arayüzü (sürücü gerekmez).

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const (
	afSystem      = 32
	sysprotoCtl   = 2
	afSysControl  = 2
	ctliocginfo   = 0xc0644e03
	utunOptIfname = 2
	ipBoundIf     = 25
)

type ctlInfo struct {
	id   uint32
	name [96]byte
}

type sockaddrCtl struct {
	len      uint8
	family   uint8
	sysaddr  uint16
	id       uint32
	unit     uint32
	reserved [5]uint32
}

type darwinTun struct {
	f    *os.File
	name string
	rbuf []byte
}

func (t *darwinTun) Name() string { return t.name }
func (t *darwinTun) Close() error { return t.f.Close() }

// utun her pakette 4 baytlık adres ailesi başlığı ister.
func (t *darwinTun) Read(b []byte) (int, error) {
	for {
		n, err := t.f.Read(t.rbuf)
		if err != nil {
			return 0, err
		}
		if n > 4 {
			return copy(b, t.rbuf[4:n]), nil
		}
	}
}

func (t *darwinTun) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	p := make([]byte, 4+len(b))
	if b[0]>>4 == 6 {
		p[3] = 30 // AF_INET6
	} else {
		p[3] = syscall.AF_INET
	}
	copy(p[4:], b)
	if _, err := t.f.Write(p); err != nil {
		return 0, err
	}
	return len(b), nil
}

func sh(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func platOpenTun(name string, addr netip.Prefix, gw netip.Addr, mtu int) (TunDev, error) {
	fd, err := syscall.Socket(afSystem, syscall.SOCK_DGRAM, sysprotoCtl)
	if err != nil {
		return nil, fmt.Errorf("utun soketi (sudo gerekli / needs sudo): %w", err)
	}
	var info ctlInfo
	copy(info.name[:], "com.apple.net.utun_control")
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ctliocginfo, uintptr(unsafe.Pointer(&info))); e != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("CTLIOCGINFO: %v", e)
	}
	sa := sockaddrCtl{len: uint8(unsafe.Sizeof(sockaddrCtl{})), family: afSystem, sysaddr: afSysControl, id: info.id, unit: 0}
	if _, _, e := syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&sa)), unsafe.Sizeof(sa)); e != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("utun connect: %v", e)
	}
	var ifname [32]byte
	l := uint32(len(ifname))
	if _, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), sysprotoCtl, utunOptIfname,
		uintptr(unsafe.Pointer(&ifname[0])), uintptr(unsafe.Pointer(&l)), 0); e != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("utun adı: %v", e)
	}
	syscall.CloseOnExec(fd)
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	t := &darwinTun{f: os.NewFile(uintptr(fd), "utun"), name: strings.TrimRight(string(ifname[:l]), "\x00"), rbuf: make([]byte, maxPacket+4)}
	mask := net.IP(net.CIDRMask(addr.Bits(), 32)).String()
	if err := sh("ifconfig", t.name, "inet", addr.Addr().String(), gw.String(), "netmask", mask, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		t.Close()
		return nil, err
	}
	// utun noktadan noktaya: alt ağ rotası ayrıca eklenir.
	sh("route", "-q", "-n", "add", "-inet", "-net", addr.Masked().String(), "-interface", t.name)
	return t, nil
}

func platAddRoute(d TunDev, dst netip.Prefix, gw netip.Addr) error {
	return sh("route", "-q", "-n", "add", "-inet", "-net", dst.Masked().String(), "-interface", d.Name())
}

func defaultRouteDarwin() (gw, iface string, err error) {
	out, err := exec.Command("route", "-n", "get", "default").Output()
	if err != nil {
		return "", "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "gateway":
			gw = strings.TrimSpace(v)
		case "interface":
			iface = strings.TrimSpace(v)
		}
	}
	if iface == "" || strings.HasPrefix(iface, "utun") && gw == "" {
		return "", "", errors.New("varsayılan rota bulunamadı / no default route")
	}
	return gw, iface, nil
}

func platBypass(server netip.Addr) (func(), error) {
	gw, iface, err := defaultRouteDarwin()
	if err != nil {
		return nil, err
	}
	s := server.String()
	sh("route", "-q", "-n", "delete", "-inet", "-host", s)
	if gw != "" && net.ParseIP(gw) != nil {
		err = sh("route", "-q", "-n", "add", "-inet", "-host", s, gw)
	} else {
		err = sh("route", "-q", "-n", "add", "-inet", "-host", s, "-interface", iface)
	}
	if err != nil {
		return nil, err
	}
	return func() { sh("route", "-q", "-n", "delete", "-inet", "-host", s) }, nil
}

func scutil(script string) error {
	cmd := exec.Command("scutil")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("scutil: %v: %s", err, out)
	}
	return nil
}

const dnsKey = "State:/Network/Service/Gecit/DNS"

func platDNS(d TunDev, dns netip.Addr, domain string, all bool) (func(), error) {
	var undo []func()
	if all {
		script := "d.init\nd.add ServerAddresses * " + dns.String() + "\nd.add SupplementalMatchDomains * \"\"\n"
		if domain != "" {
			script += "d.add SearchDomains * " + domain + "\n"
		}
		if err := scutil(script + "set " + dnsKey + "\nquit\n"); err != nil {
			return nil, err
		}
		undo = append(undo, func() { scutil("remove " + dnsKey + "\nquit\n") })
	}
	if domain != "" {
		// /etc/resolver/<alan>: macOS'un alan adına özel DNS yönlendirmesi
		os.MkdirAll("/etc/resolver", 0o755)
		f := "/etc/resolver/" + domain
		if err := os.WriteFile(f, []byte("# Geçit\nnameserver "+dns.String()+"\n"), 0o644); err == nil {
			undo = append(undo, func() { os.Remove(f) })
		} else if !all {
			return nil, err
		}
	}
	exec.Command("dscacheutil", "-flushcache").Run()
	exec.Command("killall", "-HUP", "mDNSResponder").Run()
	return func() {
		for _, u := range undo {
			u()
		}
		exec.Command("dscacheutil", "-flushcache").Run()
	}, nil
}

func platBlockIPv6(d TunDev) (func(), error) {
	sh("ifconfig", d.Name(), "inet6", "-alias", "fe80::1") // yoksa sorun değil
	if err := sh("ifconfig", d.Name(), "inet6", "fe80::1%"+d.Name(), "prefixlen", "64"); err != nil {
		return nil, err
	}
	for _, p := range []string{"::/1", "8000::/1"} {
		if err := sh("route", "-q", "-n", "add", "-inet6", "-net", p, "-interface", d.Name()); err != nil {
			return nil, err
		}
	}
	return func() {}, nil
}

func platBindPhysical(c *net.UDPConn) error {
	_, iface, err := defaultRouteDarwin()
	if err != nil {
		return err
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBoundIf, ifi.Index)
	})
	return serr
}

func platExitNode(dev TunDev, subnet netip.Prefix) (func(), error) {
	return nil, errors.New("çıkış noktası şimdilik yalnızca Linux'ta / exit node is Linux-only for now")
}

func platGateway() (netip.Addr, error) {
	gw, _, err := defaultRouteDarwin()
	if err != nil {
		return netip.Addr{}, err
	}
	return netip.ParseAddr(gw)
}

func platShareLAN(dev TunDev, vpn netip.Prefix, lans []netip.Prefix) (func(), error) {
	return nil, errors.New("yerel ağ paylaşımı şimdilik yalnızca Linux'ta / LAN sharing is Linux-only for now")
}
