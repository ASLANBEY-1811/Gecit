//go:build linux

package main

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

func (t *linuxTun) Name() string { return t.name }

func platOpenTun(name string, addr netip.Prefix, gw netip.Addr, mtu int) (TunDev, error) {
	return openTun(name, addr, mtu)
}

func platAddRoute(d TunDev, dst netip.Prefix, gw netip.Addr) error {
	return addRoute(Route{Dst: dst.Masked(), Index: d.(*linuxTun).index})
}

func platBypass(server netip.Addr) (func(), error) {
	gw, ifname, err := defaultRoute()
	if err != nil {
		return nil, err
	}
	r := Route{Dst: netip.PrefixFrom(server, 32), Gw: gw, Index: ifIndex(ifname)}
	if err := addRoute(r); err != nil {
		return nil, fmt.Errorf("sunucu rotası: %w", err)
	}
	return func() { delRoute(r) }, nil
}

func platDNS(d TunDev, dns netip.Addr) (func(), error) {
	name := d.Name()
	// GECIT_DNS=file: systemd-resolved'ı atla, doğrudan /etc/resolv.conf kullan.
	if p, err := exec.LookPath("resolvectl"); err == nil && os.Getenv("GECIT_DNS") != "file" {
		if exec.Command(p, "dns", name, dns.String()).Run() == nil &&
			exec.Command(p, "domain", name, "~.").Run() == nil {
			exec.Command(p, "default-route", name, "true").Run()
			return func() {}, nil // arayüz kapanınca kendiliğinden temizlenir
		}
	}
	const rc = "/etc/resolv.conf"
	old, err := os.ReadFile(rc)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(rc, []byte("# Geçit VPN tarafından ayarlandı / set by Gecit VPN\nnameserver "+dns.String()+"\n"), 0o644); err != nil {
		return nil, err
	}
	return func() { os.WriteFile(rc, old, 0o644) }, nil
}

func platBlockIPv6(d TunDev) (func(), error) {
	idx := d.(*linuxTun).index
	ok := true
	for _, r := range []string{"::/1", "8000::/1"} {
		if err := addRoute(Route{Dst: netip.MustParsePrefix(r), Index: idx}); err != nil {
			ok = false
		}
	}
	if ok {
		return func() {}, nil
	}
	p := "/proc/sys/net/ipv6/conf/all/disable_ipv6"
	if _, err := os.Stat(p); err != nil {
		return func() {}, nil // IPv6 yok
	}
	old := sysctlSet(p, "1")
	return func() { sysctlSet(p, old) }, nil
}

func sysctlSet(path, val string) (old string) {
	b, _ := os.ReadFile(path)
	old = strings.TrimSpace(string(b))
	if err := os.WriteFile(path, []byte(val), 0o644); err != nil {
		log.Printf("uyarı: %s yazılamadı: %v", path, err)
	}
	return old
}

// platBindPhysical, UDP soketini fiziksel arayüze bağlar; tam tünel açıkken
// mesh paketlerinin VPN'e girmesini önler.
func platBindPhysical(c *net.UDPConn) error {
	_, ifname, err := defaultRoute()
	if err != nil {
		return err
	}
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, ifname)
	}); err != nil {
		return err
	}
	return serr
}
