//go:build linux

package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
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

// platDNS: all=true ise tüm sorgular, değilse yalnızca domain altındaki adlar dns'e gider.
func platDNS(d TunDev, dns netip.Addr, domain string, all bool) (func(), error) {
	name := d.Name()
	// GECIT_DNS=file: systemd-resolved'ı atla, doğrudan /etc/resolv.conf kullan.
	if p, err := exec.LookPath("resolvectl"); err == nil && os.Getenv("GECIT_DNS") != "file" {
		doms := []string{}
		if all {
			doms = append(doms, "~.")
		}
		if domain != "" {
			doms = append(doms, "~"+domain, domain) // yönlendirme + kısa ad araması
		}
		if exec.Command(p, "dns", name, dns.String()).Run() == nil &&
			exec.Command(p, append([]string{"domain", name}, doms...)...).Run() == nil {
			exec.Command(p, "default-route", name, strconv.FormatBool(all)).Run()
			return func() {}, nil // arayüz kapanınca kendiliğinden temizlenir
		}
	}
	if !all {
		return nil, errors.New("systemd-resolved olmadan yalnızca .gecit adları yönlendirilemez; tam tüneli açın veya resolvectl kurun")
	}
	const rc = "/etc/resolv.conf"
	old, err := os.ReadFile(rc)
	if err != nil {
		return nil, err
	}
	conf := "# Geçit VPN tarafından ayarlandı / set by Gecit VPN\nnameserver " + dns.String() + "\n"
	if domain != "" {
		conf += "search " + domain + "\n"
	}
	if err := os.WriteFile(rc, []byte(conf), 0o644); err != nil {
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

// platExitNode: bu cihazı mesh eşleri için internet çıkış noktası yapar
// (IP yönlendirme + NAT). Geri alma işlevi döner.
func platExitNode(dev TunDev, subnet netip.Prefix) (func(), error) {
	if _, err := exec.LookPath("iptables"); err != nil {
		return nil, errors.New("çıkış noktası için iptables gerekli")
	}
	_, phys, err := defaultRoute()
	if err != nil {
		return nil, err
	}
	cl := &cleanup{}
	old := sysctlSet("/proc/sys/net/ipv4/ip_forward", "1")
	cl.add(func() { sysctlSet("/proc/sys/net/ipv4/ip_forward", old) })
	rules := [][]string{
		{"nat", "POSTROUTING", "-s", subnet.String(), "-o", phys, "-j", "MASQUERADE"},
		{"filter", "FORWARD", "-i", dev.Name(), "-o", phys, "-j", "ACCEPT"},
		{"filter", "FORWARD", "-i", phys, "-o", dev.Name(), "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
		{"mangle", "FORWARD", "-o", dev.Name(), "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
	}
	for _, r := range rules {
		undo, err := iptRule(r[0], r[1:]...)
		if err != nil {
			cl.run()
			return nil, err
		}
		cl.add(undo)
	}
	return cl.run, nil
}

func platGateway() (netip.Addr, error) {
	gw, _, err := defaultRoute()
	if err == nil && !gw.IsValid() {
		err = errors.New("ağ geçidi yok")
	}
	return gw, err
}

// platShareLAN: bu cihazı alt ağ yönlendirici yapar (VPN'den gelenler yerel ağa
// NAT ile çıkar). Geri alma işlevi döner.
func platShareLAN(dev TunDev, vpn netip.Prefix, lans []netip.Prefix) (func(), error) {
	if _, err := exec.LookPath("iptables"); err != nil {
		return nil, errors.New("yerel ağ paylaşımı için iptables gerekli")
	}
	cl := &cleanup{}
	old := sysctlSet("/proc/sys/net/ipv4/ip_forward", "1")
	cl.add(func() { sysctlSet("/proc/sys/net/ipv4/ip_forward", old) })
	for _, l := range lans {
		rules := [][]string{
			{"nat", "POSTROUTING", "-s", vpn.String(), "-d", l.String(), "-j", "MASQUERADE"},
			{"filter", "FORWARD", "-i", dev.Name(), "-d", l.String(), "-j", "ACCEPT"},
			{"filter", "FORWARD", "-s", l.String(), "-o", dev.Name(), "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
		}
		for _, r := range rules {
			undo, err := iptRule(r[0], r[1:]...)
			if err != nil {
				cl.run()
				return nil, err
			}
			cl.add(undo)
		}
	}
	return cl.run, nil
}
