//go:build linux

package main

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// iptables kuralını ekler (zaten varsa eklemez) ve silme işlevi döndürür.
func iptRule(table string, rule ...string) (func(), error) {
	args := append([]string{"-w", "-t", table, "-C"}, rule...)
	if exec.Command("iptables", args...).Run() == nil {
		return func() {}, nil
	}
	args[3] = "-I"
	if out, err := exec.Command("iptables", args...).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("iptables %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return func() {
		a := append([]string{"-w", "-t", table, "-D"}, rule...)
		exec.Command("iptables", a...).Run()
	}, nil
}

func runServer(cfgPath string) error {
	store, err := openStore(cfgPath)
	if err != nil {
		return err
	}
	cfg := store.Get()
	if _, err := exec.LookPath("iptables"); err != nil && cfg.NAT {
		return fmt.Errorf("iptables bulunamadı; kurun veya nat=false yapın / iptables not found")
	}
	cl := &cleanup{}
	defer cl.run()

	pfx := netip.MustParsePrefix(cfg.Subnet).Masked()
	gw := netip.PrefixFrom(pfx.Addr().Next(), pfx.Bits())
	dev, err := openTun(cfg.TunName, gw, cfg.MTU)
	if err != nil {
		return err
	}
	cl.add(func() { dev.Close() })
	log.Printf("TUN %s: %s", dev.name, gw)

	// İstemciler arası yönlendirme (mesh aktarma) ve internet çıkışı için gerekli.
	old := sysctlSet("/proc/sys/net/ipv4/ip_forward", "1")
	cl.add(func() { sysctlSet("/proc/sys/net/ipv4/ip_forward", old) })
	if _, err := exec.LookPath("iptables"); err == nil {
		rules := [][]string{
			{"filter", "FORWARD", "-i", dev.name, "-j", "ACCEPT"},
			{"filter", "FORWARD", "-o", dev.name, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
			{"mangle", "FORWARD", "-o", dev.name, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
			{"mangle", "FORWARD", "-i", dev.name, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
		}
		if cfg.NAT {
			out := cfg.NATInterface
			if out == "" {
				if _, out, err = defaultRoute(); err != nil {
					return fmt.Errorf("NAT arayüzü bulunamadı, nat_interface ayarlayın: %w", err)
				}
			}
			rules = append(rules, []string{"nat", "POSTROUTING", "-s", pfx.String(), "!", "-d", pfx.String(), "-o", out, "-j", "MASQUERADE"})
			log.Printf("NAT: %s -> %s", pfx, out)
		}
		for _, r := range rules {
			undo, err := iptRule(r[0], r[1:]...)
			if err != nil {
				cl.run()
				return err
			}
			cl.add(undo)
		}
	}

	srv := newServer(store, dev)
	srv.routeHook = func(add, del []netip.Prefix) { // paylaşılan ağlar için çekirdek rotaları
		for _, p := range add {
			if err := addRoute(Route{Dst: p, Index: dev.index}); err != nil {
				log.Printf("uyarı: rota %s: %v", p, err)
			}
		}
		for _, p := range del {
			delRoute(Route{Dst: p, Index: dev.index})
		}
	}

	if cfg.magicDNS() {
		if d, err := startDNS(srv, cfg.DNS); err != nil {
			log.Printf("uyarı: MagicDNS başlatılamadı (%v); istemcilere %s verilecek", err, cfg.DNS)
		} else {
			cl.add(d.Close)
			srv.dnsOn.Store(true)
		}
	}

	if cfg.MeshUDP != "" {
		ua, err := net.ResolveUDPAddr("udp4", cfg.MeshUDP)
		if err != nil {
			return fmt.Errorf("mesh_udp: %w", err)
		}
		uc, err := net.ListenUDP("udp4", ua)
		if err != nil {
			return fmt.Errorf("mesh UDP dinlenemedi: %w", err)
		}
		cl.add(func() { uc.Close() })
		srv.mesh.udp = uc
		go srv.mesh.serveUDP(uc)
		go func() { // sessiz UDP oturumlarını temizle
			for range time.Tick(time.Minute) {
				srv.mesh.vpn.prune(nil)
			}
		}()
		log.Printf("mesh koordinatörü / coordinator: udp %s", cfg.MeshUDP)
	}

	if cfg.AdminListen != "" {
		keyFile := filepath.Join(filepath.Dir(cfgPath), "admin.key")
		ui, err := newUIServer(cfg.AdminListen, keyFile, "server")
		if err != nil {
			return fmt.Errorf("yönetim paneli: %w", err)
		}
		ui.srv = srv
		go ui.serve()
		log.Printf("yönetim paneli / admin panel: %s", ui.URL())
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		cl.run()
		return err
	}
	log.Printf("Geçit sunucusu dinliyor / listening: %s (%d kullanıcı / users)", cfg.Listen, len(cfg.Users))
	go func() {
		if err := srv.tunLoop(); err != nil {
			log.Printf("tun: %v", err)
		}
	}()
	go func() {
		if err := srv.Serve(ln); err != nil {
			log.Printf("dinleyici / listener: %v", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	for s := range sig {
		if s == syscall.SIGHUP {
			if err := store.Reload(); err != nil {
				log.Printf("yeniden yükleme başarısız / reload failed: %v", err)
			} else {
				log.Printf("yapılandırma yeniden yüklendi / config reloaded")
			}
			continue
		}
		log.Printf("kapatılıyor / shutting down…")
		ln.Close()
		return nil
	}
	return nil
}
