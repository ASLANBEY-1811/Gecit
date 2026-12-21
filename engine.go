package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// TunDev, platforma özgü TUN arayüzü.
type TunDev interface {
	Device
	Name() string
}

// cleanup: çıkışta ters sırayla geri alınacak işlemler (rotalar, NAT, DNS).
type cleanup struct {
	mu  sync.Mutex
	fns []func()
}

func (c *cleanup) add(f func()) {
	if f == nil {
		return
	}
	c.mu.Lock()
	c.fns = append(c.fns, f)
	c.mu.Unlock()
}

func (c *cleanup) run() {
	c.mu.Lock()
	fns := c.fns
	c.fns = nil
	c.mu.Unlock()
	for i := len(fns) - 1; i >= 0; i-- {
		fns[i]()
	}
}

// ---- günlük halkası (arayüzde gösterilir) ----

type ringLog struct {
	mu    sync.Mutex
	lines []string
	part  string
}

var logRing = &ringLog{}

func (r *ringLog) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.part + string(p)
	parts := strings.Split(s, "\n")
	r.part = parts[len(parts)-1]
	for _, l := range parts[:len(parts)-1] {
		r.lines = append(r.lines, l)
	}
	if len(r.lines) > 500 {
		r.lines = append([]string(nil), r.lines[len(r.lines)-500:]...)
	}
	return len(p), nil
}

func (r *ringLog) Lines() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.lines...)
}

func setupLogging() {
	log.SetOutput(io.MultiWriter(os.Stderr, logRing))
	log.SetFlags(log.Ldate | log.Ltime)
}

// ---- istemci motoru ----

type EngineStatus struct {
	State   string      `json:"state"` // disconnected | connecting | connected | error
	Error   string      `json:"error,omitempty"`
	Profile string      `json:"profile,omitempty"`
	Server  string      `json:"server,omitempty"`
	IP      string      `json:"ip,omitempty"`
	Since   time.Time   `json:"since"`
	RX      uint64      `json:"rx"`
	TX      uint64      `json:"tx"`
	Full    bool        `json:"full_tunnel"`
	UDP     bool        `json:"udp"`                  // VPN UDP hızlı yoldan akıyor
	RTT     float64     `json:"rtt_ms,omitempty"`     // sunucuya gecikme
	RTTAvg  float64     `json:"rtt_avg_ms,omitempty"` // ortalama
	DNSName string      `json:"dns_name,omitempty"`   // bu cihazın adı (ör. laptop.gecit)
	Mesh    *MeshStatus `json:"mesh,omitempty"`
}

// meshDefaultPort: Tailscale gibi sabit varsayılan port (modem eşlemesi kalıcı olsun).
const meshDefaultPort = 41641

// localPrefixes: bu cihazın doğrudan bağlı ağları (VPN arayüzü hariç).
func localPrefixes(skipIf string) []netip.Prefix {
	var out []netip.Prefix
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Name == skipIf || i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if p, err := netip.ParsePrefix(n.String()); err == nil && p.Addr().Is4() {
					out = append(out, p.Masked())
				}
			}
		}
	}
	return out
}

// localIPFor: hedefe giderken kullanılacak yerel IP (paket göndermeden).
func localIPFor(dst netip.Addr) netip.Addr {
	c, err := net.Dial("udp4", net.JoinHostPort(dst.String(), "9"))
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	a, _ := netip.ParseAddrPort(c.LocalAddr().String())
	return a.Addr().Unmap()
}

type MeshStatus struct {
	PortMap    string       `json:"port_map,omitempty"` // modemde açılan port
	Exit       string       `json:"exit,omitempty"`     // seçili çıkış noktası
	ExitActive bool         `json:"exit_active"`        // şu an onun üzerinden mi çıkılıyor
	Offering   bool         `json:"offering_exit"`      // bu cihaz çıkış noktası mı
	Online     bool         `json:"online"`
	Public     string       `json:"public,omitempty"`
	Peers      []PeerStatus `json:"peers"`
}

type Engine struct {
	mu      sync.Mutex
	state   string
	errMsg  string
	profile string
	server  string
	ip      string
	full    bool
	dnsName string
	since   time.Time
	cancel  context.CancelFunc
	done    chan struct{}
	rx, tx  atomic.Uint64
	mesh    atomic.Pointer[Mesh]
	ping    atomic.Pointer[pinger]
}

func newEngine() *Engine { return &Engine{state: "disconnected"} }

func (e *Engine) set(state, errMsg string) {
	e.mu.Lock()
	e.state, e.errMsg = state, errMsg
	if state == "connected" {
		e.since = time.Now()
	}
	e.mu.Unlock()
}

func (e *Engine) Status() EngineStatus {
	e.mu.Lock()
	st := EngineStatus{State: e.state, Error: e.errMsg, Profile: e.profile, Server: e.server, IP: e.ip,
		Since: e.since, RX: e.rx.Load(), TX: e.tx.Load(), Full: e.full}
	e.mu.Unlock()
	if l, a, ok := e.ping.Load().RTTms(); ok {
		st.RTT, st.RTTAvg = l, a
	}
	e.mu.Lock()
	st.DNSName = e.dnsName
	e.mu.Unlock()
	if m := e.mesh.Load(); m != nil {
		st.UDP = m.UDPActive()
	}
	if m := e.mesh.Load(); m != nil && m.peerMode {
		on, pub, peers := m.Status()
		ex, act := m.ExitStatus()
		st.Mesh = &MeshStatus{Online: on, Public: pub, Peers: peers, Exit: ex, ExitActive: act, Offering: m.advertiseExit.Load(), PortMap: m.PortMap()}
	}
	return st
}

// Connect, verilen profille bağlanmayı başlatır (önceki bağlantıyı keser).
// save, mesh anahtarı üretildiğinde profili kalıcı kaydetmek için çağrılır.
func (e *Engine) Connect(profile string, cfg ClientConfig, save func(ClientConfig) error) error {
	if cfg.Server == "" || cfg.Token == "" || len(cfg.PinSHA256) != 64 {
		return errors.New("profil eksik: sunucu, token veya pin yok / incomplete profile")
	}
	if cfg.TunName == "" {
		cfg.TunName = "gecit0"
	}
	if cfg.MeshKey == "" {
		cfg.MeshKey = base64.StdEncoding.EncodeToString(newKey().Bytes())
		if save != nil {
			if err := save(cfg); err != nil {
				log.Printf("uyarı: mesh anahtarı kaydedilemedi: %v", err)
			}
		}
	}
	e.Disconnect()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	e.mu.Lock()
	e.cancel, e.done = cancel, done
	e.profile, e.server, e.ip, e.full = profile, cfg.Server, "", cfg.FullTunnel
	e.state, e.errMsg = "connecting", ""
	e.mu.Unlock()
	e.rx.Store(0)
	e.tx.Store(0)
	go func() {
		defer close(done)
		err := e.run(ctx, &cfg)
		if err != nil && ctx.Err() == nil {
			log.Printf("hata / error: %v", err)
			e.set("error", err.Error())
		} else {
			e.set("disconnected", "")
		}
	}()
	return nil
}

// SetExit, bağlantıyı kesmeden çıkış noktasını değiştirir.
func (e *Engine) SetExit(name string) {
	if m := e.mesh.Load(); m != nil {
		m.SetExit(name)
	}
}

func (e *Engine) Disconnect() {
	e.mu.Lock()
	cancel, done := e.cancel, e.done
	e.cancel, e.done = nil, nil
	e.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	select {
	case <-time.After(d):
		return true
	case <-ctx.Done():
		return false
	}
}

func (e *Engine) run(ctx context.Context, cfg *ClientConfig) error {
	cl := &cleanup{}
	defer cl.run()
	defer e.mesh.Store(nil)
	defer e.ping.Store(nil)

	backoff := time.Second
	var server netip.AddrPort
	for {
		var err error
		if server, err = resolveServer(cfg.Server); err == nil {
			break
		}
		log.Printf("%v — %v sonra / retry in %v", err, backoff, backoff)
		if !sleepCtx(ctx, backoff) {
			return nil
		}
		backoff = min(backoff*2, 30*time.Second)
	}

	var dev TunDev
	out := make(chan []byte, queueLen)
	for {
		e.set("connecting", "")
		c, br, info, err := dialTunnel(ctx, server.String(), cfg)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, errAuth) || errors.Is(err, errPinMismatch) {
				return err
			}
			log.Printf("bağlanılamadı / connect failed: %v — %v", err, backoff)
			e.set("connecting", err.Error())
			if !sleepCtx(ctx, backoff) {
				return nil
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		if dev == nil {
			if dev, err = setupClientNet(cfg, info, server, cl); err != nil {
				c.Close()
				return err
			}
			go tunReader(dev, out, e.mesh.Load, &e.tx)
			// Mesh nesnesi her zaman başlar: sunucuya UDP hızlı yol için de kullanılır.
			if err := e.startMesh(cfg, info, server, dev, cl); err != nil {
				log.Printf("uyarı: UDP/mesh başlatılamadı, yalnızca TLS / UDP/mesh failed, TLS only: %v", err)
			}
		}
		e.mu.Lock()
		e.ip = info.Addr.Addr().String()
		e.dnsName = ""
		if info.Domain != "" && validName.MatchString(cfg.Name) {
			e.dnsName = strings.ToLower(cfg.Name) + "." + info.Domain
		}
		e.mu.Unlock()
		pg := newPinger(info.Addr.Addr(), info.Gateway)
		e.ping.Store(pg)
		pingCtx, pingStop := context.WithCancel(ctx)
		go func() { // 3 sn'de bir gecikme ölç
			t := time.NewTicker(3 * time.Second)
			defer t.Stop()
			for {
				select {
				case out <- pg.packet():
				default:
				}
				select {
				case <-pingCtx.Done():
					return
				case <-t.C:
				}
			}
		}()
		e.set("connected", "")
		log.Printf("bağlandı / connected ✓ %s — IP %s", server, info.Addr.Addr())
		backoff = time.Second
		start := time.Now()
		err = pump(ctx, c, br, dev, out, &e.rx, pg.intercept)
		pingStop()
		if ctx.Err() != nil {
			log.Printf("bağlantı kesildi / disconnected")
			return nil
		}
		log.Printf("bağlantı koptu / connection lost (%v): %v", time.Since(start).Round(time.Second), err)
		for len(out) > 0 {
			putPkt(<-out)
		}
		if time.Since(start) < 5*time.Second && !sleepCtx(ctx, backoff) {
			return nil
		}
	}
}

func (e *Engine) startMesh(cfg *ClientConfig, info *tunnelInfo, server netip.AddrPort, dev Device, cl *cleanup) error {
	key, err := decodeMeshKey(cfg.MeshKey)
	if err != nil {
		return fmt.Errorf("mesh_key geçersiz: %w", err)
	}
	m, err := newMesh(key, dev, info.Addr.Addr(), server.Addr(), meshDefaultPort)
	if err != nil {
		return err
	}
	m.subnet = info.Addr.Masked()
	m.peerMode = cfg.Mesh
	m.noUDP = cfg.NoUDP
	if cfg.OfferExit {
		if cfg.FullTunnel {
			log.Printf("uyarı: çıkış noktası olmak için 'Tüm trafik VPN'den' kapalı olmalı / disable full tunnel to offer exit")
		} else if dev, ok := dev.(TunDev); ok {
			if undo, err := platExitNode(dev, info.Addr.Masked()); err != nil {
				log.Printf("uyarı: çıkış noktası açılamadı / exit node failed: %v", err)
			} else {
				m.advertiseExit.Store(true)
				cl.add(undo)
				log.Printf("bu cihaz çıkış noktası / this device is an exit node")
			}
		}
	}
	// Yerel ağ paylaşımı (alt ağ yönlendirici)
	if len(cfg.ShareLAN) > 0 && cfg.Mesh {
		var lans []netip.Prefix
		for _, s := range cfg.ShareLAN {
			if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil && p.Addr().Is4() && !p.Overlaps(info.Addr.Masked()) {
				lans = append(lans, p.Masked())
			}
		}
		if td, ok := dev.(TunDev); ok && len(lans) > 0 {
			if undo, err := platShareLAN(td, info.Addr.Masked(), lans); err != nil {
				log.Printf("uyarı: yerel ağ paylaşılamadı / LAN sharing failed: %v", err)
			} else {
				m.myRoutes = lans
				cl.add(undo)
				log.Printf("yerel ağ paylaşılıyor / sharing LAN: %v", lans)
			}
		}
	}
	// Diğer cihazların paylaştığı ağlar için rota kur (yerel ağlarla çakışanlar hariç).
	if !cfg.NoLANs {
		if td, ok := dev.(TunDev); ok {
			var rmu sync.Mutex
			installed := map[netip.Prefix]bool{}
			m.onRoutes = func(all []netip.Prefix) {
				rmu.Lock()
				defer rmu.Unlock()
				local := localPrefixes(td.Name())
				for _, p := range all {
					if installed[p] {
						continue
					}
					clash := false
					for _, l := range local {
						if l.Overlaps(p) {
							clash = true
						}
					}
					if clash {
						log.Printf("uyarı: %s yerel ağınızla çakışıyor, kullanılmıyor / overlaps your LAN, skipped", p)
						continue
					}
					if err := platAddRoute(td, p, info.Gateway); err != nil {
						log.Printf("uyarı: rota / route %s: %v", p, err)
						continue
					}
					installed[p] = true
					log.Printf("paylaşılan ağ / shared LAN: %s", p)
				}
			}
		}
	}
	if cfg.ExitNode != "" && cfg.FullTunnel {
		m.SetExit(cfg.ExitNode)
		log.Printf("internet çıkışı / exit node: %s", cfg.ExitNode)
	}
	if cfg.FullTunnel {
		// UDP soketi tünele girmesin: fiziksel arayüze bağla.
		if err := platBindPhysical(m.conn); err != nil {
			log.Printf("uyarı: mesh soketi fiziksel arayüze bağlanamadı: %v", err)
		}
	}
	cl.add(m.Close)
	e.mesh.Store(m)
	if cfg.Mesh {
		// Modemde mesh portunu aç (UPnP / NAT-PMP / PCP): doğrudan bağlantı şansını artırır.
		if gw, err := platGateway(); err == nil {
			local := localIPFor(gw)
			if local.IsValid() && local.IsPrivate() {
				pm := newPortMapper(gw, local, uint16(m.conn.LocalAddr().(*net.UDPAddr).Port))
				if cfg.FullTunnel {
					pm.bind = func(c *net.UDPConn) { platBindPhysical(c) }
				}
				pctx, pstop := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() { pm.run(pctx, m.setMapped); close(done) }()
				cl.add(func() { // kapanışta modemdeki eşlemeyi kaldır (kapanışı en çok 1 sn geciktir)
					pstop()
					select {
					case <-done:
					case <-time.After(time.Second):
					}
				})
			}
		}
	}
	host := cfg.SNI
	if host == "" {
		host = cfg.Server
	}
	go m.runControl(func(ctx context.Context) (net.Conn, error) {
		return dialTLS(ctx, server.String(), cfg)
	}, cfg.Token, host)
	return nil
}

func setupClientNet(cfg *ClientConfig, info *tunnelInfo, server netip.AddrPort, cl *cleanup) (TunDev, error) {
	dev, err := platOpenTun(cfg.TunName, info.Addr, info.Gateway, info.MTU)
	if err != nil {
		return nil, err
	}
	cl.add(func() { dev.Close() }) // TUN kapanınca ona bağlı rotalar da silinir
	log.Printf("arayüz / interface %s: %s, MTU %d", dev.Name(), info.Addr, info.MTU)

	routes := append([]netip.Prefix(nil), info.Routes...)
	if cfg.FullTunnel {
		// Sunucuya giden trafik VPN dışından gitmeli, yoksa döngü olur.
		undo, err := platBypass(server.Addr())
		if err != nil {
			return nil, fmt.Errorf("sunucu rotası / server route: %w", err)
		}
		cl.add(undo)
		// 0/1 + 128/1, varsayılan rotayı silmeden onu geçersiz kılar.
		routes = append(routes, netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"))
	} else {
		for _, r := range cfg.Routes {
			if p, err := netip.ParsePrefix(r); err == nil {
				routes = append(routes, p.Masked())
			}
		}
	}
	for _, r := range routes {
		if r == info.Addr.Masked() {
			continue // bağlı ağ, adres atanırken eklendi
		}
		if err := platAddRoute(dev, r, info.Gateway); err != nil {
			log.Printf("uyarı: rota / route %s: %v", r, err)
		}
	}
	if cfg.FullTunnel && cfg.BlockIPv6 {
		if undo, err := platBlockIPv6(dev); err != nil {
			log.Printf("uyarı: IPv6 engellenemedi / IPv6 block failed: %v", err)
		} else {
			cl.add(undo)
		}
	}
	// Tam tünel: tüm DNS sorguları tünelden. Bölünmüş tünel: yalnızca .gecit adları.
	all := cfg.SetDNS && cfg.FullTunnel
	if info.DNS.IsValid() && (all || info.Domain != "") {
		if undo, err := platDNS(dev, info.DNS, info.Domain, all); err != nil {
			log.Printf("uyarı: DNS ayarlanamadı / DNS failed: %v", err)
		} else {
			cl.add(undo)
			if all {
				log.Printf("DNS: %s (tümü / all)", info.DNS)
			} else {
				log.Printf("DNS: %s (yalnızca / only *.%s)", info.DNS, info.Domain)
			}
		}
	}
	return dev, nil
}

// waitSignal, Ctrl+C / SIGTERM gelince fn'i çalıştırır.
func waitSignal(fn func()) { waitSignalOr(nil, fn) }

// waitSignalOr, sinyal gelince veya quit kapanınca fn'i çalıştırır.
func waitSignalOr(quit <-chan struct{}, fn func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	select {
	case <-ch:
	case <-quit:
	}
	log.Printf("kapatılıyor / shutting down…")
	fn()
}
