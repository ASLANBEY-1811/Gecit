package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type session struct {
	user   string
	ip     netip.Addr
	remote string
	since  time.Time
	out    chan []byte
	done   chan struct{}
	once   sync.Once
	conn   net.Conn
	rx, tx atomic.Uint64
}

func (s *session) close() {
	s.once.Do(func() { close(s.done); s.conn.Close() })
}

// hsLimiter: kimliği doğrulanmamış eş zamanlı bağlantıları IP başına ve toplamda
// sınırlar (TLS el sıkışması seliyle CPU tüketme saldırılarına karşı).
type hsLimiter struct {
	mu    sync.Mutex
	per   map[netip.Addr]int
	total int
}

const (
	hsPerIP = 16
	hsTotal = 1024
)

func (l *hsLimiter) acquire(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.per == nil {
		l.per = map[netip.Addr]int{}
	}
	if l.total >= hsTotal || l.per[ip] >= hsPerIP {
		return false
	}
	l.per[ip]++
	l.total++
	return true
}

func (l *hsLimiter) release(ip netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.per[ip]--; l.per[ip] <= 0 {
		delete(l.per, ip)
	}
	l.total--
}

type routeOwner struct {
	pfx netip.Prefix
	ip  netip.Addr
}

type Server struct {
	hs        hsLimiter
	routeMu   sync.RWMutex
	routeSync sync.Mutex
	owners    []routeOwner                  // en uzun önek önce
	routeHook func(add, del []netip.Prefix) // çekirdek rotaları (Linux)
	flt       filter                        // erişim kuralları + bağlantı takibi
	tenants   atomic.Pointer[tenantMap]     // hesap ağları (nil: tek ağ)
	console   *console                      // hesap konsolu ve cihaz girişi
	dnsOn     atomic.Bool                   // MagicDNS tünel IP'sinde çalışıyor mu
	store     *ConfigStore
	dev       Device
	gw        netip.Prefix // sunucunun tünel adresi (ör. 10.8.0.1/24)
	mesh      *meshCoord
	mu        sync.RWMutex
	users     map[string]User // token hash -> kullanıcı
	sess      map[netip.Addr]*session
	logf      func(string, ...any)
	start     time.Time
}

func newServer(store *ConfigStore, dev Device) *Server {
	cfg := store.Get()
	pfx := netip.MustParsePrefix(cfg.Subnet).Masked()
	s := &Server{
		store: store,
		dev:   dev,
		gw:    netip.PrefixFrom(pfx.Addr().Next(), pfx.Bits()),
		sess:  map[netip.Addr]*session{},
		logf:  log.Printf,
		start: time.Now(),
	}
	s.mesh = newMeshCoord(s)
	ensureAccountSecret(store)
	cfg = store.Get()
	s.console = newConsole(s)
	s.applyConfig(cfg)
	store.onChange = s.applyConfig
	return s
}

func (s *Server) setUsers(us []User) {
	m := map[string]User{}
	for _, u := range us {
		if !u.Disabled {
			m[strings.ToLower(u.TokenSHA256)] = u
		}
	}
	valid := map[string]bool{}
	for _, u := range m {
		valid[u.Name+"|"+u.IP] = true
	}
	s.mu.Lock()
	s.users = m
	// Silinmiş veya devre dışı kullanıcıların oturumlarını kapat
	for _, ss := range s.sess {
		if !valid[ss.user+"|"+ss.ip.String()] {
			ss.close()
		}
	}
	s.mu.Unlock()
	s.mesh.prune(valid)
	ips := map[netip.Addr]bool{}
	for _, u := range m {
		if a, err := netip.ParseAddr(u.IP); err == nil {
			ips[a] = true
		}
	}
	s.mesh.vpn.prune(func(a netip.Addr) bool { return ips[a] })
}

// applyConfig: kullanıcılar ve erişim kuralları değişince çağrılır.
func (s *Server) applyConfig(c ServerConfig) {
	users := map[string]netip.Addr{}
	for _, u := range c.Users {
		if a, err := netip.ParseAddr(u.IP); err == nil && !u.Disabled {
			users[u.Name] = a
		}
	}
	acl, err := compileACL(c.ACL, users, netip.MustParsePrefix(c.Subnet).Masked(), s.gw.Addr())
	if acl != nil {
		acl.Routes = s.allRoutes(c)
	}
	if err != nil {
		s.logf("uyarı: erişim kuralları derlenemedi, eski kurallar geçerli: %v", err)
	} else {
		s.flt.acl.Store(acl)
	}
	s.tenants.Store(buildTenants(c, s.subnet(), s.gw.Addr(), s.allRoutes(c)))
	s.setUsers(c.Users)
	s.mesh.aclChanged()
}

// allRoutes: sunucunun ve cihazların paylaştığı tüm yerel ağlar.
func (s *Server) allRoutes(c ServerConfig) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range c.PushRoutes {
		if p, err := netip.ParsePrefix(r); err == nil {
			out = append(out, p.Masked())
		}
	}
	s.routeMu.RLock()
	for _, o := range s.owners {
		out = append(out, o.pfx)
	}
	s.routeMu.RUnlock()
	return out
}

// routesChanged: cihazların paylaştığı ağlar değişti; yönlendirme tablosunu,
// çekirdek rotalarını ve erişim kurallarını güncelle.
func (s *Server) routesChanged() {
	// Ayrılma/katılma olayları eş zamanlı gelebilir: sırayla ve her seferinde
	// güncel durumdan hesapla (yoksa çekirdek rotası yanlışlıkla silinebilir).
	s.routeSync.Lock()
	defer s.routeSync.Unlock()
	m := s.mesh.Routes()
	var owners []routeOwner
	for p, ip := range m {
		owners = append(owners, routeOwner{p, ip})
	}
	sort.Slice(owners, func(i, j int) bool { return owners[i].pfx.Bits() > owners[j].pfx.Bits() })
	s.routeMu.Lock()
	old := map[netip.Prefix]bool{}
	for _, o := range s.owners {
		old[o.pfx] = true
	}
	s.owners = owners
	s.routeMu.Unlock()
	var add, del []netip.Prefix
	for p := range m {
		if !old[p] {
			add = append(add, p)
		}
		delete(old, p)
	}
	for p := range old {
		del = append(del, p)
	}
	if s.routeHook != nil && (len(add) > 0 || len(del) > 0) {
		s.routeHook(add, del)
	}
	for _, p := range add {
		s.logf("yerel ağ paylaşıldı / subnet route: %s -> %s", p, m[p])
	}
	s.applyConfig(s.store.Get())
}

// srcOK: client'tan gelen paketin kaynak adresi geçerli mi.
func (s *Server) srcOK(src, client netip.Addr) bool {
	if src == client {
		return true
	}
	o, ok := s.ownerOf(src)
	return ok && o == client
}

// ownerOf: hedef, bir cihazın paylaştığı ağdaysa o cihazın tünel IP'si.
func (s *Server) ownerOf(dst netip.Addr) (netip.Addr, bool) {
	s.routeMu.RLock()
	defer s.routeMu.RUnlock()
	for _, o := range s.owners {
		if o.pfx.Contains(dst) {
			return o.ip, true
		}
	}
	return netip.Addr{}, false
}

// aclAllow: paket, gönderen cihaz için erişim kurallarına uygun mu.
// Hesap ağları varsa önce yalıtım: başka bir ağın cihazına giden paket her durumda düşer.
func (s *Server) aclAllow(pkt []byte, from netip.Addr) bool {
	t := s.tenants.Load()
	if t == nil {
		return s.flt.check(pkt, from)
	}
	n := t.netOf[from]
	if dst, ok := ipv4Dst(pkt); ok && dst != s.gw.Addr() {
		if dn, dev := t.netOf[dst]; dev && dn != n {
			return false
		}
	}
	if n == "" {
		return s.flt.check(pkt, from)
	}
	return s.flt.checkWith(s.aclFor(from), pkt, from)
}

func (s *Server) subnet() netip.Prefix { return s.gw.Masked() }

func (s *Server) auth(r *http.Request) (User, bool) {
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" {
		return User{}, false
	}
	s.mu.RLock()
	u, ok := s.users[tokenHash(tok)]
	s.mu.RUnlock()
	return u, ok
}

// tunLoop, TUN'dan okunan paketleri hedef istemciye yönlendirir.
func (s *Server) tunLoop() error {
	buf := make([]byte, maxPacket)
	for {
		n, err := s.dev.Read(buf)
		if err != nil {
			return err
		}
		dst, ok := ipv4Dst(buf[:n])
		if !ok {
			continue
		}
		now := time.Now()
		if s.mesh.vpn.trySend(dst, buf[:n], now) {
			continue // UDP hızlı yol
		}
		s.mu.RLock()
		ss := s.sess[dst]
		s.mu.RUnlock()
		if ss == nil {
			// Hedef bir cihazın paylaştığı yerel ağdaysa ona gönder.
			owner, ok := s.ownerOf(dst)
			if !ok {
				continue
			}
			if s.mesh.vpn.trySend(owner, buf[:n], now) {
				continue
			}
			s.mu.RLock()
			ss = s.sess[owner]
			s.mu.RUnlock()
			if ss == nil {
				continue
			}
		}
		p := getPkt(n)
		copy(p, buf[:n])
		select {
		case ss.out <- p:
			ss.tx.Add(uint64(n))
		default: // kuyruk dolu: düşür (TCP yeniden gönderir)
			putPkt(p)
		}
	}
}

func (s *Server) Serve(ln net.Listener) error {
	cr := &certReloader{store: s.store, logf: s.logf}
	if _, err := cr.get(nil); err != nil {
		return err
	}
	tcfg := &tls.Config{
		GetCertificate: cr.get, // Let's Encrypt yenilemeleri yeniden başlatmadan alınır
		MinVersion:     tls.VersionTLS13,
		NextProtos:     []string{"http/1.1"},
	}
	tl := tls.NewListener(ln, tcfg)
	for {
		c, err := tl.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		go s.handle(c)
	}
}

const fakeIndex = `<!DOCTYPE html>
<html><head><title>Welcome to nginx!</title></head>
<body><h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and working.</p>
</body></html>
`

func fakeResponse(c net.Conn, path string) {
	status, body := "404 Not Found", "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>\n"
	if path == "/" || path == "/index.html" {
		status, body = "200 OK", fakeIndex
	}
	fmt.Fprintf(c, "HTTP/1.1 %s\r\nServer: nginx\r\nDate: %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, time.Now().UTC().Format(http.TimeFormat), len(body), body)
}

func (s *Server) handle(c net.Conn) {
	handedOff := false
	defer func() {
		if !handedOff {
			c.Close()
		}
	}()
	ip := netip.Addr{}
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		ip = ap.Addr().Unmap()
	}
	if !s.hs.acquire(ip) {
		return // bu IP'den çok fazla yarım bağlantı
	}
	released := false
	release := func() {
		if !released {
			released = true
			s.hs.release(ip)
		}
	}
	defer release()
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	br := bufio.NewReaderSize(c, 64*1024)
	req, err := http.ReadRequest(br)
	if err != nil {
		if !strings.Contains(err.Error(), "EOF") {
			fmt.Fprint(c, "HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		}
		return
	}
	u, ok := s.auth(req)
	release() // kimlik doğrulama bitti; uzun süreli oturum sınırdan sayılmaz
	switch {
	case ok && req.URL.Path == tunnelPath && strings.EqualFold(req.Header.Get("Upgrade"), "websocket"):
		s.handleTunnel(c, br, u)
	case ok && req.URL.Path == meshPath:
		s.mesh.handleControl(c, req, u)
	case !ok && s.console != nil && s.console.enabled() && req.Header.Get("Authorization") == "":
		handedOff = s.console.serve(c, br, req)
	default:
		if req.Header.Get("Authorization") != "" {
			s.logf("reddedildi / rejected: %s (geçersiz token)", c.RemoteAddr())
		}
		fakeResponse(c, req.URL.Path)
	}
}

func (s *Server) handleTunnel(c net.Conn, br *bufio.Reader, u User) {
	cfg := s.store.Get()
	ip, err := netip.ParseAddr(u.IP)
	if err != nil {
		s.logf("kullanıcı %s için geçersiz IP %q", u.Name, u.IP)
		return
	}
	ss := &session{user: u.Name, ip: ip, remote: c.RemoteAddr().String(), since: time.Now(),
		out: make(chan []byte, queueLen), done: make(chan struct{}), conn: c}
	s.mu.Lock()
	if old := s.sess[ip]; old != nil {
		old.close() // aynı kullanıcı yeniden bağlandı
	}
	s.sess[ip] = ss
	s.mu.Unlock()
	s.mesh.vpn.reset(ip)
	defer func() {
		s.mu.Lock()
		if s.sess[ip] == ss {
			delete(s.sess, ip)
		}
		s.mu.Unlock()
		ss.close()
		s.logf("ayrıldı / disconnected: %s (%s)", u.Name, ip)
	}()

	pfxBits := netip.MustParsePrefix(cfg.Subnet).Bits()
	routes := append([]string{netip.MustParsePrefix(cfg.Subnet).Masked().String()}, cfg.PushRoutes...)
	dns, domain := cfg.DNS, ""
	if s.dnsOn.Load() {
		dns, domain = s.gw.Addr().String(), "X-Tunnel-Domain: "+dnsDomain+"\r\n"
	}
	hdr := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"X-Tunnel-Addr: %s/%d\r\nX-Tunnel-Gateway: %s\r\nX-Tunnel-MTU: %d\r\nX-Tunnel-DNS: %s\r\n%sX-Tunnel-Routes: %s\r\n\r\n",
		ip, pfxBits, s.gw.Addr(), cfg.MTU, dns, domain, strings.Join(routes, ","))
	if _, err := fmt.Fprint(c, hdr); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	s.logf("bağlandı / connected: %s (%s) <- %s", u.Name, ip, c.RemoteAddr())

	bw := bufio.NewWriterSize(c, 64*1024)
	go func() {
		frameWriter(bw, ss.out, ss.done)
		ss.close()
	}()

	buf := make([]byte, maxPacket)
	for {
		c.SetReadDeadline(time.Now().Add(idleTimeout))
		n, err := readFrame(br, buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		// Sahte kaynak adresi engelle: istemci yalnızca kendi IP'siyle (veya
		// paylaştığı yerel ağdaki adreslerle) gönderebilir.
		if src, ok := ipv4Src(buf[:n]); !ok || !s.srcOK(src, ip) {
			continue
		}
		if !s.aclAllow(buf[:n], ip) {
			continue
		}
		ss.rx.Add(uint64(n))
		if _, err := s.dev.Write(buf[:n]); err != nil {
			s.logf("tun yazma hatası: %v", err)
		}
	}
}

// ---- yönetim paneli için durum ----

type SessionInfo struct {
	UDP    bool      `json:"udp"` // UDP hızlı yol etkin
	User   string    `json:"user"`
	IP     string    `json:"ip"`
	Remote string    `json:"remote"`
	Since  time.Time `json:"since"`
	RX     uint64    `json:"rx"`
	TX     uint64    `json:"tx"`
}

func (s *Server) Sessions() []SessionInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []SessionInfo{}
	for _, ss := range s.sess {
		udp, urx, utx := s.mesh.vpn.stats(ss.ip)
		out = append(out, SessionInfo{udp, ss.user, ss.ip.String(), ss.remote, ss.since, ss.rx.Load() + urx, ss.tx.Load() + utx})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].User < out[j].User })
	return out
}
