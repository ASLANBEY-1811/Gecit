package main

// Geçit Mesh istemcisi: eşlerle doğrudan şifreli UDP bağlantısı (NAT delme),
// olmazsa sunucu üzerinden aktarma (TLS tüneli).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	meshKeepalive   = 10 * time.Second
	meshDeadAfter   = 30 * time.Second
	meshInitRetry   = 3 * time.Second
	meshPunchEvery  = 2 * time.Second
	meshTick        = 500 * time.Millisecond
	maxKeypairsPeer = 3
)

var errMeshDisabled = errors.New("mesh disabled")

type meshPeer struct {
	routes    []netip.Prefix // eşin paylaştığı yerel ağlar
	isServer  bool           // VPN sunucusu (UDP hızlı yol)
	canExit   bool           // eş kendini çıkış noktası olarak sunuyor
	name      string
	ip        netip.Addr
	pub       []byte
	initiator bool // statik anahtarı küçük olan başlatır

	mu            sync.Mutex
	candidates    []netip.AddrPort // sunucudan + punch ile öğrenilen
	endpoint      netip.AddrPort   // doğrulanmış (son geçerli paketin kaynağı)
	cur, prev     *keypair
	next          *keypair // yanıtlayıcı: ilk veri paketiyle onaylanacak
	pending       *pendingInit
	lastInit      time.Time
	lastPunch     time.Time
	lastTS        []byte
	lastRx        time.Time
	lastTx        time.Time
	lastHandshake time.Time
	rtt           time.Duration // son el sıkışmanın gidiş-dönüş süresi
	lastDirectRx  time.Time     // doğrudan (aktarıcısız) son geçerli paket
	lastUpgrade   time.Time     // aktarıcıdayken son doğrudan yol denemesi
	rx, tx        atomic.Uint64
}

// ownsRoute: adres, eşin paylaştığı ağlardan birinde mi (yerel ağdan dönen cevaplar).
func (p *meshPeer) ownsRoute(ip netip.Addr) bool {
	for _, r := range p.routes {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}

func (p *meshPeer) directLocked(now time.Time) bool {
	return p.cur != nil && p.endpoint.IsValid() && now.Sub(p.lastRx) < meshDeadAfter && !p.cur.expired(now)
}

type keyRef struct {
	peer *meshPeer
	kp   *keypair
}

type Mesh struct {
	static *ecdh.PrivateKey
	pub    []byte
	conn   *net.UDPConn
	dev    Device
	selfIP netip.Addr
	subnet netip.Prefix // mesh/VPN iç ağı

	advertiseExit atomic.Bool              // bu cihaz çıkış noktası (yalnızca Linux)
	exitName      atomic.Pointer[string]   // kullanılacak çıkış noktasının adı
	exitPeer      atomic.Pointer[meshPeer] // çözülmüş çıkış eşi
	serverPeer    atomic.Pointer[meshPeer] // sunucu (UDP hızlı yol)
	flt           filter                   // sunucudan gelen erişim kuralları (P2P gelen trafik için)
	myRoutes      []netip.Prefix           // bu cihazın paylaştığı yerel ağlar (alt ağ yönlendirici)
	onRoutes      func([]netip.Prefix)     // eşlerin paylaştığı ağlar değişince (rotaları kurmak için)
	lastRoutes    string
	tunnelNets    atomic.Pointer[[]netip.Prefix] // tünel üzerinden giden ağlar (P2P adresi olamaz: döngü)
	mapped        atomic.Pointer[netip.AddrPort] // modemde açılan dış adres (UPnP/NAT-PMP/PCP)
	mapMethod     atomic.Pointer[string]
	ctrlConn      atomic.Pointer[net.Conn] // geçerli kontrol bağlantısı (adres değişince yenilemek için)
	noUDP         bool                     // UDP hızlı yolu kapat (yalnızca TLS)
	peerMode      bool                     // diğer cihazlarla P2P (mesh açık)
	server        netip.Addr

	mu       sync.RWMutex
	peers    map[netip.Addr]*meshPeer
	byKey    map[string]*meshPeer
	idx      map[uint32]keyRef
	pendIdx  map[uint32]*meshPeer
	nodeID   []byte
	pingKey  []byte
	srvUDP   netip.AddrPort
	publicEP netip.AddrPort
	online   bool

	batch *udpBatch

	relays   atomic.Pointer[[]*relayState] // bölgesel aktarıcılar
	noDirect atomic.Bool                   // test: doğrudan yol yok (simetrik NAT benzetimi)
	home     atomic.Pointer[relayState]    // en yakın (en düşük gecikmeli) aktarıcı
	clock    atomic.Int64                  // kaba saat (unix ns), sıcak yolda time.Now yerine

	initWindow time.Time // yalnızca recvLoop'ta kullanılır
	initCount  int

	ctx    context.Context
	cancel context.CancelFunc
}

func decodeMeshKey(s string) (*ecdh.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPrivateKey(b)
}

func newMesh(static *ecdh.PrivateKey, dev Device, selfIP, server netip.Addr, port int) (*Mesh, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: port})
	if err != nil && port != 0 {
		conn, err = net.ListenUDP("udp4", &net.UDPAddr{}) // port doluysa rastgele
	}
	if err != nil {
		return nil, fmt.Errorf("mesh UDP: %w", err)
	}
	conn.SetReadBuffer(8 << 20)
	conn.SetWriteBuffer(8 << 20)
	ctx, cancel := context.WithCancel(context.Background())
	m := &Mesh{static: static, pub: static.PublicKey().Bytes(), conn: conn, dev: dev, selfIP: selfIP, server: server,
		peers: map[netip.Addr]*meshPeer{}, byKey: map[string]*meshPeer{}, idx: map[uint32]keyRef{},
		pendIdx: map[uint32]*meshPeer{}, ctx: ctx, cancel: cancel,
		batch: newUDPBatch(conn, udpBatchSize)}
	m.clock.Store(time.Now().UnixNano())
	m.subnet = netip.PrefixFrom(selfIP, 24).Masked()
	m.peerMode = true
	go m.recvLoop()
	go m.timerLoop()
	go func() { // kaba saat
		t := time.NewTicker(50 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				m.clock.Store(now.UnixNano())
			}
		}
	}()
	return m, nil
}

const (
	udpBatchSize = 64
	udpBufSize   = 4096 // tek UDP paketi için yeterli (MTU + başlıklar)
)

var udpPool = sync.Pool{New: func() any { b := make([]byte, 0, udpBufSize); return &b }}

func (m *Mesh) now() time.Time { return time.Unix(0, m.clock.Load()) }

func (m *Mesh) Close() {
	m.cancel()
	m.conn.Close()
}

func (m *Mesh) localEndpoints() []netip.AddrPort {
	port := uint16(m.conn.LocalAddr().(*net.UDPAddr).Port)
	var out []netip.AddrPort
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip == m.selfIP || m.subnet.Contains(ip) {
			continue
		}
		out = append(out, netip.AddrPortFrom(ip, port))
	}
	if mp := m.mapped.Load(); mp != nil && mp.IsValid() {
		out = append([]netip.AddrPort{*mp}, out...) // modemde açılmış adres en önce
	}
	return out
}

// setMapped: modemde port açıldı/kapandı; sunucuya yeni adresleri bildir.
func (m *Mesh) setMapped(ep netip.AddrPort, method string) {
	m.mapped.Store(&ep)
	m.mapMethod.Store(&method)
	if ep.IsValid() {
		log.Printf("modemde port açıldı / router port mapped (%s): %s", method, ep)
	}
	if c := m.ctrlConn.Load(); c != nil {
		(*c).Close() // kontrol kanalı yeniden bağlanıp yeni adresi bildirir
	}
}

// PortMap: arayüz için "UPnP 1.2.3.4:41641" gibi.
func (m *Mesh) PortMap() string {
	ep, me := m.mapped.Load(), m.mapMethod.Load()
	if ep == nil || me == nil || !ep.IsValid() {
		return ""
	}
	return *me + " " + ep.String()
}

// ---- kontrol kanalı ----

// runControl, koordinasyon sunucusuna bağlı kalır; kopunca yeniden bağlanır.
func (m *Mesh) runControl(dial func(ctx context.Context) (net.Conn, error), token, host string) {
	backoff := time.Second
	for m.ctx.Err() == nil {
		start := time.Now()
		err := m.controlOnce(dial, token, host)
		if time.Since(start) > 30*time.Second {
			backoff = time.Second // uzun süre bağlı kaldıysa hemen yeniden dene
		}
		if errors.Is(err, errMeshDisabled) {
			log.Printf("mesh: sunucuda kapalı / disabled on the server")
			return
		}
		m.mu.Lock()
		m.online = false
		m.mu.Unlock()
		if m.ctx.Err() != nil {
			return
		}
		log.Printf("mesh kontrol kanalı / control: %v (%v sonra)", err, backoff)
		select {
		case <-time.After(backoff):
		case <-m.ctx.Done():
			return
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

func (m *Mesh) controlOnce(dial func(ctx context.Context) (net.Conn, error), token, host string) error {
	c, err := dial(m.ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(m.ctx, func() { c.Close() })
	defer stop()
	m.ctrlConn.Store(&c)
	defer m.ctrlConn.CompareAndSwap(&c, nil)
	eps := m.localEndpoints()
	es := make([]string, len(eps))
	for i, e := range eps {
		es[i] = e.String()
	}
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAuthorization: Bearer %s\r\nX-Mesh-Key: %s\r\nX-Mesh-Endpoints: %s\r\nX-Mesh-Exit: %s\r\nX-Mesh-Peer: %s\r\nX-Mesh-Routes: %s\r\n\r\n",
		meshPath, host, token, base64.StdEncoding.EncodeToString(m.pub), joinComma(es), map[bool]string{true: "1", false: "0"}[m.advertiseExit.Load()], map[bool]string{true: "1", false: "0"}[m.peerMode], joinPrefixes(m.myRoutes))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusServiceUnavailable {
		return errMeshDisabled
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("sunucu mesh'i reddetti: %s", resp.Status)
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for {
		c.SetReadDeadline(time.Now().Add(2 * meshPushInterval))
		if !sc.Scan() {
			if sc.Err() != nil {
				return sc.Err()
			}
			return errors.New("bağlantı kapandı")
		}
		var msg meshMsg
		if err := json.Unmarshal(sc.Bytes(), &msg); err != nil {
			return err
		}
		switch msg.Type {
		case "hello":
			id, _ := hex.DecodeString(msg.ID)
			pk, _ := hex.DecodeString(msg.PingKey)
			if len(id) != 16 || len(pk) != 32 || msg.UDPPort == 0 {
				return errors.New("geçersiz hello")
			}
			m.mu.Lock()
			m.nodeID, m.pingKey = id, pk
			m.srvUDP = netip.AddrPortFrom(m.server, uint16(msg.UDPPort))
			m.online = true
			srvUDP := m.srvUDP
			m.mu.Unlock()
			if key, err := base64.StdEncoding.DecodeString(msg.SrvKey); err == nil && len(key) == 32 && !m.noUDP {
				if gw, err := netip.ParseAddr(msg.Gateway); err == nil {
					m.setServerPeer(key, gw, srvUDP)
				}
			}
			m.pingServer()
			if msg.Relays != nil {
				m.setRelays(msg.Relays)
			}
			log.Printf("mesh çevrimiçi / online (%s)", msg.Self.IP)
		case "peers":
			if msg.ACL != nil {
				if err := msg.ACL.prepare(); err != nil {
					return fmt.Errorf("acl: %w", err)
				}
			}
			m.flt.acl.Store(msg.ACL)
			m.setPeers(msg.Peers)
			if msg.Relays != nil {
				m.setRelays(msg.Relays)
			}
		}
	}
}

func joinPrefixes(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return joinComma(s)
}

func joinComma(s []string) string {
	var b bytes.Buffer
	for i, x := range s {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(x)
	}
	return b.String()
}

func (m *Mesh) setPeers(list []MeshPeer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.peerMode {
		list = nil
	}
	// Eşlerin paylaştığı ağlardan bu cihazın fiziksel olarak bağlı olmadıkları
	// tünelden gider (motor onlar için rota kurar).
	local := localPrefixes("")
	var tn []netip.Prefix
	for _, mp := range list {
		for _, r := range mp.Routes {
			p, err := netip.ParsePrefix(r)
			if err != nil {
				continue
			}
			isLocal := false
			for _, l := range local {
				if l.Overlaps(p) && !m.subnet.Overlaps(l) {
					isLocal = true
				}
			}
			if !isLocal {
				tn = append(tn, p.Masked())
			}
		}
	}
	m.tunnelNets.Store(&tn)
	seen := map[netip.Addr]bool{}
	for _, mp := range list {
		ip, err := netip.ParseAddr(mp.IP)
		if err != nil || ip == m.selfIP {
			continue
		}
		if sp := m.serverPeer.Load(); sp != nil && sp.ip == ip {
			continue
		}
		pub, err := base64.StdEncoding.DecodeString(mp.Key)
		if err != nil || len(pub) != 32 || bytes.Equal(pub, m.pub) {
			continue
		}
		var cands []netip.AddrPort
		for _, e := range mp.Endpoints {
			if ap, err := netip.ParseAddrPort(e); err == nil && !m.viaTunnel(ap.Addr()) {
				cands = append(cands, ap)
			}
		}
		seen[ip] = true
		p := m.peers[ip]
		if p != nil && !bytes.Equal(p.pub, pub) {
			m.removePeerLocked(p) // anahtar değişti (cihaz yeniden kuruldu)
			p = nil
		}
		if p == nil {
			p = &meshPeer{name: mp.Name, ip: ip, pub: pub, initiator: bytes.Compare(m.pub, pub) < 0}
			m.peers[ip] = p
			m.byKey[string(pub)] = p
		}
		p.canExit = mp.Exit
		p.routes = p.routes[:0]
		for _, r := range mp.Routes {
			if pfx, err := netip.ParsePrefix(r); err == nil && pfx.Addr().Is4() && !pfx.Overlaps(m.subnet) {
				p.routes = append(p.routes, pfx.Masked())
			}
		}
		p.mu.Lock()
		p.name = mp.Name
		p.candidates = cands
		p.lastInit, p.lastPunch = time.Time{}, time.Time{} // hemen dene
		p.mu.Unlock()
	}
	for ip, p := range m.peers {
		if !seen[ip] && !p.isServer {
			m.removePeerLocked(p)
		}
	}
	m.resolveExitLocked()
	// Eşlerin paylaştığı ağlar değiştiyse bildir (motor rotaları kurar).
	var all []netip.Prefix
	for _, p := range m.peers {
		all = append(all, p.routes...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].String() < all[j].String() })
	if key := joinPrefixes(all); key != m.lastRoutes {
		m.lastRoutes = key
		if m.onRoutes != nil {
			go m.onRoutes(all)
		}
	}
}

// SetExit, internete hangi eş üzerinden çıkılacağını ayarlar ("" = sunucu).
func (m *Mesh) SetExit(name string) {
	m.exitName.Store(&name)
	m.mu.Lock()
	m.resolveExitLocked()
	m.mu.Unlock()
}

func (m *Mesh) resolveExitLocked() {
	var want string
	if p := m.exitName.Load(); p != nil {
		want = *p
	}
	var found *meshPeer
	for _, p := range m.peers {
		if want != "" && !p.isServer && p.name == want && p.canExit {
			found = p
		}
	}
	m.exitPeer.Store(found)
}

// ExitStatus: seçili çıkış noktası ve şu an doğrudan kullanılıp kullanılmadığı.
func (m *Mesh) ExitStatus() (name string, active bool) {
	if p := m.exitName.Load(); p != nil {
		name = *p
	}
	if p := m.exitPeer.Load(); p != nil {
		p.mu.Lock()
		active = p.directLocked(m.now())
		p.mu.Unlock()
	}
	return
}

// publicDst: çıkış noktası üzerinden gidebilecek hedef (özel ağlar hariç).
func publicDst(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

func (m *Mesh) removePeerLocked(p *meshPeer) {
	if m.serverPeer.Load() == p {
		m.serverPeer.Store(nil)
	}
	delete(m.peers, p.ip)
	delete(m.byKey, string(p.pub))
	for i, r := range m.idx {
		if r.peer == p {
			delete(m.idx, i)
		}
	}
	for i, pp := range m.pendIdx {
		if pp == p {
			delete(m.pendIdx, i)
		}
	}
}

// ---- UDP ----

func (m *Mesh) send(b []byte, to netip.AddrPort) { m.sendP(b, to, nil) }

// sendP: sanal (aktarıcı) adreslere eşin anahtarıyla aktarıcı üzerinden gönderir.
func (m *Mesh) sendP(b []byte, to netip.AddrPort, pub []byte) {
	if !to.IsValid() || (isRelayEP(to) && pub == nil) {
		return
	}
	m.writeTo(b, to, pub)
}

func (m *Mesh) pingServer() {
	m.mu.RLock()
	id, key, to := m.nodeID, m.pingKey, m.srvUDP
	m.mu.RUnlock()
	if id == nil {
		return
	}
	pkt := make([]byte, 0, 41)
	pkt = append(pkt, msgSrvPing)
	pkt = append(pkt, id...)
	pkt = binary.BigEndian.AppendUint64(pkt, uint64(time.Now().Unix()))
	pkt = append(pkt, pingMAC(key, pkt[1:17], pkt[17:25])...)
	m.send(pkt, to)
}

func (m *Mesh) recvLoop() {
	bufs := make([][]byte, udpBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, udpBufSize)
	}
	sizes := make([]int, udpBatchSize)
	srcs := make([]netip.AddrPort, udpBatchSize)
	for {
		cnt, err := m.batch.ReadBatch(bufs, sizes, srcs)
		if err != nil {
			if m.ctx.Err() != nil {
				return
			}
			time.Sleep(time.Millisecond)
			continue
		}
		now := time.Now()
		for i := 0; i < cnt; i++ {
			if sizes[i] > 0 {
				m.handlePacket(bufs[i][:sizes[i]], netip.AddrPortFrom(srcs[i].Addr().Unmap(), srcs[i].Port()), now)
			}
		}
	}
}

func (m *Mesh) handlePacket(pkt []byte, src netip.AddrPort, now time.Time) {
	if m.viaTunnel(src.Addr()) {
		return // tünelin içinden gelen P2P paketi: döngü olur, yok say
	}
	if m.noDirect.Load() && src != m.srvUDP && m.relayByAddr(src) == nil {
		return
	}
	switch pkt[0] {
	case msgData:
		m.handleData(pkt, src, now)
	case msgInit:
		m.handleInit(pkt, src)
	case msgResp:
		m.handleResp(pkt, src)
	case msgPunch:
		m.handlePunch(pkt, src)
	case msgRelayRecv:
		m.handleRelayed(pkt, src, now)
	case msgRelayAck:
		m.handleRelayAck(pkt, src)
	case msgSrvPong:
		if len(pkt) == 7 && src.Addr() == m.server {
			ep := netip.AddrPortFrom(netip.AddrFrom4([4]byte(pkt[1:5])), binary.BigEndian.Uint16(pkt[5:7]))
			m.mu.Lock()
			m.publicEP = ep
			m.mu.Unlock()
		}
	}
}

func (m *Mesh) registerKP(p *meshPeer, kp *keypair) {
	m.mu.Lock()
	m.idx[kp.localIdx] = keyRef{p, kp}
	m.mu.Unlock()
}

func (m *Mesh) unregisterKP(kp *keypair) {
	if kp == nil {
		return
	}
	m.mu.Lock()
	delete(m.idx, kp.localIdx)
	m.mu.Unlock()
}

func (m *Mesh) handleInit(pkt []byte, src netip.AddrPort) {
	// Sel saldırısına karşı: saniyede en çok ~100 el sıkışma işlenir (her biri 2 DH).
	now := time.Now()
	if now.Sub(m.initWindow) > time.Second {
		m.initWindow, m.initCount = now, 0
	}
	if m.initCount++; m.initCount > 100 {
		return
	}
	ir, err := consumeInit(m.static, pkt)
	if err != nil {
		return
	}
	m.mu.RLock()
	p := m.byKey[string(ir.peerPub)]
	m.mu.RUnlock()
	if p == nil {
		return // bilinmeyen cihaz
	}
	p.mu.Lock()
	if p.lastTS != nil && bytes.Compare(ir.ts, p.lastTS) <= 0 {
		p.mu.Unlock()
		return // tekrar saldırısı / eski el sıkışma
	}
	resp, kp, err := createResp(ir)
	if err != nil {
		p.mu.Unlock()
		return
	}
	p.lastTS = ir.ts
	old := p.next
	p.next = kp
	p.mu.Unlock()
	m.unregisterKP(old)
	m.registerKP(p, kp)
	m.sendP(resp, src, p.pub)
}

func (m *Mesh) handleResp(pkt []byte, src netip.AddrPort) {
	if len(pkt) != respLen {
		return
	}
	i := binary.LittleEndian.Uint32(pkt[5:9])
	m.mu.RLock()
	p := m.pendIdx[i]
	m.mu.RUnlock()
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.pending == nil || p.pending.idx != i {
		p.mu.Unlock()
		return
	}
	kp, err := consumeResp(m.static, p.pending, pkt)
	if err != nil {
		p.mu.Unlock()
		return
	}
	p.rtt = time.Since(p.pending.sent)
	p.pending = nil
	drop := p.prev
	p.prev, p.cur = p.cur, kp
	now := time.Now()
	p.setEndpointLocked(src, now)
	p.lastRx, p.lastHandshake = now, now
	p.mu.Unlock()
	m.mu.Lock()
	delete(m.pendIdx, i)
	m.mu.Unlock()
	m.unregisterKP(drop)
	m.registerKP(p, kp)
	logLink(p.name, src)
	m.sendKeepalive(p) // yanıtlayıcının anahtarı onaylaması için
}

func (m *Mesh) handlePunch(pkt []byte, src netip.AddrPort) {
	if len(pkt) != 33 {
		return
	}
	m.mu.RLock()
	p := m.byKey[string(pkt[1:33])]
	m.mu.RUnlock()
	if p == nil {
		return
	}
	p.mu.Lock()
	known := false
	for _, c := range p.candidates {
		if c == src {
			known = true
		}
	}
	if !known && len(p.candidates) < 24 {
		p.candidates = append([]netip.AddrPort{src}, p.candidates...)
	}
	if p.initiator && !p.directLocked(time.Now()) && time.Since(p.lastInit) > 500*time.Millisecond {
		p.lastInit = time.Time{}
	}
	if p.initiator && isRelayEP(p.endpoint) && time.Since(p.lastUpgrade) > time.Second {
		p.lastUpgrade = time.Time{} // karşı taraf doğrudan yolu deniyor: hemen el sıkış
	}
	p.mu.Unlock()
}

func (m *Mesh) handleData(pkt []byte, src netip.AddrPort, now time.Time) {
	if len(pkt) < dataHdrLen {
		return
	}
	m.mu.RLock()
	ref, ok := m.idx[binary.LittleEndian.Uint32(pkt[1:5])]
	m.mu.RUnlock()
	if !ok {
		return
	}
	plain, err := ref.kp.decryptInPlace(pkt, now)
	if err != nil {
		return
	}
	p := ref.peer
	p.mu.Lock()
	var drop *keypair
	if p.next == ref.kp { // yanıtlayıcı: anahtar onaylandı
		drop = p.prev
		p.prev, p.cur, p.next = p.cur, p.next, nil
		p.lastHandshake = now
		logLink(p.name, src)
	}
	p.setEndpointLocked(src, now) // dolaşım (roaming) + doğrudan yol önceliği
	p.lastRx = now
	p.mu.Unlock()
	m.unregisterKP(drop)
	if len(plain) == 0 {
		return // keepalive
	}
	// Eş yalnızca kendi IP'siyle gönderebilir; seçili çıkış noktası ise internetten
	// dönen cevapları (genel IP kaynaklı) da iletebilir.
	// Sunucu her kaynaktan iletebilir (internet, diğer cihazlar).
	if s, ok := ipv4Src(plain); !ok || (!p.isServer && s != p.ip && !(p == m.exitPeer.Load() && publicDst(s)) && !p.ownsRoute(s)) {
		return
	}
	// Hedef bu cihaz olmalı; ya da bu cihaz çıkış noktasıysa genel internet.
	// (Eşlerin bu cihazın yerel ağına sızması engellenir.)
	if d, _ := ipv4Dst(plain); d != m.selfIP && !m.inMyRoutes(d) && (p.isServer || !(m.advertiseExit.Load() && publicDst(d))) {
		return
	}
	// Erişim kuralları: P2P gelen trafik burada denetlenir (sunucu üzerinden
	// gelenler sunucuda denetlendi).
	if !p.isServer && !m.flt.check(plain, p.ip) {
		return
	}
	p.rx.Add(uint64(len(plain)))
	m.dev.Write(plain)
}

func (m *Mesh) sendKeepalive(p *meshPeer) {
	p.mu.Lock()
	kp, to := p.cur, p.endpoint
	p.lastTx = time.Now()
	p.mu.Unlock()
	if kp == nil {
		return
	}
	if b, err := kp.encrypt(nil); err == nil {
		m.sendP(b, to, p.pub)
	}
}

// TrySend, hedef doğrudan bağlı bir eşse paketi UDP ile gönderir.
// (Ölçümlerde senkron gönderim, kuyruk+toplu gönderimden hızlı çıktı.)
func (m *Mesh) TrySend(pkt []byte) bool {
	dst, ok := ipv4Dst(pkt)
	if !ok {
		return false
	}
	now := m.now()
	m.mu.RLock()
	p := m.peers[dst]
	m.mu.RUnlock()
	// 1) Hedef doğrudan bağlı bir eş mi?
	if p != nil && m.sendTo(p, pkt, now) {
		return true
	}
	// 2) Hedef, bir eşin paylaştığı yerel ağda mı? (alt ağ yönlendirici)
	if p == nil {
		if ow := m.routeOwner(dst); ow != nil {
			if m.sendTo(ow, pkt, now) {
				return true
			}
			p = ow // doğrudan yoksa sunucu üzerinden (sunucu sahibini bilir)
		}
	}
	// 3) İnternet hedefi ve seçili çıkış noktası doğrudan bağlı mı?
	if p == nil && !m.subnet.Contains(dst) && publicDst(dst) {
		if ex := m.exitPeer.Load(); ex != nil && m.sendTo(ex, pkt, now) {
			return true
		}
	}
	// 4) Geri kalan her şey: sunucuya UDP hızlı yoldan (açıksa).
	if sp := m.serverPeer.Load(); sp != nil && sp != p && m.sendTo(sp, pkt, now) {
		return true
	}
	return false // TLS tüneli
}

func (m *Mesh) sendTo(p *meshPeer, pkt []byte, now time.Time) bool {
	p.mu.Lock()
	if !p.directLocked(now) {
		p.mu.Unlock()
		return false
	}
	kp, to := p.cur, p.endpoint
	p.lastTx = now
	p.mu.Unlock()
	if len(pkt)+dataHdrLen+16 > udpBufSize {
		return false // çok büyük: sunucu tüneline bırak
	}
	bp := udpPool.Get().(*[]byte)
	out, err := kp.encryptTo((*bp)[:0], pkt)
	if err == nil {
		err = m.writeTo(out, to, p.pub)
	}
	*bp = out[:0]
	udpPool.Put(bp)
	if err != nil {
		return false
	}
	p.tx.Add(uint64(len(pkt)))
	return true
}

// routeOwner: hedefi içeren en uzun önekli paylaşılan ağın sahibi eş.
func (m *Mesh) routeOwner(dst netip.Addr) *meshPeer {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var best *meshPeer
	bits := -1
	for _, p := range m.peers {
		for _, r := range p.routes {
			if r.Contains(dst) && r.Bits() > bits {
				best, bits = p, r.Bits()
			}
		}
	}
	return best
}

// viaTunnel: adres tünelin içinden mi gider? Öyleyse P2P adresi olarak
// kullanılamaz (paketler kendi tünelimize girer: yönlendirme döngüsü).
func (m *Mesh) viaTunnel(a netip.Addr) bool {
	if m.subnet.Contains(a) {
		return true
	}
	if nets := m.tunnelNets.Load(); nets != nil {
		for _, p := range *nets {
			if p.Contains(a) {
				return true
			}
		}
	}
	return false
}

func (m *Mesh) inMyRoutes(ip netip.Addr) bool {
	for _, r := range m.myRoutes {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}

// setServerPeer: sunucuyu UDP hızlı yol için özel bir eş olarak ekler.
func (m *Mesh) setServerPeer(pub []byte, gw netip.Addr, udp netip.AddrPort) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old := m.serverPeer.Load(); old != nil {
		if bytes.Equal(old.pub, pub) {
			old.mu.Lock()
			old.candidates = []netip.AddrPort{udp}
			old.mu.Unlock()
			return
		}
		m.removePeerLocked(old) // sunucu yeniden başladı: yeni anahtar
	}
	p := &meshPeer{name: "sunucu", ip: gw, pub: pub, initiator: true, isServer: true,
		candidates: []netip.AddrPort{udp}}
	m.peers[gw] = p
	m.byKey[string(pub)] = p
	m.serverPeer.Store(p)
}

// UDPActive: VPN trafiği şu an UDP hızlı yoldan mı akıyor.
func (m *Mesh) UDPActive() bool {
	p := m.serverPeer.Load()
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.directLocked(m.now())
}

func (m *Mesh) timerLoop() {
	t := time.NewTicker(meshTick)
	defer t.Stop()
	lastPing := time.Time{}
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now()
		if now.Sub(lastPing) > meshPingInterval {
			m.pingServer()
			lastPing = now
		}
		m.tickRelays(now, false)
		m.mu.RLock()
		peers := make([]*meshPeer, 0, len(m.peers))
		for _, p := range m.peers {
			peers = append(peers, p)
		}
		online := m.online
		m.mu.RUnlock()
		for _, p := range peers {
			m.tickPeer(p, now, online)
		}
	}
}

func (m *Mesh) tickPeer(p *meshPeer, now time.Time, online bool) {
	p.mu.Lock()
	var drop []*keypair
	for _, k := range []**keypair{&p.prev, &p.cur, &p.next} {
		if *k != nil && (*k).expired(now) {
			drop = append(drop, *k)
			*k = nil
		}
	}
	if p.cur != nil && now.Sub(p.lastRx) > meshDeadAfter {
		p.endpoint = netip.AddrPort{} // bağlantı öldü: aktarmaya düş
	}
	targets := append([]netip.AddrPort(nil), p.candidates...)
	if p.endpoint.IsValid() {
		targets = append([]netip.AddrPort{p.endpoint}, targets...)
	}
	if !p.isServer && m.home.Load() != nil {
		targets = append(targets, relayEP(p.pub)) // doğrudan olmazsa aktarıcı
	}
	targets = dedupAP(targets)
	needKey := p.cur == nil || !p.endpoint.IsValid() || now.Sub(p.cur.created) > rekeyAfter
	// Aktarıcıdayken doğrudan yolu düzenli aralıklarla yeniden dene (bulunca ona geçilir).
	onRelay := isRelayEP(p.endpoint) && p.directLocked(now)
	upgrade := onRelay && !needKey && now.Sub(p.lastUpgrade) > relayUpgradeEvery && len(p.candidates) > 0
	var initMsg []byte
	var punch bool
	var oldPend uint32
	if online && len(targets) > 0 {
		if p.initiator && (needKey && now.Sub(p.lastInit) > meshInitRetry || upgrade) {
			msg, pend, err := createInit(m.static, p.pub, now)
			if err == nil {
				if p.pending != nil {
					oldPend = p.pending.idx
				}
				p.pending, p.lastInit, initMsg = pend, now, msg
				if upgrade {
					p.lastUpgrade = now
					targets = directOnly(targets) // yalnızca doğrudan adaylar: aktarıcı yolu bozulmasın
				}
			}
		}
		if !p.initiator && (p.cur == nil || !p.endpoint.IsValid() || upgrade) && now.Sub(p.lastPunch) > meshPunchEvery {
			p.lastPunch, punch = now, true
			if upgrade {
				p.lastUpgrade = now
			}
		}
	}
	ka := meshKeepalive
	if p.isServer {
		ka = 5 * time.Second // sunucu ölü yolu çabuk fark etsin
	}
	keep := p.directLocked(now) && now.Sub(p.lastTx) > ka
	pend := p.pending
	p.mu.Unlock()

	for _, k := range drop {
		m.unregisterKP(k)
	}
	if initMsg != nil {
		m.mu.Lock()
		if oldPend != 0 {
			delete(m.pendIdx, oldPend)
		}
		m.pendIdx[pend.idx] = p
		m.mu.Unlock()
		for _, t := range targets {
			m.sendP(initMsg, t, p.pub)
		}
	}
	if punch {
		pk := append([]byte{msgPunch}, m.pub...)
		for _, t := range directOnly(targets) {
			m.send(pk, t)
		}
	}
	if keep {
		m.sendKeepalive(p)
	}
}

func directOnly(in []netip.AddrPort) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, len(in))
	for _, a := range in {
		if !isRelayEP(a) {
			out = append(out, a)
		}
	}
	return out
}

func logLink(name string, src netip.AddrPort) {
	if isRelayEP(src) {
		log.Printf("mesh: %s ile aktarıcı üzerinden bağlantı / link via relay", name)
	} else {
		log.Printf("mesh: %s ile doğrudan bağlantı / direct link (%s)", name, src)
	}
}

func dedupAP(in []netip.AddrPort) []netip.AddrPort {
	seen := map[netip.AddrPort]bool{}
	out := in[:0]
	for _, a := range in {
		if a.IsValid() && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

// ---- durum ----

type PeerStatus struct {
	Routes        []string  `json:"routes,omitempty"`
	CanExit       bool      `json:"can_exit"`
	Name          string    `json:"name"`
	IP            string    `json:"ip"`
	Direct        bool      `json:"direct"`
	Relay         string    `json:"relay,omitempty"` // doğrudan değilse kullanılan aktarıcı
	Endpoint      string    `json:"endpoint,omitempty"`
	LastHandshake time.Time `json:"last_handshake"`
	RTT           float64   `json:"rtt_ms,omitempty"`
	RX            uint64    `json:"rx"`
	TX            uint64    `json:"tx"`
}

func (m *Mesh) Status() (online bool, public string, peers []PeerStatus) {
	m.mu.RLock()
	online = m.online
	if m.publicEP.IsValid() {
		public = m.publicEP.String()
	}
	list := make([]*meshPeer, 0, len(m.peers))
	for _, p := range m.peers {
		if !p.isServer {
			list = append(list, p)
		}
	}
	m.mu.RUnlock()
	now := time.Now()
	peers = []PeerStatus{}
	for _, p := range list {
		p.mu.Lock()
		var rs []string
		for _, r := range p.routes {
			rs = append(rs, r.String())
		}
		ps := PeerStatus{Routes: rs, CanExit: p.canExit, Name: p.name, IP: p.ip.String(), Direct: p.directLocked(now), LastHandshake: p.lastHandshake,
			RX: p.rx.Load(), TX: p.tx.Load()}
		if ps.Direct && isRelayEP(p.endpoint) {
			ps.Direct = false
			if h := m.home.Load(); h != nil {
				ps.Relay = h.name
			} else {
				ps.Relay = "?"
			}
			ps.RTT = float64(p.rtt) / 1e6
		} else if ps.Direct {
			ps.Endpoint = p.endpoint.String()
			ps.RTT = float64(p.rtt) / 1e6
		}
		p.mu.Unlock()
		peers = append(peers, ps)
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].Name < peers[j].Name })
	return
}
