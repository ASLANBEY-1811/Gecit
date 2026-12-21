package main

// Mesh koordinasyon sunucusu (Tailscale'deki "control server" + STUN benzeri).
//
// Her cihaz TLS üzerinden GET /mesh ile bağlanır, X25519 açık anahtarını ve
// yerel UDP adreslerini bildirir. Sunucu, cihazın dışarıdan görünen (NAT sonrası)
// UDP adresini imzalı UDP ping'leriyle öğrenir ve tüm cihazlara güncel eş
// listesini NDJSON akışı olarak iter. Sunucu hiçbir özel anahtarı görmez.
// Doğrudan bağlantı kurulamazsa trafik zaten TLS tüneli üzerinden aktarılır.

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	meshPath         = "/mesh"
	meshPingInterval = 15 * time.Second
	meshPushInterval = 25 * time.Second
)

type MeshPeer struct {
	Name      string   `json:"name"`
	IP        string   `json:"ip"`
	Key       string   `json:"key"` // base64 X25519 açık anahtar
	Endpoints []string `json:"endpoints"`
	Exit      bool     `json:"exit,omitempty"`   // internet çıkış noktası olarak kullanılabilir
	Routes    []string `json:"routes,omitempty"` // paylaştığı yerel ağlar (alt ağ yönlendirici)
}

type meshMsg struct {
	Type    string      `json:"type"` // hello | peers | ping
	ID      string      `json:"id,omitempty"`
	PingKey string      `json:"ping_key,omitempty"`
	UDPPort int         `json:"udp_port,omitempty"`
	SrvKey  string      `json:"server_key,omitempty"` // VPN UDP hızlı yolu için sunucu anahtarı
	Gateway string      `json:"gateway,omitempty"`    // sunucunun tünel IP'si
	ACL     *ACL        `json:"acl,omitempty"`        // cihazın P2P'de uygulayacağı erişim kuralları
	Self    *MeshPeer   `json:"self,omitempty"`
	Peers   []MeshPeer  `json:"peers,omitempty"`
	Relays  []RelayInfo `json:"relays,omitempty"` // bölgesel aktarıcılar + bu cihaza özel belirteç
}

// RelayInfo: cihaza bildirilen aktarıcı (belirteç cihazın açık anahtarına bağlıdır).
type RelayInfo struct {
	Name  string `json:"name"`
	Addr  string `json:"addr"`
	Exp   int64  `json:"exp"`
	Token string `json:"token"`
}

// relaysFor: aktarıcı belirteçleri günde bir yenilenir (mesaj değişmedikçe yeniden gönderilmez).
func (m *meshCoord) relaysFor(pubB64 string) []RelayInfo {
	cfg := m.srv.store.Get()
	if len(cfg.Relays) == 0 {
		return nil
	}
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return nil
	}
	day := int64(24 * 3600)
	exp := (time.Now().Unix()/day)*day + int64(relayTokenTTL.Seconds())
	var out []RelayInfo
	for _, r := range cfg.Relays {
		sec, err := hex.DecodeString(r.Secret)
		if err != nil || len(sec) < 32 {
			continue
		}
		out = append(out, RelayInfo{Name: r.Name, Addr: r.Addr, Exp: exp, Token: hex.EncodeToString(relayToken(sec, pub, exp))})
	}
	return out
}

type meshNode struct {
	routes  []netip.Prefix // paylaştığı yerel ağlar
	peer    bool           // diğer cihazlarla doğrudan bağlantıya katılıyor (mesh açık)
	exit    bool
	name    string
	ip      netip.Addr
	pub     string
	id      [16]byte
	pingKey [32]byte
	local   []netip.AddrPort
	public  netip.AddrPort
	seen    time.Time
	notify  chan struct{}
	conn    net.Conn
}

func (n *meshNode) endpoints() []string {
	var out []string
	if n.public.IsValid() {
		out = append(out, n.public.String())
	}
	for _, l := range n.local {
		if l != n.public {
			out = append(out, l.String())
		}
	}
	return out
}

type meshCoord struct {
	srv   *Server
	mu    sync.Mutex
	nodes map[string]*meshNode // ad -> düğüm
	byID  map[[16]byte]*meshNode
	byPub map[string]*meshNode // base64 açık anahtar -> düğüm
	vpn   *udpVPN
	udp   *net.UDPConn
}

func newMeshCoord(s *Server) *meshCoord {
	return &meshCoord{srv: s, nodes: map[string]*meshNode{}, byID: map[[16]byte]*meshNode{},
		byPub: map[string]*meshNode{}, vpn: newUDPVPN(s)}
}

func (m *meshCoord) udpPort() int {
	if m.udp == nil {
		return 0
	}
	return m.udp.LocalAddr().(*net.UDPAddr).Port
}

// prune: silinen/devre dışı kullanıcıların düğümlerini çıkar.
func (m *meshCoord) prune(valid map[string]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, n := range m.nodes {
		if !valid[n.name+"|"+n.ip.String()] {
			n.conn.Close()
			delete(m.nodes, name)
			delete(m.byID, n.id)
			delete(m.byPub, n.pub)
		}
	}
	m.broadcastLocked()
}

// aclChanged: kurallar değişti; tüm cihazlara yeni eş listesi ve kurallar gitsin.
func (m *meshCoord) aclChanged() {
	m.mu.Lock()
	m.broadcastLocked()
	m.mu.Unlock()
}

func (m *meshCoord) broadcastLocked() {
	for _, n := range m.nodes {
		select {
		case n.notify <- struct{}{}:
		default:
		}
	}
}

func (m *meshCoord) peersFor(self *meshNode) []MeshPeer {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []MeshPeer{}
	if !self.peer {
		return out
	}
	acl := m.srv.aclFor(self.ip)
	for _, n := range m.nodes {
		if n == self || !n.peer || !m.srv.sameNetwork(self.ip, n.ip) {
			continue
		}
		// Yalnızca aralarında izin olan cihazlar birbirini görür.
		ok := acl.reachable(self.ip, n.ip) || (n.exit && acl.allowed(self.ip, netip.MustParseAddr("8.8.8.8"), 0))
		for _, r := range n.routes {
			ok = ok || acl.allowed(self.ip, r.Addr().Next(), 0)
		}
		if !ok {
			continue
		}
		var rs []string
		for _, r := range n.routes {
			rs = append(rs, r.String())
		}
		out = append(out, MeshPeer{Name: shortName(n.name), IP: n.ip.String(), Key: n.pub, Endpoints: n.endpoints(), Exit: n.exit, Routes: rs})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// parseRoutes: cihazın paylaştığı ağları doğrular (VPN ağıyla çakışan,
// çok geniş veya varsayılan rota olanlar reddedilir).
func (m *meshCoord) parseRoutes(s, network string) []netip.Prefix {
	if network != "" {
		return nil // hesap ağlarında yerel ağ paylaşımı yok (ağlar arası rota çakışmasını önler)
	}
	vpn := netip.MustParsePrefix(m.srv.store.Get().Subnet).Masked()
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(f))
		if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Overlaps(vpn) || len(out) >= 16 {
			continue
		}
		out = append(out, p.Masked())
	}
	return out
}

// Routes: paylaşılan ağ -> sahibi cihazın tünel IP'si (ilk gelen kazanır).
func (m *meshCoord) Routes() map[netip.Prefix]netip.Addr {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[netip.Prefix]netip.Addr{}
	names := make([]string, 0, len(m.nodes))
	for n := range m.nodes {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, p := range m.nodes[n].routes {
			if _, ok := out[p]; !ok {
				out[p] = m.nodes[n].ip
			}
		}
	}
	return out
}

func parseEndpoints(s string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, f := range strings.Split(s, ",") {
		if ap, err := netip.ParseAddrPort(strings.TrimSpace(f)); err == nil && ap.Addr().Is4() && len(out) < 16 {
			out = append(out, ap)
		}
	}
	return out
}

func (m *meshCoord) handleControl(c net.Conn, req *http.Request, u User) {
	if m.udp == nil {
		fmt.Fprint(c, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	key, err := base64.StdEncoding.DecodeString(req.Header.Get("X-Mesh-Key"))
	if err != nil || len(key) != 32 {
		fmt.Fprint(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	ip, err := netip.ParseAddr(u.IP)
	if err != nil {
		return
	}
	n := &meshNode{name: u.Name, ip: ip, pub: base64.StdEncoding.EncodeToString(key),
		local: parseEndpoints(req.Header.Get("X-Mesh-Endpoints")), seen: time.Now(),
		exit:   req.Header.Get("X-Mesh-Exit") == "1",
		peer:   req.Header.Get("X-Mesh-Peer") != "0",
		routes: m.parseRoutes(req.Header.Get("X-Mesh-Routes"), u.Network),
		notify: make(chan struct{}, 1), conn: c}
	rand.Read(n.id[:])
	rand.Read(n.pingKey[:])

	m.mu.Lock()
	if old := m.nodes[u.Name]; old != nil {
		old.conn.Close()
		delete(m.byID, old.id)
		delete(m.byPub, old.pub)
	}
	m.nodes[u.Name] = n
	m.byID[n.id] = n
	m.byPub[n.pub] = n
	m.broadcastLocked()
	m.mu.Unlock()
	if len(n.routes) > 0 {
		go m.srv.routesChanged()
	}
	m.srv.logf("mesh: %s katıldı / joined (%s)", u.Name, ip)

	defer func() {
		m.mu.Lock()
		if m.nodes[u.Name] == n {
			delete(m.nodes, u.Name)
			delete(m.byID, n.id)
			delete(m.byPub, n.pub)
			m.broadcastLocked()
		}
		m.mu.Unlock()
		if len(n.routes) > 0 {
			go m.srv.routesChanged()
		}
		m.srv.logf("mesh: %s ayrıldı / left", u.Name)
	}()

	fmt.Fprint(c, "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n")
	c.SetDeadline(time.Time{})
	bw := bufio.NewWriter(c)
	enc := json.NewEncoder(bw)
	send := func(msg meshMsg) error {
		c.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if err := enc.Encode(msg); err != nil {
			return err
		}
		return bw.Flush()
	}
	self := &MeshPeer{Name: n.name, IP: n.ip.String(), Key: n.pub}
	if err := send(meshMsg{Type: "hello", ID: hex.EncodeToString(n.id[:]), PingKey: hex.EncodeToString(n.pingKey[:]),
		UDPPort: m.udpPort(), Self: self, SrvKey: m.vpn.pubB64(), Gateway: m.srv.gw.Addr().String(), Relays: m.relaysFor(n.pub)}); err != nil {
		return
	}
	// İstemci kapatınca fark etmek için okuma döngüsü
	closed := make(chan struct{})
	go func() {
		buf := make([]byte, 256)
		for {
			if _, err := c.Read(buf); err != nil {
				close(closed)
				return
			}
		}
	}()
	t := time.NewTicker(meshPushInterval)
	defer t.Stop()
	last := ""
	for {
		peers := m.peersFor(n)
		acl := m.srv.aclFor(n.ip)
		relays := m.relaysFor(n.pub)
		b, _ := json.Marshal(meshMsg{Peers: peers, ACL: acl, Relays: relays})
		if string(b) != last {
			if err := send(meshMsg{Type: "peers", Peers: peers, ACL: acl, Relays: relays}); err != nil {
				return
			}
			last = string(b)
		}
		select {
		case <-closed:
			return
		case <-n.notify:
		case <-t.C:
			if err := send(meshMsg{Type: "ping"}); err != nil {
				return
			}
		}
	}
}

func pingMAC(key []byte, id []byte, ts []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte{msgSrvPing})
	h.Write(id)
	h.Write(ts)
	return h.Sum(nil)[:16]
}

// serveUDP: imzalı ping'lerle cihazların dış adreslerini öğrenir (STUN benzeri).
// Ping: [5][id:16][ts:8][mac:16]   Pong: [6][ip:4][port:2]
func (m *meshCoord) serveUDP(conn *net.UDPConn) {
	m.vpn.conn = conn
	batch := newUDPBatch(conn, udpBatchSize)
	bufs := make([][]byte, udpBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, udpBufSize)
	}
	sizes := make([]int, udpBatchSize)
	srcs := make([]netip.AddrPort, udpBatchSize)
	for {
		cnt, err := batch.ReadBatch(bufs, sizes, srcs)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(time.Millisecond)
			continue
		}
		now := time.Now()
		for i := 0; i < cnt; i++ {
			n := sizes[i]
			if n == 0 {
				continue
			}
			pkt, src := bufs[i][:n], netip.AddrPortFrom(srcs[i].Addr().Unmap(), srcs[i].Port())
			switch pkt[0] {
			case msgData:
				m.vpn.handleData(pkt, src, now)
			case msgInit:
				m.vpn.handleInit(pkt, src)
			case msgSrvPing:
				if n == 41 {
					m.handlePing(conn, pkt, src)
				}
			}
		}
	}
}

func (m *meshCoord) handlePing(conn *net.UDPConn, buf []byte, src netip.AddrPort) {
	var id [16]byte
	copy(id[:], buf[1:17])
	ts := int64(binary.BigEndian.Uint64(buf[17:25]))
	if d := time.Since(time.Unix(ts, 0)); d > 2*time.Minute || d < -2*time.Minute {
		return
	}
	m.mu.Lock()
	node := m.byID[id]
	if node == nil || !hmac.Equal(buf[25:41], pingMAC(node.pingKey[:], buf[1:17], buf[17:25])) {
		m.mu.Unlock()
		return
	}
	changed := node.public != src
	node.public = src
	node.seen = time.Now()
	if changed {
		m.broadcastLocked()
	}
	m.mu.Unlock()
	var pong [7]byte
	pong[0] = msgSrvPong
	a := src.Addr().As4()
	copy(pong[1:5], a[:])
	binary.BigEndian.PutUint16(pong[5:], src.Port())
	conn.WriteToUDPAddrPort(pong[:], src)
}

// ipForKey: kontrol kanalıyla kayıtlı cihazın açık anahtarından tünel IP'si.
func (m *meshCoord) ipForKey(pub string) (netip.Addr, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.byPub[pub]
	if n == nil {
		return netip.Addr{}, false
	}
	return n.ip, true
}

type MeshNodeInfo struct {
	Exit      bool      `json:"exit"`
	Name      string    `json:"name"`
	IP        string    `json:"ip"`
	Endpoints []string  `json:"endpoints"`
	Seen      time.Time `json:"seen"`
}

func (m *meshCoord) Nodes() []MeshNodeInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []MeshNodeInfo{}
	for _, n := range m.nodes {
		out = append(out, MeshNodeInfo{n.exit, n.name, n.ip.String(), n.endpoints(), n.seen})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
