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
	Exit      bool     `json:"exit,omitempty"` // internet çıkış noktası olarak kullanılabilir
}

type meshMsg struct {
	Type    string     `json:"type"` // hello | peers | ping
	ID      string     `json:"id,omitempty"`
	PingKey string     `json:"ping_key,omitempty"`
	UDPPort int        `json:"udp_port,omitempty"`
	Self    *MeshPeer  `json:"self,omitempty"`
	Peers   []MeshPeer `json:"peers,omitempty"`
}

type meshNode struct {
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
	udp   *net.UDPConn
}

func newMeshCoord(s *Server) *meshCoord {
	return &meshCoord{srv: s, nodes: map[string]*meshNode{}, byID: map[[16]byte]*meshNode{}}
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
		}
	}
	m.broadcastLocked()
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
	for _, n := range m.nodes {
		if n == self {
			continue
		}
		out = append(out, MeshPeer{Name: n.name, IP: n.ip.String(), Key: n.pub, Endpoints: n.endpoints(), Exit: n.exit})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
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
		notify: make(chan struct{}, 1), conn: c}
	rand.Read(n.id[:])
	rand.Read(n.pingKey[:])

	m.mu.Lock()
	if old := m.nodes[u.Name]; old != nil {
		old.conn.Close()
		delete(m.byID, old.id)
	}
	m.nodes[u.Name] = n
	m.byID[n.id] = n
	m.broadcastLocked()
	m.mu.Unlock()
	m.srv.logf("mesh: %s katıldı / joined (%s)", u.Name, ip)

	defer func() {
		m.mu.Lock()
		if m.nodes[u.Name] == n {
			delete(m.nodes, u.Name)
			delete(m.byID, n.id)
			m.broadcastLocked()
		}
		m.mu.Unlock()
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
		UDPPort: m.udpPort(), Self: self}); err != nil {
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
		b, _ := json.Marshal(peers)
		if string(b) != last {
			if err := send(meshMsg{Type: "peers", Peers: peers}); err != nil {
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
	buf := make([]byte, 1500)
	for {
		n, src, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		if n != 41 || buf[0] != msgSrvPing {
			continue
		}
		var id [16]byte
		copy(id[:], buf[1:17])
		ts := int64(binary.BigEndian.Uint64(buf[17:25]))
		if d := time.Since(time.Unix(ts, 0)); d > 2*time.Minute || d < -2*time.Minute {
			continue
		}
		m.mu.Lock()
		node := m.byID[id]
		if node == nil || !hmac.Equal(buf[25:41], pingMAC(node.pingKey[:], buf[1:17], buf[17:25])) {
			m.mu.Unlock()
			continue
		}
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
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
