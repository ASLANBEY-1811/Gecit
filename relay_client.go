package main

import (
	"encoding/binary"
	"encoding/hex"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"
)

// İstemci tarafı aktarıcı desteği. Cihaz tüm aktarıcılara kayıt olur ve gecikmeyi ölçer;
// doğrudan yol yoksa eşe paketleri en yakın (en düşük RTT) aktarıcıdan gönderir. Eş de
// kendi en yakın aktarıcısından cevap verir: her yön kendi tarafına yakın bir noktadan geçer.
// Aktarıcı yolu, eş başına sanal bir adresle (relayEP) temsil edilir; böylece el sıkışma,
// dolaşım ve anahtar yenileme mevcut kodla aynı kalır. Doğrudan yol bulununca ona geçilir.

const (
	relayDeadAfter  = 45 * time.Second
	directPreferFor = 5 * time.Second // doğrudan yol yaşıyorsa aktarıcıya geçme
)

var relayUpgradeEvery = 10 * time.Second // aktarıcıdayken doğrudan yolu yeniden dene

// relayPrefix: sanal adresler (fd67:6563:6974:7265::/64, "gecitre") gerçek ağda kullanılmaz.
var relayPrefix = [8]byte{0xfd, 0x67, 0x65, 0x63, 0x69, 0x74, 0x72, 0x65}

func relayEP(pub []byte) netip.AddrPort {
	var a [16]byte
	copy(a[:8], relayPrefix[:])
	copy(a[8:], pub[:8])
	return netip.AddrPortFrom(netip.AddrFrom16(a), 1)
}

func isRelayEP(ap netip.AddrPort) bool {
	if !ap.Addr().Is6() {
		return false
	}
	a := ap.Addr().As16()
	return [8]byte(a[:8]) == relayPrefix
}

type relayState struct {
	name  string
	addr  netip.AddrPort
	exp   int64
	token []byte

	mu      sync.Mutex
	lastReg time.Time
	lastAck time.Time
	rtt     time.Duration
}

func (r *relayState) alive(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.lastAck.IsZero() && now.Sub(r.lastAck) < relayDeadAfter
}

// setRelays: koordinatörden gelen liste (adlar DNS ile arka planda çözülür).
func (m *Mesh) setRelays(list []RelayInfo) {
	go func() {
		old := map[string]*relayState{}
		if cur := m.relays.Load(); cur != nil {
			for _, r := range *cur {
				old[r.name] = r
			}
		}
		var out []*relayState
		for _, ri := range list {
			tok, err := hex.DecodeString(ri.Token)
			if err != nil || len(tok) != 16 {
				continue
			}
			ua, err := net.ResolveUDPAddr("udp4", ri.Addr)
			if err != nil {
				log.Printf("aktarıcı / relay %s: %v", ri.Name, err)
				continue
			}
			ap := ua.AddrPort()
			ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
			r := &relayState{name: ri.Name, addr: ap, exp: ri.Exp, token: tok}
			if o := old[ri.Name]; o != nil && o.addr == ap {
				o.mu.Lock()
				r.lastReg, r.lastAck, r.rtt = o.lastReg, o.lastAck, o.rtt
				o.mu.Unlock()
			}
			out = append(out, r)
		}
		m.relays.Store(&out)
		m.tickRelays(time.Now(), true)
	}()
}

func (m *Mesh) relayByAddr(a netip.AddrPort) *relayState {
	if l := m.relays.Load(); l != nil {
		for _, r := range *l {
			if r.addr == a {
				return r
			}
		}
	}
	return nil
}

// tickRelays: kayıt yenileme (aynı zamanda gecikme ölçümü) ve en yakın aktarıcının seçimi.
func (m *Mesh) tickRelays(now time.Time, force bool) {
	l := m.relays.Load()
	if l == nil || len(*l) == 0 {
		m.home.Store(nil)
		return
	}
	var best *relayState
	var bestRTT time.Duration
	for _, r := range *l {
		r.mu.Lock()
		every := relayRegEvery
		if r.lastAck.IsZero() || now.Sub(r.lastAck) > relayDeadAfter {
			every = 3 * time.Second // ulaşılamıyor: daha sık dene
		}
		due := force || now.Sub(r.lastReg) >= every
		if due {
			r.lastReg = now
		}
		alive := !r.lastAck.IsZero() && now.Sub(r.lastAck) < relayDeadAfter
		rtt := r.rtt
		r.mu.Unlock()
		if due {
			pkt := make([]byte, 0, relayRegLen)
			pkt = append(pkt, msgRelayReg)
			pkt = append(pkt, m.pub...)
			pkt = binary.BigEndian.AppendUint64(pkt, uint64(r.exp))
			pkt = append(pkt, r.token...)
			pkt = binary.BigEndian.AppendUint64(pkt, uint64(now.UnixNano()))
			m.conn.WriteToUDPAddrPort(pkt, r.addr)
		}
		if alive && (best == nil || rtt < bestRTT) {
			best, bestRTT = r, rtt
		}
	}
	if prev := m.home.Load(); prev != best && best != nil {
		log.Printf("aktarıcı / relay: %s (%.0f ms)", best.name, float64(bestRTT)/1e6)
	}
	m.home.Store(best)
}

func (m *Mesh) handleRelayAck(pkt []byte, src netip.AddrPort) {
	r := m.relayByAddr(src)
	if r == nil || len(pkt) != 9 {
		return
	}
	sent := time.Unix(0, int64(binary.BigEndian.Uint64(pkt[1:9])))
	rtt := time.Since(sent)
	if rtt < 0 || rtt > 10*time.Second {
		return
	}
	r.mu.Lock()
	r.lastAck = time.Now()
	if r.rtt == 0 {
		r.rtt = rtt
	} else {
		r.rtt = (r.rtt*3 + rtt) / 4 // yumuşatılmış
	}
	r.mu.Unlock()
}

// handleRelayed: aktarıcıdan gelen paket; kaynak eşin sanal adresiyle işlenir.
func (m *Mesh) handleRelayed(pkt []byte, src netip.AddrPort, now time.Time) {
	if len(pkt) < 34 || m.relayByAddr(src) == nil {
		return
	}
	m.mu.RLock()
	p := m.byKey[string(pkt[1:33])]
	m.mu.RUnlock()
	if p == nil || p.isServer {
		return // bilinmeyen cihaz (başka ağ ya da eski)
	}
	inner, vsrc := pkt[33:], relayEP(p.pub)
	switch inner[0] {
	case msgData:
		m.handleData(inner, vsrc, now)
	case msgInit:
		m.handleInit(inner, vsrc)
	case msgResp:
		m.handleResp(inner, vsrc)
	}
}

// writeTo: gerçek adrese ya da (sanal adresse) en yakın aktarıcı üzerinden gönderir.
func (m *Mesh) writeTo(b []byte, to netip.AddrPort, peerPub []byte) error {
	if !isRelayEP(to) {
		if m.noDirect.Load() && to != m.srvUDP && m.relayByAddr(to) == nil {
			return errNoRelay // test: doğrudan yol yok
		}
		_, err := m.conn.WriteToUDPAddrPort(b, to)
		return err
	}
	h := m.home.Load()
	if h == nil || len(b)+33 > udpBufSize {
		return errNoRelay
	}
	bp := udpPool.Get().(*[]byte)
	out := append((*bp)[:0], msgRelaySend)
	out = append(out, peerPub...)
	out = append(out, b...)
	_, err := m.conn.WriteToUDPAddrPort(out, h.addr)
	*bp = out[:0]
	udpPool.Put(bp)
	return err
}

type relayErr string

func (e relayErr) Error() string { return string(e) }

const errNoRelay = relayErr("aktarıcı yok / no relay")

// setEndpointLocked: dolaşım kuralı + doğrudan yol önceliği.
func (p *meshPeer) setEndpointLocked(src netip.AddrPort, now time.Time) {
	if !isRelayEP(src) {
		p.endpoint, p.lastDirectRx = src, now
		return
	}
	if p.endpoint.IsValid() && !isRelayEP(p.endpoint) && now.Sub(p.lastDirectRx) < directPreferFor {
		return // doğrudan yol yaşıyor: aktarıcıdan gelen paket yolu değiştirmez
	}
	p.endpoint = src
}

// RelayStatus: arayüz için.
type RelayStatus struct {
	Name  string  `json:"name"`
	RTT   float64 `json:"rtt_ms"`
	Alive bool    `json:"alive"`
	Home  bool    `json:"home"`
}

func (m *Mesh) RelayStatus() []RelayStatus {
	var out []RelayStatus
	l := m.relays.Load()
	if l == nil {
		return out
	}
	home, now := m.home.Load(), time.Now()
	for _, r := range *l {
		alive := r.alive(now)
		r.mu.Lock()
		out = append(out, RelayStatus{Name: r.name, RTT: float64(r.rtt) / 1e6, Alive: alive, Home: r == home})
		r.mu.Unlock()
	}
	return out
}
