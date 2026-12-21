package main

// VPN UDP hızlı yolu (sunucu tarafı).
//
// İstemciler sunucuya, mesh ile aynı şifreli el sıkışmayla (X25519 + ML-KEM-768,
// AES-256-GCM) UDP üzerinden de bağlanır. UDP çalışıyorsa VPN trafiği bu yoldan
// akar (TCP-üstü-TCP yavaşlaması yok, kayıplı mobil ağlarda çok daha hızlı);
// UDP engelliyse trafik otomatik olarak TLS (HTTPS görünümlü) tüneline döner.
//
// Sunucunun UDP kimlik anahtarı her başlatmada üretilir ve istemcilere
// sertifika sabitlemeli TLS kontrol kanalı üzerinden bildirilir.

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

type udpSess struct {
	ip  netip.Addr
	pub string

	mu       sync.Mutex
	cur      *keypair
	prev     *keypair
	next     *keypair
	endpoint netip.AddrPort
	lastRx   time.Time
	lastTS   []byte
	rx, tx   atomic.Uint64
}

// Sunucu tarafında UDP oturumu, istemciden 15 sn ses gelmezse ölü sayılır
// (istemci boşta 5 sn'de bir keepalive yollar); trafik hemen TLS'e döner.
const udpServerDeadAfter = 15 * time.Second

func (s *udpSess) activeLocked(now time.Time) bool {
	return s.cur != nil && s.endpoint.IsValid() && now.Sub(s.lastRx) < udpServerDeadAfter && !s.cur.expired(now)
}

type udpRef struct {
	s  *udpSess
	kp *keypair
}

type udpVPN struct {
	srv    *Server
	static *ecdh.PrivateKey
	conn   *net.UDPConn

	mu    sync.RWMutex
	byIP  map[netip.Addr]*udpSess
	byIdx map[uint32]udpRef

	initWindow time.Time // yalnızca alım döngüsünde
	initCount  int
}

func newUDPVPN(s *Server) *udpVPN {
	return &udpVPN{srv: s, static: newKey(), byIP: map[netip.Addr]*udpSess{}, byIdx: map[uint32]udpRef{}}
}

func (v *udpVPN) pubB64() string {
	return base64.StdEncoding.EncodeToString(v.static.PublicKey().Bytes())
}

func (v *udpVPN) register(s *udpSess, kp *keypair) {
	v.mu.Lock()
	v.byIdx[kp.localIdx] = udpRef{s, kp}
	v.mu.Unlock()
}

func (v *udpVPN) unregister(kps ...*keypair) {
	v.mu.Lock()
	for _, kp := range kps {
		if kp != nil {
			delete(v.byIdx, kp.localIdx)
		}
	}
	v.mu.Unlock()
}

func (v *udpVPN) handleInit(pkt []byte, src netip.AddrPort) {
	now := time.Now()
	if now.Sub(v.initWindow) > time.Second {
		v.initWindow, v.initCount = now, 0
	}
	if v.initCount++; v.initCount > 200 {
		return
	}
	ir, err := consumeInit(v.static, pkt)
	if err != nil {
		return
	}
	pub := base64.StdEncoding.EncodeToString(ir.peerPub)
	ip, ok := v.srv.mesh.ipForKey(pub) // yalnızca kontrol kanalıyla kayıtlı (doğrulanmış) cihazlar
	if !ok {
		return
	}
	v.mu.Lock()
	s := v.byIP[ip]
	if s == nil || s.pub != pub {
		if s != nil {
			v.dropLocked(s)
		}
		s = &udpSess{ip: ip, pub: pub}
		v.byIP[ip] = s
	}
	v.mu.Unlock()
	s.mu.Lock()
	if s.lastTS != nil && bytes.Compare(ir.ts, s.lastTS) <= 0 {
		s.mu.Unlock()
		return // tekrar saldırısı
	}
	resp, kp, err := createResp(ir)
	if err != nil {
		s.mu.Unlock()
		return
	}
	s.lastTS = ir.ts
	old := s.next
	s.next = kp
	s.mu.Unlock()
	v.unregister(old)
	v.register(s, kp)
	v.conn.WriteToUDPAddrPort(resp, src)
}

func (v *udpVPN) handleData(pkt []byte, src netip.AddrPort, now time.Time) {
	if len(pkt) < dataHdrLen {
		return
	}
	v.mu.RLock()
	ref, ok := v.byIdx[binary.LittleEndian.Uint32(pkt[1:5])]
	v.mu.RUnlock()
	if !ok {
		return
	}
	plain, err := ref.kp.decryptInPlace(pkt, now)
	if err != nil {
		return
	}
	s := ref.s
	s.mu.Lock()
	var drop *keypair
	if s.next == ref.kp { // istemci yeni anahtarı kullanmaya başladı
		drop = s.prev
		s.prev, s.cur, s.next = s.cur, s.next, nil
	}
	s.endpoint = src // dolaşım: istemcinin IP'si değişse de devam
	s.lastRx = now
	s.mu.Unlock()
	v.unregister(drop)
	if len(plain) == 0 {
		return // keepalive
	}
	if a, ok := ipv4Src(plain); !ok || !v.srv.srcOK(a, s.ip) {
		return // istemci yalnızca kendi IP'siyle (veya paylaştığı ağdan) gönderebilir
	}
	if !v.srv.aclAllow(plain, s.ip) {
		return
	}
	s.rx.Add(uint64(len(plain)))
	v.srv.dev.Write(plain)
}

// trySend: hedef istemcinin UDP oturumu canlıysa paketi UDP ile gönderir.
func (v *udpVPN) trySend(dst netip.Addr, pkt []byte, now time.Time) bool {
	v.mu.RLock()
	s := v.byIP[dst]
	v.mu.RUnlock()
	if s == nil {
		return false
	}
	s.mu.Lock()
	if !s.activeLocked(now) {
		s.mu.Unlock()
		return false
	}
	kp, to := s.cur, s.endpoint
	s.mu.Unlock()
	if len(pkt)+dataHdrLen+16 > udpBufSize {
		return false
	}
	bp := udpPool.Get().(*[]byte)
	out, err := kp.encryptTo((*bp)[:0], pkt)
	if err == nil {
		_, err = v.conn.WriteToUDPAddrPort(out, to)
	}
	*bp = out[:0]
	udpPool.Put(bp)
	if err != nil {
		return false
	}
	s.tx.Add(uint64(len(pkt)))
	return true
}

// reset: istemci TLS ile yeniden bağlandığında eski UDP oturumunu bırak
// (yeni bir el sıkışma gelene kadar trafik TLS'ten akar; eski adrese gönderilmez).
func (v *udpVPN) reset(ip netip.Addr) {
	v.mu.Lock()
	if s := v.byIP[ip]; s != nil {
		v.dropLocked(s)
	}
	v.mu.Unlock()
}

func (v *udpVPN) dropLocked(s *udpSess) {
	delete(v.byIP, s.ip)
	for i, r := range v.byIdx {
		if r.s == s {
			delete(v.byIdx, i)
		}
	}
}

// prune: silinen/devre dışı kullanıcıların ve uzun süredir sessiz oturumların temizliği.
func (v *udpVPN) prune(valid func(netip.Addr) bool) {
	now := time.Now()
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, s := range v.byIP {
		s.mu.Lock()
		stale := now.Sub(s.lastRx) > rejectAfter && (s.next == nil || s.next.expired(now))
		s.mu.Unlock()
		if stale || (valid != nil && !valid(s.ip)) {
			v.dropLocked(s)
		}
	}
}

// stats: kullanıcı IP'si -> (UDP etkin mi, rx, tx)
func (v *udpVPN) stats(ip netip.Addr) (bool, uint64, uint64) {
	v.mu.RLock()
	s := v.byIP[ip]
	v.mu.RUnlock()
	if s == nil {
		return false, 0, 0
	}
	s.mu.Lock()
	active := s.activeLocked(time.Now())
	s.mu.Unlock()
	return active, s.rx.Load(), s.tx.Load()
}
