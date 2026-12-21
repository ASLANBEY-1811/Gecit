package main

// Gecikme ölçümü: sunucunun tünel IP'sine tünel içinden ICMP echo gönderilir,
// cevabı yakalanır (işletim sistemine iletilmez). Protokol değişikliği gerekmez.

import (
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

type pinger struct {
	src, dst netip.Addr
	id       uint16
	seq      atomic.Uint32
	mu       sync.Mutex
	sent     map[uint16]time.Time
	rtt      atomic.Int64 // son ölçüm (ns), 0 = bilinmiyor
	avg      atomic.Int64 // üstel ortalama (ns)
	lost     atomic.Int64 // art arda kayıp
}

func newPinger(src, dst netip.Addr) *pinger {
	var b [2]byte
	rand.Read(b[:])
	return &pinger{src: src, dst: dst, id: binary.BigEndian.Uint16(b[:]) | 1, sent: map[uint16]time.Time{}}
}

func ipChecksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// packet: yeni bir echo isteği üretir.
func (p *pinger) packet() []byte {
	seq := uint16(p.seq.Add(1))
	pkt := make([]byte, 20+8+8)
	pkt[0], pkt[8], pkt[9] = 0x45, 64, 1 // IPv4, TTL, ICMP
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	s, d := p.src.As4(), p.dst.As4()
	copy(pkt[12:], s[:])
	copy(pkt[16:], d[:])
	binary.BigEndian.PutUint16(pkt[10:], ipChecksum(pkt[:20]))
	icmp := pkt[20:]
	icmp[0] = 8 // echo request
	binary.BigEndian.PutUint16(icmp[4:], p.id)
	binary.BigEndian.PutUint16(icmp[6:], seq)
	copy(icmp[8:], "gecit\x00\x00\x00")
	binary.BigEndian.PutUint16(icmp[2:], ipChecksum(icmp))
	now := time.Now()
	p.mu.Lock()
	for k, t := range p.sent { // yanıtsız kalanları temizle
		if now.Sub(t) > 10*time.Second {
			delete(p.sent, k)
			p.lost.Add(1)
		}
	}
	p.sent[seq] = now
	p.mu.Unlock()
	return pkt
}

// intercept: paket bizim echo cevabımızsa ölçer ve true döner (paket yutulur).
func (p *pinger) intercept(pkt []byte) bool {
	if len(pkt) < 28 || pkt[0] != 0x45 || pkt[9] != 1 {
		return false
	}
	icmp := pkt[20:]
	if icmp[0] != 0 || binary.BigEndian.Uint16(icmp[4:]) != p.id {
		return false
	}
	seq := binary.BigEndian.Uint16(icmp[6:])
	p.mu.Lock()
	t, ok := p.sent[seq]
	delete(p.sent, seq)
	p.mu.Unlock()
	if ok {
		r := int64(time.Since(t))
		p.rtt.Store(r)
		p.lost.Store(0)
		if a := p.avg.Load(); a == 0 {
			p.avg.Store(r)
		} else {
			p.avg.Store(a + (r-a)/4)
		}
	}
	return true
}

// RTTms: son gecikme (ms); bağlantı kalitesi için ortalama da döner.
func (p *pinger) RTTms() (last, avg float64, ok bool) {
	if p == nil || p.lost.Load() >= 3 {
		return 0, 0, false
	}
	l := p.rtt.Load()
	if l == 0 {
		return 0, 0, false
	}
	return float64(l) / 1e6, float64(p.avg.Load()) / 1e6, true
}
