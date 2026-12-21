package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Bölgesel aktarıcı (relay): doğrudan bağlantı kurulamayan cihazların uçtan uca şifreli
// mesh paketlerini iletir. İçeriği göremez (anahtarlar yalnızca cihazlarda); yalnızca
// koordinatörün imzaladığı belirteçle kayıt olan cihazlar kullanabilir.
//
// Kayıt:    [8][açık anahtar 32][son kullanma 8 BE][HMAC 16][zaman 8]  ->  [9][zaman 8]
// Gönderme: [10][hedef anahtar 32][şifreli mesh paketi]               ->  hedefe [11][kaynak anahtar 32][paket]

const (
	msgRelayReg  = 8
	msgRelayAck  = 9
	msgRelaySend = 10
	msgRelayRecv = 11

	relayRegLen     = 1 + 32 + 8 + 16 + 8
	relayTokenTTL   = 8 * 24 * time.Hour
	relayForget     = 90 * time.Second
	relayRegEvery   = 15 * time.Second
	relayRateBytes  = 64 << 20 // cihaz başına saniyede en çok 64 MB
	relayMaxClients = 200_000
)

func relayToken(secret []byte, pub []byte, exp int64) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("gecit-relay\x00"))
	m.Write(pub)
	binary.Write(m, binary.BigEndian, exp)
	return m.Sum(nil)[:16]
}

type relayClient struct {
	pub    [32]byte
	addr   netip.AddrPort
	seen   time.Time
	tokens float64
	last   time.Time
}

type relayServer struct {
	conn   *net.UDPConn
	secret []byte
	mu     sync.RWMutex
	byPub  map[[32]byte]*relayClient
	byAddr map[netip.AddrPort]*relayClient
	fwd    uint64
}

func newRelayServer(conn *net.UDPConn, secret []byte) *relayServer {
	return &relayServer{conn: conn, secret: secret, byPub: map[[32]byte]*relayClient{}, byAddr: map[netip.AddrPort]*relayClient{}}
}

func (r *relayServer) serve() error {
	b := newUDPBatch(r.conn, udpBatchSize)
	bufs := make([][]byte, udpBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, udpBufSize+64)
	}
	sizes := make([]int, udpBatchSize)
	srcs := make([]netip.AddrPort, udpBatchSize)
	out := make([]byte, udpBufSize+64)
	for {
		n, err := b.ReadBatch(bufs, sizes, srcs)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			time.Sleep(time.Millisecond)
			continue
		}
		now := time.Now()
		for i := 0; i < n; i++ {
			src := netip.AddrPortFrom(srcs[i].Addr().Unmap(), srcs[i].Port())
			r.handle(bufs[i][:sizes[i]], src, now, out)
		}
	}
}

func (r *relayServer) handle(p []byte, src netip.AddrPort, now time.Time, out []byte) {
	if len(p) == 0 {
		return
	}
	switch p[0] {
	case msgRelayReg:
		if len(p) != relayRegLen {
			return
		}
		pub, exp, mac := p[1:33], int64(binary.BigEndian.Uint64(p[33:41])), p[41:57]
		if exp < now.Unix() || exp > now.Add(relayTokenTTL+time.Hour).Unix() || !hmac.Equal(mac, relayToken(r.secret, pub, exp)) {
			return
		}
		r.mu.Lock()
		c := r.byPub[[32]byte(pub)]
		if c == nil {
			if len(r.byPub) >= relayMaxClients {
				r.mu.Unlock()
				return
			}
			c = &relayClient{pub: [32]byte(pub), tokens: relayRateBytes, last: now}
			r.byPub[c.pub] = c
		}
		if c.addr != src {
			if old := r.byAddr[c.addr]; old == c {
				delete(r.byAddr, c.addr)
			}
			if other := r.byAddr[src]; other != nil && other != c {
				delete(r.byPub, other.pub) // aynı adresi devralan yeni cihaz (NAT yeniden kullanımı)
			}
			c.addr = src
			r.byAddr[src] = c
		}
		c.seen = now
		r.mu.Unlock()
		ack := append([]byte{msgRelayAck}, p[57:65]...)
		r.conn.WriteToUDPAddrPort(ack, src)
	case msgRelaySend:
		if len(p) < 1+32+1 || len(p) > len(out) {
			return
		}
		r.mu.Lock()
		from := r.byAddr[src]
		var to *relayClient
		if from != nil {
			// belirteç kovası: cihaz başına hız sınırı
			from.tokens = min(relayRateBytes, from.tokens+now.Sub(from.last).Seconds()*relayRateBytes)
			from.last = now
			if from.tokens >= float64(len(p)) {
				from.tokens -= float64(len(p))
				to = r.byPub[[32]byte(p[1:33])]
			}
		}
		var dst netip.AddrPort
		var fromPub [32]byte
		if to != nil && to != from {
			dst, fromPub = to.addr, from.pub
			r.fwd++
		}
		r.mu.Unlock()
		if !dst.IsValid() {
			return
		}
		out = out[:0]
		out = append(out, msgRelayRecv)
		out = append(out, fromPub[:]...)
		out = append(out, p[33:]...)
		r.conn.WriteToUDPAddrPort(out, dst)
	}
}

func (r *relayServer) prune(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, c := range r.byPub {
		if now.Sub(c.seen) > relayForget {
			delete(r.byPub, k)
			if r.byAddr[c.addr] == c {
				delete(r.byAddr, c.addr)
			}
		}
	}
}

func (r *relayServer) stats() (clients int, forwarded uint64) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.byPub), r.fwd
}

func loadOrCreateRelaySecret(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil {
		s, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(s) < 32 {
			return nil, fmt.Errorf("%s bozuk", path)
		}
		return s, nil
	}
	s := randHex(32)
	os.MkdirAll(filepath.Dir(path), 0o700)
	if err := os.WriteFile(path, []byte(s+"\n"), 0o600); err != nil {
		return nil, err
	}
	b, _ := hex.DecodeString(s)
	return b, nil
}

// runRelay: "gecit relay" komutu.
func runRelay(listen, secretPath, name string) error {
	secret, err := loadOrCreateRelaySecret(secretPath)
	if err != nil {
		return err
	}
	ua, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	conn.SetReadBuffer(8 << 20)
	conn.SetWriteBuffer(8 << 20)
	r := newRelayServer(conn, secret)
	log.Printf("Geçit aktarıcı / relay %q: udp %s", name, conn.LocalAddr())
	log.Printf("Ana sunucuya eklemek için / add to the main server:\n  gecit addrelay -name %s -addr ADRES:%d -secret %s",
		name, conn.LocalAddr().(*net.UDPAddr).Port, hex.EncodeToString(secret))
	go func() {
		t := time.NewTicker(30 * time.Second)
		for range t.C {
			r.prune(time.Now())
		}
	}()
	go func() {
		t := time.NewTicker(10 * time.Minute)
		for range t.C {
			c, f := r.stats()
			log.Printf("aktarıcı / relay: %d cihaz, %d paket iletildi", c, f)
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sig; conn.Close() }()
	if err := r.serve(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// cmdAddRelay: ana sunucuya bölgesel aktarıcı ekler / kaldırır.
func cmdAddRelay(cfgPath, name, addr, secret string, del bool) error {
	if name == "" {
		return errors.New("-name gerekli / required")
	}
	if !del {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("-addr host:port olmalı / must be host:port: %v", err)
		}
		if b, err := hex.DecodeString(secret); err != nil || len(b) < 32 {
			return errors.New("-secret aktarıcının yazdığı anahtar olmalı (64+ onaltılık) / must be the relay's key")
		}
	}
	st, err := openStore(cfgPath)
	if err != nil {
		return err
	}
	err = st.update(func(c *ServerConfig) error {
		out := c.Relays[:0]
		found := false
		for _, r := range c.Relays {
			if strings.EqualFold(r.Name, name) {
				found = true
				continue
			}
			out = append(out, r)
		}
		if del && !found {
			return fmt.Errorf("%q yok / not found", name)
		}
		if !del {
			out = append(out, RelayConfig{Name: name, Addr: addr, Secret: secret})
		}
		c.Relays = out
		return nil
	})
	if err != nil {
		return err
	}
	if del {
		fmt.Printf("✓ %s kaldırıldı / removed\n", name)
	} else {
		fmt.Printf("✓ Aktarıcı eklendi / relay added: %s (%s)\n", name, addr)
	}
	fmt.Println("  Cihazlar birkaç saniye içinde öğrenir / devices pick it up within seconds (systemctl reload gecit)")
	return nil
}
