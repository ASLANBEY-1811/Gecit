package main

import (
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"testing"
	"time"
)

func startRelay(t *testing.T) (*relayServer, string, string) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	sec := []byte(randHex(32))[:32]
	r := newRelayServer(conn, sec)
	go r.serve()
	t.Cleanup(func() { conn.Close() })
	return r, conn.LocalAddr().String(), hex.EncodeToString(sec)
}

func TestRelayMesh(t *testing.T) {
	old := relayUpgradeEvery
	relayUpgradeEvery = 2 * time.Second
	defer func() { relayUpgradeEvery = old }()

	env := startServer(t)
	rel, raddr, rsec := startRelay(t)
	env.store.update(func(c *ServerConfig) error {
		c.Relays = []RelayConfig{{Name: "Frankfurt", Addr: raddr, Secret: rsec}}
		return nil
	})
	ca, _ := env.store.AddUser("alfa")
	cb, _ := env.store.AddUser("beta")
	srv := netip.MustParseAddrPort(env.addr).Addr()
	mk := func(cc ClientConfig, ip string) (*Mesh, *fakeTun) {
		dev := newFakeTun()
		m, err := newMesh(newKey(), dev, netip.MustParseAddr(ip), srv, 0)
		if err != nil {
			t.Fatal(err)
		}
		m.noDirect.Store(true) // iki cihaz da simetrik NAT arkasında: doğrudan yol yok
		t.Cleanup(m.Close)
		cfg := cc
		go m.runControl(func(ctx context.Context) (net.Conn, error) { return dialTLS(ctx, env.addr, &cfg) }, cc.Token, cc.SNI)
		return m, dev
	}
	ma, da := mk(ca, "10.8.0.2")
	mb, db := mk(cb, "10.8.0.3")

	waitFor := func(what string, d time.Duration, ok func() bool) {
		t.Helper()
		end := time.Now().Add(d)
		for !ok() {
			if time.Now().After(end) {
				_, _, pa := ma.Status()
				_, _, pb := mb.Status()
				t.Fatalf("%s: alfa=%+v beta=%+v relays=%+v", what, pa, pb, ma.RelayStatus())
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	viaRelay := func(m *Mesh) bool {
		_, _, ps := m.Status()
		return len(ps) == 1 && !ps[0].Direct && ps[0].Relay == "Frankfurt"
	}
	waitFor("aktarıcı üzerinden bağlantı", 15*time.Second, func() bool { return viaRelay(ma) && viaRelay(mb) })
	if rs := ma.RelayStatus(); len(rs) != 1 || !rs[0].Alive || !rs[0].Home || rs[0].RTT <= 0 {
		t.Fatalf("aktarıcı durumu: %+v", rs)
	}
	_, fwd0 := rel.stats()
	if !ma.TrySend(ipPacket("10.8.0.2", "10.8.0.3", "aktarici-merhaba")) {
		t.Fatal("aktarıcı yolundan gönderilemedi")
	}
	waitPkt(t, db.out, "aktarici-merhaba")
	if !mb.TrySend(ipPacket("10.8.0.3", "10.8.0.2", "aktarici-cevap")) {
		t.Fatal("B aktarıcıdan gönderemedi")
	}
	waitPkt(t, da.out, "aktarici-cevap")
	if _, fwd := rel.stats(); fwd <= fwd0 {
		t.Fatal("paketler aktarıcıdan geçmedi")
	}
	// Sunucu bu trafiği görmedi (uçtan uca şifreli, aktarıcı yolu)
	noPkt(t, env.dev.out, "aktarici-merhaba")

	// Belirteçsiz / sahte belirteçli cihaz aktarıcıyı kullanamaz
	intruder, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer intruder.Close()
	fake := append([]byte{msgRelayReg}, make([]byte, relayRegLen-1)...)
	intruder.WriteToUDP(fake, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(raddr)))
	send := append([]byte{msgRelaySend}, mb.pub...)
	send = append(send, "sizma"...)
	intruder.WriteToUDP(send, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(raddr)))
	intruder.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _, err := intruder.ReadFromUDP(make([]byte, 100)); err == nil {
		t.Fatalf("sahte cihaz aktarıcıdan yanıt aldı (%d bayt)", n)
	}

	// Doğrudan yol açılınca kendiliğinden ona geçilir
	ma.noDirect.Store(false)
	mb.noDirect.Store(false)
	waitFor("doğrudan yola yükseltme", 15*time.Second, func() bool {
		_, _, pa := ma.Status()
		_, _, pb := mb.Status()
		return len(pa) == 1 && pa[0].Direct && len(pb) == 1 && pb[0].Direct
	})
	_, fwd1 := rel.stats()
	ma.TrySend(ipPacket("10.8.0.2", "10.8.0.3", "dogrudan-merhaba"))
	waitPkt(t, db.out, "dogrudan-merhaba")
	if _, fwd2 := rel.stats(); fwd2 != fwd1 {
		t.Fatal("doğrudan yola geçtikten sonra trafik hâlâ aktarıcıda")
	}
}
