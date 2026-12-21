package main

// Diğer dillerdeki istemciler (Android/Kotlin) için birlikte çalışma test sunucusu.
// GECIT_INTEROP=<klasör> ayarlıysa çalışır: sunucuyu başlatır, istemci adresini
// <klasör>/uri dosyasına yazar, istemcinin UDP hızlı yoldan gönderdiği paketi
// bekler, cevap paketini UDP'den geri yollar ve istemcinin "done" dosyasını bekler.

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInteropServer(t *testing.T) {
	dir := os.Getenv("GECIT_INTEROP")
	if dir == "" {
		t.Skip("GECIT_INTEROP ayarlı değil")
	}
	env := startServer(t)
	cc, err := env.store.AddUser("android")
	if err != nil {
		t.Fatal(err)
	}
	cc.Server = env.addr
	// İstemci UDP portunu da bilmeli: sunucu hello'da bildirir.
	if err := os.WriteFile(filepath.Join(dir, "uri"), []byte(clientURI(cc)), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("istemci adresi yazıldı; UDP %s", env.udp.LocalAddr())
	deadline := time.After(90 * time.Second)
	got := false
	for !got {
		select {
		case p := <-env.dev.out:
			if bytes.Contains(p, []byte("kotlin-udp")) || bytes.Contains(p, []byte("swift-udp")) {
				udp, _, _ := env.srv.mesh.vpn.stats(netipMust("10.8.0.2"))
				if !udp {
					t.Fatal("paket geldi ama UDP oturumu yok (TLS'ten gelmiş)")
				}
				got = true
			}
		case <-deadline:
			t.Fatal("Kotlin istemcisinden UDP paketi gelmedi")
		}
	}
	t.Log("✓ istemci (Kotlin/Swift) -> Go UDP paketi alındı")
	env.dev.in <- ipPacket("8.8.8.8", "10.8.0.2", "go-reply-udp")
	for {
		if _, err := os.Stat(filepath.Join(dir, "done")); err == nil {
			t.Log("✓ istemci cevabı UDP'den aldı")
			return
		}
		select {
		case <-deadline:
			t.Fatal("Kotlin istemcisi cevabı almadı")
		case <-time.After(200 * time.Millisecond):
			env.dev.in <- ipPacket("8.8.8.8", "10.8.0.2", "go-reply-udp")
		}
	}
}

func netipMust(s string) netip.Addr { return netip.MustParseAddr(s) }

// TestInteropMesh: Kotlin (telefon) <-> Go (bilgisayar) doğrudan P2P.
// GECIT_INTEROP_ROLE=initiator|responder: telefonun rolü (anahtar sırasına göre).
func TestInteropMesh(t *testing.T) {
	dir := os.Getenv("GECIT_INTEROP")
	if dir == "" {
		t.Skip("GECIT_INTEROP ayarlı değil")
	}
	env := startServer(t)
	ca, _ := env.store.AddUser("android")
	cb, _ := env.store.AddUser("beta")
	ca.Server = env.addr
	srv := netip.MustParseAddrPort(env.addr).Addr()
	devB := newFakeTun()
	keyB := newKey()
	viaRelay := os.Getenv("GECIT_INTEROP_RELAY") != ""
	if viaRelay { // iki taraf arasında doğrudan yol yok: bölgesel aktarıcı
		_, raddr, rsec := startRelay(t)
		env.store.update(func(c *ServerConfig) error {
			c.Relays = []RelayConfig{{Name: "Frankfurt", Addr: raddr, Secret: rsec}}
			return nil
		})
	}
	mb, err := newMesh(keyB, devB, netip.MustParseAddr("10.8.0.3"), srv, 0)
	if err != nil {
		t.Fatal(err)
	}
	mb.noDirect.Store(viaRelay)
	defer mb.Close()
	cfgB := cb
	go mb.runControl(func(ctx context.Context) (net.Conn, error) { return dialTLS(ctx, env.addr, &cfgB) }, cb.Token, cb.SNI)
	os.WriteFile(filepath.Join(dir, "beta.pub"), []byte(base64.StdEncoding.EncodeToString(keyB.PublicKey().Bytes())), 0o644)
	if err := os.WriteFile(filepath.Join(dir, "uri"), []byte(clientURI(ca)), 0o644); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(90 * time.Second)
	for got := false; !got; {
		select {
		case p := <-devB.out:
			got = bytes.Contains(p, []byte("kotlin-p2p"))
		case <-deadline:
			t.Fatal("Kotlin'den P2P paketi gelmedi")
		}
	}
	_, _, peers := mb.Status()
	if viaRelay {
		if len(peers) != 1 || peers[0].Name != "android" || peers[0].Relay != "Frankfurt" || peers[0].RX == 0 {
			t.Fatalf("Go tarafı: android aktarıcı üzerinden bağlı değil: %+v", peers)
		}
	} else if len(peers) != 1 || peers[0].Name != "android" || !peers[0].Direct || peers[0].RX == 0 {
		t.Fatalf("Go tarafı: android doğrudan bağlı değil: %+v", peers)
	}
	t.Logf("✓ Kotlin -> Go doğrudan P2P (rol: %s)", os.Getenv("GECIT_INTEROP_ROLE"))
	for {
		if !mb.TrySend(ipPacket("10.8.0.3", "10.8.0.2", "go-p2p")) {
			t.Fatal("Go -> Kotlin doğrudan gönderilemedi")
		}
		if _, err := os.Stat(filepath.Join(dir, "done")); err == nil {
			t.Log("✓ Go -> Kotlin doğrudan P2P")
			return
		}
		select {
		case <-deadline:
			t.Fatal("Kotlin cevabı almadı")
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// TestInteropLogin: Android'in hesapla giriş akışı (Login.kt) gerçek konsola karşı.
func TestInteropLogin(t *testing.T) {
	dir := os.Getenv("GECIT_INTEROP")
	if dir == "" {
		t.Skip("GECIT_INTEROP ayarlı değil")
	}
	env := startServer(t)
	enableAccounts(t, env, true)
	web := newWebClient(t, env)
	if code, _ := web.post("/api/v1/signup", map[string]string{"email": "android@ornek.com", "password": "1234567890"}, true); code != 200 {
		t.Fatal("hesap açılamadı")
	}
	pin, _ := readCertPin(env.store.Get().Cert)
	os.WriteFile(filepath.Join(dir, "target"), []byte(env.addr+"#"+pin), 0o644)
	os.WriteFile(filepath.Join(dir, "uri"), []byte("hazır"), 0o644) // CI betiği bunu bekler
	deadline := time.After(60 * time.Second)
	var code []byte
	for len(code) == 0 {
		select {
		case <-deadline:
			t.Fatal("Kotlin giriş kodu yazmadı")
		case <-time.After(200 * time.Millisecond):
			code, _ = os.ReadFile(filepath.Join(dir, "code"))
		}
	}
	if c, r := web.post("/api/v1/device/approve", map[string]any{"code": string(code), "approve": true}, true); c != 200 || r["name"] != "pixel-9-pro" {
		t.Fatalf("onay: %d %v", c, r)
	}
	t.Logf("✓ tarayıcı onayı (%s)", code)
	for {
		if b, err := os.ReadFile(filepath.Join(dir, "done")); err == nil && len(b) > 0 {
			if strings.HasPrefix(string(b), "gecit://") {
				// Swift harness adresi döndürür: Go istemcisiyle gerçekten bağlan.
				cc, err := parseClientURI(string(b))
				if err != nil || cc.PinSHA256 != pin {
					t.Fatalf("istemcinin aldığı adres: %v", err)
				}
				cc.Server = env.addr
				cl := connectClient(t, env, *cc)
				t.Logf("✓ Swift hesapla giriş yaptı; adresle tünel: %s", cl.info.Addr)
				return
			}
			t.Log("✓ Kotlin hesapla giriş yaptı ve tünele bağlandı")
			return
		}
		select {
		case <-deadline:
			t.Fatal("Kotlin girişi tamamlamadı")
		case <-time.After(200 * time.Millisecond):
		}
	}
}
