package main

// Diğer dillerdeki istemciler (Android/Kotlin) için birlikte çalışma test sunucusu.
// GECIT_INTEROP=<klasör> ayarlıysa çalışır: sunucuyu başlatır, istemci adresini
// <klasör>/uri dosyasına yazar, istemcinin UDP hızlı yoldan gönderdiği paketi
// bekler, cevap paketini UDP'den geri yollar ve istemcinin "done" dosyasını bekler.

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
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
			if bytes.Contains(p, []byte("kotlin-udp")) {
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
	t.Log("✓ Kotlin -> Go UDP paketi alındı")
	env.dev.in <- ipPacket("8.8.8.8", "10.8.0.2", "go-reply-udp")
	for {
		if _, err := os.Stat(filepath.Join(dir, "done")); err == nil {
			t.Log("✓ Kotlin istemcisi cevabı UDP'den aldı")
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
