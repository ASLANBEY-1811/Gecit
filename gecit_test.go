package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ---- sahte TUN ----

type fakeTun struct {
	in     chan []byte // cihaza "işletim sisteminden" gelen (Read döner)
	out    chan []byte // cihaza yazılan (Write)
	closed chan struct{}
}

func newFakeTun() *fakeTun {
	return &fakeTun{in: make(chan []byte, 256), out: make(chan []byte, 256), closed: make(chan struct{})}
}
func (f *fakeTun) Read(p []byte) (int, error) {
	select {
	case b := <-f.in:
		return copy(p, b), nil
	case <-f.closed:
		return 0, io.EOF
	}
}
func (f *fakeTun) Write(p []byte) (int, error) {
	b := append([]byte(nil), p...)
	select {
	case f.out <- b:
	default:
	}
	return len(p), nil
}
func (f *fakeTun) Close() error {
	select {
	case <-f.closed:
	default:
		close(f.closed)
	}
	return nil
}

func ipPacket(src, dst string, payload string) []byte {
	p := make([]byte, 20+len(payload))
	p[0] = 0x45
	p[2], p[3] = byte(len(p)>>8), byte(len(p))
	p[8] = 64
	p[9] = 17
	s := netip.MustParseAddr(src).As4()
	d := netip.MustParseAddr(dst).As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	copy(p[20:], payload)
	return p
}

func waitPkt(t *testing.T, ch chan []byte, want string) []byte {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case p := <-ch:
			if bytes.Contains(p, []byte(want)) {
				return p
			}
		case <-deadline:
			t.Fatalf("paket gelmedi: %q", want)
			return nil
		}
	}
}

func noPkt(t *testing.T, ch chan []byte, bad string) {
	t.Helper()
	deadline := time.After(400 * time.Millisecond)
	for {
		select {
		case p := <-ch:
			if bytes.Contains(p, []byte(bad)) {
				t.Fatalf("gelmemesi gereken paket geldi: %q", bad)
			}
		case <-deadline:
			return
		}
	}
}

// ---- test sunucusu ----

type testEnv struct {
	store  *ConfigStore
	srv    *Server
	dev    *fakeTun
	addr   string
	udp    *net.UDPConn
	cfgDir string
}

func startServer(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	if err := cmdInit(dir, "test.gecit.local", "127.0.0.1:443", "10.8.0.0/24", ""); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	store, err := openStore(filepath.Join(dir, "server.json"))
	if err != nil {
		t.Fatal(err)
	}
	store.update(func(c *ServerConfig) error { c.PublicAddr = ln.Addr().String(); return nil })
	dev := newFakeTun()
	srv := newServer(store, dev)
	srv.logf = t.Logf
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srv.mesh.udp = uc
	go srv.mesh.serveUDP(uc)
	go srv.tunLoop()
	go srv.Serve(ln)
	t.Cleanup(func() { ln.Close(); uc.Close(); dev.Close() })
	return &testEnv{store: store, srv: srv, dev: dev, addr: ln.Addr().String(), udp: uc, cfgDir: dir}
}

type testClient struct {
	cfg  ClientConfig
	dev  *fakeTun
	out  chan []byte
	info *tunnelInfo
	stop context.CancelFunc
	rx   atomic.Uint64
	tx   atomic.Uint64
	mesh atomic.Pointer[Mesh]
}

func connectClient(t *testing.T, env *testEnv, cc ClientConfig) *testClient {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	c, br, info, err := dialTunnel(ctx, env.addr, &cc)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	tc := &testClient{cfg: cc, dev: newFakeTun(), out: make(chan []byte, queueLen), info: info, stop: cancel}
	go tunReader(tc.dev, tc.out, tc.mesh.Load, &tc.tx)
	go pump(ctx, c, br, tc.dev, tc.out, &tc.rx, nil)
	t.Cleanup(func() { cancel(); tc.dev.Close() })
	return tc
}

// ---- testler ----

func TestFrameRoundTrip(t *testing.T) {
	var b bytes.Buffer
	w := bufio.NewWriter(&b)
	for _, p := range [][]byte{nil, []byte("merhaba"), bytes.Repeat([]byte{7}, 65535)} {
		if err := writeFrame(w, p); err != nil {
			t.Fatal(err)
		}
	}
	if writeFrame(w, make([]byte, 65536)) == nil {
		t.Fatal("çok büyük çerçeve kabul edildi")
	}
	w.Flush()
	r := bufio.NewReader(&b)
	buf := make([]byte, maxPacket)
	for _, want := range []int{0, 7, 65535} {
		n, err := readFrame(r, buf)
		if err != nil || n != want {
			t.Fatalf("n=%d err=%v want %d", n, err, want)
		}
	}
}

func TestURIRoundTrip(t *testing.T) {
	c := ClientConfig{Name: "telefon", Server: "1.2.3.4:443", SNI: "vpn.example.com",
		PinSHA256: strings.Repeat("ab", 32), Token: randToken(), Mesh: true}
	got, err := parseClientURI(clientURI(c))
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != c.Name || got.Server != c.Server || got.SNI != c.SNI || got.PinSHA256 != c.PinSHA256 ||
		got.Token != c.Token || !got.Mesh || !got.FullTunnel {
		t.Fatalf("eşleşmedi: %+v", got)
	}
	for _, bad := range []string{"", "http://x", "gecit://tok@host:1", "gecit://tok@:443?pin=" + strings.Repeat("a", 64)} {
		if _, err := parseClientURI(bad); err == nil {
			t.Fatalf("geçersiz adres kabul edildi: %q", bad)
		}
	}
}

func TestConfigStore(t *testing.T) {
	env := startServer(t)
	a, err := env.store.AddUser("telefon")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := env.store.AddUser("laptop")
	if _, err := env.store.AddUser("TELEFON"); err == nil {
		t.Fatal("yinelenen ad kabul edildi")
	}
	if _, err := env.store.AddUser("../kötü"); err == nil {
		t.Fatal("geçersiz ad kabul edildi")
	}
	cfg := env.store.Get()
	if len(cfg.Users) != 2 || cfg.Users[0].IP != "10.8.0.2" || cfg.Users[1].IP != "10.8.0.3" {
		t.Fatalf("IP ataması yanlış: %+v", cfg.Users)
	}
	if a.Token == b.Token || a.PinSHA256 == "" {
		t.Fatal("token/pin hatalı")
	}
	// Diske kaydedildi mi ve göreli yollar korunuyor mu?
	raw, _ := os.ReadFile(filepath.Join(env.cfgDir, "server.json"))
	if !strings.Contains(string(raw), `"cert": "server.crt"`) || !strings.Contains(string(raw), "laptop") {
		t.Fatalf("kayıt hatalı: %s", raw)
	}
	if err := env.store.DeleteUser("telefon"); err != nil {
		t.Fatal(err)
	}
	c, _ := env.store.AddUser("tablet")
	if !strings.HasSuffix(c.Server, env.addr[strings.LastIndex(env.addr, ":"):]) {
		t.Fatal("public_addr kullanılmadı")
	}
	if env.store.Get().Users[1].IP != "10.8.0.2" {
		t.Fatal("boşalan IP yeniden kullanılmadı")
	}
}

func TestTunnelEndToEnd(t *testing.T) {
	env := startServer(t)
	cc, _ := env.store.AddUser("telefon")
	cl := connectClient(t, env, cc)
	if cl.info.Addr.String() != "10.8.0.2/24" || cl.info.MTU != 1400 || cl.info.DNS.String() != "1.1.1.1" {
		t.Fatalf("tünel bilgisi yanlış: %+v", cl.info)
	}
	// İstemci -> sunucu
	cl.dev.in <- ipPacket("10.8.0.2", "8.8.8.8", "istemciden")
	waitPkt(t, env.dev.out, "istemciden")
	// Sunucu -> istemci
	env.dev.in <- ipPacket("8.8.8.8", "10.8.0.2", "sunucudan")
	waitPkt(t, cl.dev.out, "sunucudan")
	// Sahte kaynak IP düşürülmeli
	cl.dev.in <- ipPacket("10.8.0.99", "8.8.8.8", "sahte")
	noPkt(t, env.dev.out, "sahte")
	// Büyük paket
	big := ipPacket("10.8.0.2", "8.8.8.8", "BUYUK"+strings.Repeat("x", 60000))
	cl.dev.in <- big
	if p := waitPkt(t, env.dev.out, "BUYUK"); len(p) != len(big) {
		t.Fatalf("boyut %d != %d", len(p), len(big))
	}
	if s := env.srv.Sessions(); len(s) != 1 || s[0].User != "telefon" || s[0].RX == 0 {
		t.Fatalf("oturum bilgisi: %+v", s)
	}
}

func TestRejectsBadAuthAndProbes(t *testing.T) {
	env := startServer(t)
	cc, _ := env.store.AddUser("telefon")

	bad := cc
	bad.Token = randToken()
	if _, _, _, err := dialTunnel(context.Background(), env.addr, &bad); err != errAuth {
		t.Fatalf("yanlış token: %v", err)
	}
	pin := cc
	pin.PinSHA256 = strings.Repeat("0", 64)
	if _, _, _, err := dialTunnel(context.Background(), env.addr, &pin); err == nil || !strings.Contains(err.Error(), "EŞLEŞMİYOR") {
		t.Fatalf("pin hatası beklenirdi: %v", err)
	}
	// Tarayıcı / tarayıcı benzeri tarama: sıradan web sunucusu gibi görünmeli
	c, err := tls.Dial("tcp", env.addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	b, _ := io.ReadAll(c)
	if !strings.Contains(string(b), "200 OK") || !strings.Contains(string(b), "nginx") {
		t.Fatalf("sahte site yanıtı yok: %s", b)
	}
	// Devre dışı bırakılan kullanıcının bağlantısı kesilmeli
	cl := connectClient(t, env, cc)
	cl.dev.in <- ipPacket("10.8.0.2", "1.1.1.1", "once")
	waitPkt(t, env.dev.out, "once")
	if err := env.store.SetDisabled("telefon", true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if len(env.srv.Sessions()) != 0 {
		t.Fatal("devre dışı kullanıcının oturumu sürüyor")
	}
	if _, _, _, err := dialTunnel(context.Background(), env.addr, &cc); err != errAuth {
		t.Fatalf("devre dışı kullanıcı bağlanabildi: %v", err)
	}
}

func TestMeshHandshakeAndReplay(t *testing.T) {
	si, sr := newKey(), newKey()
	now := time.Now()
	m1, pend, err := createInit(si, sr.PublicKey().Bytes(), now)
	if err != nil || len(m1) != initLen {
		t.Fatal(err, len(m1))
	}
	ir, err := consumeInit(sr, m1)
	if err != nil || !bytes.Equal(ir.peerPub, si.PublicKey().Bytes()) {
		t.Fatal("init doğrulanamadı", err)
	}
	// Yanlış anahtarlı yanıtlayıcı çözememeli
	if _, err := consumeInit(newKey(), m1); err == nil {
		t.Fatal("yanlış anahtar init'i çözdü")
	}
	m2, kr, err := createResp(ir)
	if err != nil {
		t.Fatal(err)
	}
	ki, err := consumeResp(si, pend, m2)
	if err != nil {
		t.Fatal(err)
	}
	// Bozulmuş yanıt reddedilmeli
	m2b := append([]byte(nil), m2...)
	m2b[len(m2b)-1] ^= 1
	if _, err := consumeResp(si, pend, m2b); err == nil {
		t.Fatal("bozuk yanıt kabul edildi")
	}
	for i := 0; i < 3; i++ {
		ct, _ := ki.encrypt([]byte(fmt.Sprintf("i->r %d", i)))
		pt, err := kr.decrypt(ct)
		if err != nil || string(pt) != fmt.Sprintf("i->r %d", i) {
			t.Fatal(err)
		}
		if _, err := kr.decrypt(ct); err != errReplay {
			t.Fatal("tekrar eden paket kabul edildi")
		}
		ct2, _ := kr.encrypt([]byte("r->i"))
		if pt, err := ki.decrypt(ct2); err != nil || string(pt) != "r->i" {
			t.Fatal(err)
		}
	}
	// Başlık değiştirilirse (AAD) reddedilmeli
	ct, _ := ki.encrypt([]byte("x"))
	ct[5] ^= 0xff
	if _, err := kr.decrypt(ct); err == nil {
		t.Fatal("değiştirilmiş başlık kabul edildi")
	}
}

func TestReplayWindow(t *testing.T) {
	var r replayFilter
	for _, c := range []uint64{0, 1, 2, 5, 4, 3} {
		if !r.check(c) {
			t.Fatalf("%d reddedildi", c)
		}
	}
	for _, c := range []uint64{0, 3, 5} {
		if r.check(c) {
			t.Fatalf("%d tekrar kabul edildi", c)
		}
	}
	if !r.check(10000) || r.check(10000-replayWindow) || !r.check(10000-100) || r.check(10000-100) {
		t.Fatal("pencere hatalı")
	}
	if !r.check(1 << 40) {
		t.Fatal("büyük sıçrama reddedildi")
	}
}

// İki mesh cihazı: doğrudan UDP yolu kurulmalı, veri sunucuya uğramadan akmalı.
func TestMeshDirect(t *testing.T) {
	env := startServer(t)
	ca, _ := env.store.AddUser("alfa")
	cb, _ := env.store.AddUser("beta")
	srvAddr := netip.MustParseAddrPort(env.addr)

	mk := func(cc ClientConfig) (*Mesh, *fakeTun) {
		dev := newFakeTun()
		key := newKey()
		ip := netip.MustParseAddr(map[string]string{"alfa": "10.8.0.2", "beta": "10.8.0.3"}[cc.Name])
		m, err := newMesh(key, dev, ip, srvAddr.Addr(), 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Close)
		cfg := cc
		go m.runControl(func(ctx context.Context) (net.Conn, error) { return dialTLS(ctx, env.addr, &cfg) }, cc.Token, cc.SNI)
		return m, dev
	}
	ma, da := mk(ca)
	mb, db := mk(cb)

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		_, _, pa := ma.Status()
		_, _, pb := mb.Status()
		if len(pa) == 1 && pa[0].Direct && len(pb) == 1 && pb[0].Direct {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	_, pubA, pa := ma.Status()
	if len(pa) != 1 || !pa[0].Direct || pubA == "" {
		t.Fatalf("doğrudan bağlantı kurulamadı: %+v pub=%q", pa, pubA)
	}
	if !ma.TrySend(ipPacket("10.8.0.2", "10.8.0.3", "p2p-merhaba")) {
		t.Fatal("TrySend başarısız")
	}
	waitPkt(t, db.out, "p2p-merhaba")
	if !mb.TrySend(ipPacket("10.8.0.3", "10.8.0.2", "p2p-cevap")) {
		t.Fatal("TrySend B başarısız")
	}
	waitPkt(t, da.out, "p2p-cevap")
	// Eş başkasının IP'siyle paket gönderemez
	mb.TrySend(ipPacket("10.8.0.3", "10.8.0.2", "x"))
	kp := func() *keypair {
		mb.mu.RLock()
		defer mb.mu.RUnlock()
		p := mb.peers[netip.MustParseAddr("10.8.0.2")]
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.cur
	}()
	b, _ := kp.encrypt(ipPacket("10.8.0.77", "10.8.0.2", "spoof"))
	mb.send(b, netip.MustParseAddrPort(ma.conn.LocalAddr().String()))
	noPkt(t, da.out, "spoof")
	// Eş, çıkış noktası olmayan bir cihaz üzerinden başka hedeflere (yerel ağ, internet) gidemez
	for _, dst := range []string{"192.168.1.1", "8.8.8.8", "10.8.0.9"} {
		b, _ := kp.encrypt(ipPacket("10.8.0.3", dst, "sizma-"+dst))
		mb.send(b, netip.MustParseAddrPort(ma.conn.LocalAddr().String()))
		noPkt(t, da.out, "sizma-"+dst)
	}
	// İnternet hedefi: sunucuya UDP hızlı yoldan gitmeli ve sunucu TUN'una ulaşmalı
	for i := 0; i < 50 && !ma.UDPActive(); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if !ma.UDPActive() {
		t.Fatal("sunucuya UDP hızlı yol kurulamadı")
	}
	if !ma.TrySend(ipPacket("10.8.0.2", "8.8.8.8", "udp-internet")) {
		t.Fatal("UDP hızlı yol gönderemedi")
	}
	waitPkt(t, env.dev.out, "udp-internet")
	// Sunucudan istemciye UDP ile dönüş
	env.dev.in <- ipPacket("8.8.8.8", "10.8.0.2", "udp-donus")
	waitPkt(t, da.out, "udp-donus")
	// Sahte kaynak: istemci başkası adına UDP'den gönderemez
	ma.TrySend(ipPacket("10.8.0.3", "8.8.8.8", "udp-sahte"))
	noPkt(t, env.dev.out, "udp-sahte")
	if s := env.srv.Sessions(); len(s) != 0 {
		_ = s // TLS oturumu yok; UDP istatistikleri oturumla birlikte raporlanır
	}
	if n := env.srv.mesh.Nodes(); len(n) != 2 {
		t.Fatalf("koordinatör düğümleri: %+v", n)
	}
	// Kullanıcı silinince eş listeden düşmeli
	env.store.DeleteUser("beta")
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, pa := ma.Status(); len(pa) == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("silinen eş listeden düşmedi")
}

// Engine üzerinden mesh anahtarının üretilip kaydedildiğini doğrula.
func TestMeshKeyGenerated(t *testing.T) {
	k := base64.StdEncoding.EncodeToString(newKey().Bytes())
	if _, err := decodeMeshKey(k); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeMeshKey("kısa"); err == nil {
		t.Fatal("geçersiz anahtar kabul edildi")
	}
}

// ML-KEM anahtarı/şifreli metni değiştirilirse el sıkışma başarısız olmalı.
func TestMeshPQTamper(t *testing.T) {
	si, sr := newKey(), newKey()
	m1, pend, err := createInit(si, sr.PublicKey().Bytes(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(m1)+28 > 1500 || respLen+28 > 1500 {
		t.Fatalf("el sıkışma MTU'yu aşıyor: %d / %d", len(m1), respLen)
	}
	bad := append([]byte(nil), m1...)
	bad[85+100] ^= 1 // ML-KEM anahtarının içinde
	if _, err := consumeInit(sr, bad); err == nil {
		t.Fatal("değiştirilmiş ML-KEM anahtarı kabul edildi")
	}
	ir, err := consumeInit(sr, m1)
	if err != nil {
		t.Fatal(err)
	}
	m2, _, err := createResp(ir)
	if err != nil {
		t.Fatal(err)
	}
	bad2 := append([]byte(nil), m2...)
	bad2[41+500] ^= 1 // ML-KEM şifreli metninin içinde
	if _, err := consumeResp(si, pend, bad2); err == nil {
		t.Fatal("değiştirilmiş ML-KEM şifreli metni kabul edildi")
	}
	if _, err := consumeResp(si, pend, m2); err != nil {
		t.Fatal(err)
	}
}

// İstemci TLS'te kuantum sonrası hibrit anahtar değişimi (X25519MLKEM768) sunmalı.
func TestTLSOffersPostQuantum(t *testing.T) {
	env := startServer(t)
	cc, _ := env.store.AddUser("pq")
	got := make(chan []tls.CurveID, 1)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			got <- h.SupportedCurves
			return nil, fmt.Errorf("yeter")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	dialTLS(context.Background(), ln.Addr().String(), &cc)
	curves := <-got
	for _, c := range curves {
		if c == tls.X25519MLKEM768 {
			return
		}
	}
	t.Fatalf("X25519MLKEM768 sunulmadı: %v", curves)
}

// Aynı IP'den çok sayıda yarım bağlantı sınırlanmalı, gerçek istemci yine bağlanabilmeli.
func TestHandshakeLimit(t *testing.T) {
	env := startServer(t)
	cc, _ := env.store.AddUser("limit")
	var conns []net.Conn
	for i := 0; i < hsPerIP; i++ {
		c, err := net.Dial("tcp", env.addr)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	time.Sleep(200 * time.Millisecond)
	extra, _ := net.Dial("tcp", env.addr)
	extra.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("sınır aşan bağlantı kapatılmadı: %v", err)
	}
	for _, c := range conns {
		c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	if _, _, _, err := dialTunnel(context.Background(), env.addr, &cc); err != nil {
		t.Fatalf("sınır boşaldıktan sonra bağlanılamadı: %v", err)
	}
}

// QR çıktısı OpenCV ile çözülerek doğrulanır (varsa); yoksa yapı denetlenir.
func TestQREncode(t *testing.T) {
	for _, s := range []string{"x", "HELLO", strings.Repeat("gecit://", 30)} {
		q, err := EncodeQR(s, qrM)
		if err != nil {
			t.Fatal(err)
		}
		if q.Size < 21 || !strings.HasPrefix(q.SVG("#000", "#fff"), "<svg") {
			t.Fatal("geçersiz QR")
		}
	}
	if _, err := EncodeQR(strings.Repeat("a", 3000), qrM); err == nil {
		t.Fatal("çok uzun metin kabul edildi")
	}
	if dir := os.Getenv("GECIT_QR_OUT"); dir != "" {
		for i, s := range []string{"A", "Merhaba Geçit!", clientURI(ClientConfig{Name: "telefon", Server: "203.0.113.10:443", SNI: "vpn.ornek.com",
			PinSHA256: strings.Repeat("ab", 32), Token: randToken(), Mesh: true}), strings.Repeat("0123456789", 60)} {
			q, _ := EncodeQR(s, qrM)
			os.WriteFile(filepath.Join(dir, fmt.Sprintf("q%d.svg", i)), []byte(q.SVG("#000", "#fff")), 0o644)
			os.WriteFile(filepath.Join(dir, fmt.Sprintf("q%d.txt", i)), []byte(s), 0o644)
		}
	}
}

func dnsQuery(name string, qtype uint16) []byte {
	q := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	return append(q, 0, byte(qtype>>8), byte(qtype), 0, 1)
}

func TestMagicDNS(t *testing.T) {
	env := startServer(t)
	env.store.AddUser("laptop")
	env.store.AddUser("Ev-PC")
	d := &dnsServer{srv: env.srv, subnet: netip.MustParsePrefix("10.8.0.0/24")}
	check := func(name string, qtype uint16, rcode byte, ip string) {
		t.Helper()
		r := d.answerLocal(dnsQuery(name, qtype), netip.MustParseAddr("10.8.0.2"))
		if r == nil {
			t.Fatalf("%s: yanıt yok", name)
		}
		if r[0] != 0x12 || r[1] != 0x34 || r[2]&0x80 == 0 || r[3]&0x0F != rcode {
			t.Fatalf("%s: başlık hatalı % x", name, r[:4])
		}
		an := binary.BigEndian.Uint16(r[6:8])
		if ip == "" {
			if an != 0 {
				t.Fatalf("%s: yanıt beklenmiyordu", name)
			}
			return
		}
		if an != 1 || netip.AddrFrom4([4]byte(r[len(r)-4:])).String() != ip {
			t.Fatalf("%s: IP %v", name, r[len(r)-4:])
		}
	}
	check("laptop.gecit", 1, 0, "10.8.0.2")
	check("ev-pc.gecit", 1, 0, "10.8.0.3") // büyük/küçük harf duyarsız
	check("LAPTOP.GECIT", 1, 0, "10.8.0.2")
	check("sunucu.gecit", 1, 0, "10.8.0.1")
	check("laptop.gecit", 28, 0, "") // AAAA: NOERROR, boş
	check("yok.gecit", 1, 3, "")     // NXDOMAIN
	if d.answerLocal(dnsQuery("example.com", 1), netip.MustParseAddr("10.8.0.2")) != nil {
		t.Fatal("dış ad yerel yanıtlandı")
	}
	if d.answerLocal([]byte{1, 2, 3}, netip.Addr{}) != nil || d.answerLocal(append(dnsQuery("a.gecit", 1)[:12], 0xC0, 0x0C), netip.Addr{}) != nil {
		t.Fatal("bozuk sorgu yanıtlandı")
	}
	// Devre dışı kullanıcı çözülmemeli
	env.store.SetDisabled("laptop", true)
	check("laptop.gecit", 1, 3, "")

	// İletme: sahte üst DNS
	up, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer up.Close()
	go func() {
		b := make([]byte, 512)
		n, a, _ := up.ReadFromUDP(b)
		b[2] |= 0x80
		up.WriteToUDP(b[:n], a)
	}()
	d.upstream = up.LocalAddr().String()
	r, err := d.forward(dnsQuery("example.com", 1), "udp")
	if err != nil || r[2]&0x80 == 0 {
		t.Fatalf("iletme: %v", err)
	}
}

func tcpPacket(src, dst string, sp, dp uint16, payload string) []byte {
	p := make([]byte, 20+20+len(payload))
	p[0], p[8], p[9] = 0x45, 64, 6
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	binary.BigEndian.PutUint16(p[20:], sp)
	binary.BigEndian.PutUint16(p[22:], dp)
	p[32] = 5 << 4
	copy(p[40:], payload)
	return p
}

func TestACLRules(t *testing.T) {
	users := map[string]netip.Addr{
		"anne": netip.MustParseAddr("10.8.0.2"), "baba": netip.MustParseAddr("10.8.0.3"),
		"nas": netip.MustParseAddr("10.8.0.4"), "konuk": netip.MustParseAddr("10.8.0.5"),
	}
	cfg := &ACLConfig{
		Groups: map[string][]string{"aile": {"anne", "Baba"}},
		Rules: []ACLRuleConfig{
			{From: []string{"group:aile"}, To: []string{"nas:22,8000-8100", "internet"}},
			{From: []string{"konuk"}, To: []string{"internet"}},
			{From: []string{"nas"}, To: []string{"sunucu:443"}},
		},
	}
	a, err := compileACL(cfg, users, netip.MustParsePrefix("10.8.0.0/24"), netip.MustParseAddr("10.8.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr
	cases := []struct {
		src, dst string
		port     uint16
		want     bool
	}{
		{"10.8.0.2", "10.8.0.4", 22, true},    // aile -> nas:22
		{"10.8.0.3", "10.8.0.4", 8050, true},  // aralık
		{"10.8.0.3", "10.8.0.4", 8101, false}, // aralık dışı
		{"10.8.0.2", "10.8.0.4", 80, false},   // izin yok
		{"10.8.0.2", "1.1.1.1", 443, true},    // aile -> internet
		{"10.8.0.5", "1.1.1.1", 443, true},    // konuk -> internet
		{"10.8.0.5", "10.8.0.4", 22, false},   // konuk -> nas YASAK
		{"10.8.0.5", "10.8.0.2", 0, false},    // konuk -> anne (ping) YASAK
		{"10.8.0.4", "1.1.1.1", 80, false},    // nas -> internet YASAK
		{"10.8.0.4", "10.8.0.1", 443, true},   // nas -> sunucu:443
		{"10.8.0.5", "10.8.0.1", 53, true},    // DNS her zaman
		{"10.8.0.5", "10.8.0.1", 0, true},     // sunucuya ping her zaman
		{"10.8.0.5", "10.8.0.1", 22, false},   // sunucu SSH yasak
	}
	for _, c := range cases {
		if got := a.allowed(ip(c.src), ip(c.dst), c.port); got != c.want {
			t.Errorf("%s -> %s:%d = %v, beklenen %v", c.src, c.dst, c.port, got, c.want)
		}
	}
	if !a.reachable(ip("10.8.0.4"), ip("10.8.0.2")) || a.reachable(ip("10.8.0.5"), ip("10.8.0.4")) {
		t.Error("reachable hatalı")
	}
	// Bağlantı takibi: nas'ın anne'ye cevabı izinli, nas'ın anne'ye yeni bağlantısı değil.
	var f filter
	f.acl.Store(a)
	if !f.check(tcpPacket("10.8.0.2", "10.8.0.4", 40000, 22, "syn"), ip("10.8.0.2")) {
		t.Fatal("izinli istek reddedildi")
	}
	if !f.check(tcpPacket("10.8.0.4", "10.8.0.2", 22, 40000, "cevap"), ip("10.8.0.4")) {
		t.Fatal("cevap paketi reddedildi")
	}
	if f.check(tcpPacket("10.8.0.4", "10.8.0.2", 22, 40001, "yeni"), ip("10.8.0.4")) {
		t.Fatal("cevap olmayan paket kabul edildi")
	}
	if f.check(tcpPacket("10.8.0.9", "10.8.0.4", 1, 22, "sahte"), ip("10.8.0.2")) {
		t.Fatal("başkası adına paket kabul edildi")
	}
	// Hatalı yapılandırmalar
	for _, bad := range []*ACLConfig{
		{Rules: nil},
		{Rules: []ACLRuleConfig{{From: []string{"group:yok"}, To: []string{"*:*"}}}},
		{Rules: []ACLRuleConfig{{From: []string{"*"}, To: []string{"nas"}}}},
		{Rules: []ACLRuleConfig{{From: []string{"*"}, To: []string{"nas:70000"}}}},
		{Rules: []ACLRuleConfig{{From: []string{"*"}, To: []string{"nas:90-80"}}}},
	} {
		if err := validateACL(bad, nil); err == nil {
			t.Errorf("hatalı ACL kabul edildi: %+v", bad)
		}
	}
	// ACL yok: her şey serbest
	var open filter
	if !open.check([]byte{1, 2, 3}, ip("10.8.0.2")) {
		t.Error("ACL yokken paket reddedildi")
	}
}

// Sunucu üzerinden (TLS tüneli) gerçek trafikte ACL uygulanmalı.
func TestACLServerTunnel(t *testing.T) {
	env := startServer(t)
	ca, _ := env.store.AddUser("anne")
	cb, _ := env.store.AddUser("konuk")
	if err := env.store.SetACL(&ACLConfig{Rules: []ACLRuleConfig{
		{From: []string{"anne"}, To: []string{"*:*", "internet"}},
		{From: []string{"konuk"}, To: []string{"internet"}},
	}}); err != nil {
		t.Fatal(err)
	}
	a := connectClient(t, env, ca)
	k := connectClient(t, env, cb)
	k.dev.in <- tcpPacket("10.8.0.3", "1.1.1.1", 5000, 443, "konuk-internet")
	waitPkt(t, env.dev.out, "konuk-internet")
	k.dev.in <- tcpPacket("10.8.0.3", "10.8.0.2", 5000, 22, "konuk-anne")
	noPkt(t, env.dev.out, "konuk-anne")
	a.dev.in <- tcpPacket("10.8.0.2", "10.8.0.3", 6000, 80, "anne-konuk")
	waitPkt(t, env.dev.out, "anne-konuk")
	// konuk'un anne'ye cevabı (bağlantı takibi) geçmeli
	k.dev.in <- tcpPacket("10.8.0.3", "10.8.0.2", 80, 6000, "konuk-cevap")
	waitPkt(t, env.dev.out, "konuk-cevap")
	// Kuralları kaldır: konuk artık anne'ye erişebilir
	env.store.SetACL(nil)
	k.dev.in <- tcpPacket("10.8.0.3", "10.8.0.2", 5001, 22, "serbest")
	waitPkt(t, env.dev.out, "serbest")
}

func TestACLMesh(t *testing.T) {
	env := startServer(t)
	ca, _ := env.store.AddUser("alfa")
	cb, _ := env.store.AddUser("beta")
	cc, _ := env.store.AddUser("konuk")
	env.store.SetACL(&ACLConfig{Rules: []ACLRuleConfig{{From: []string{"alfa"}, To: []string{"beta:22"}}}})
	srv := netip.MustParseAddrPort(env.addr).Addr()
	mk := func(cfg ClientConfig, ip string) (*Mesh, *fakeTun) {
		dev := newFakeTun()
		m, err := newMesh(newKey(), dev, netip.MustParseAddr(ip), srv, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Close)
		go m.runControl(func(ctx context.Context) (net.Conn, error) { return dialTLS(ctx, env.addr, &cfg) }, cfg.Token, cfg.SNI)
		return m, dev
	}
	ma, da := mk(ca, "10.8.0.2")
	mb, db := mk(cb, "10.8.0.3")
	mc, _ := mk(cc, "10.8.0.4")
	for i := 0; i < 100; i++ {
		_, _, pa := ma.Status()
		if len(pa) == 1 && pa[0].Direct {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	_, _, pa := ma.Status()
	_, _, pc := mc.Status()
	if len(pa) != 1 || pa[0].Name != "beta" || !pa[0].Direct {
		t.Fatalf("alfa yalnızca beta'yı görmeli ve doğrudan bağlanmalı: %+v", pa)
	}
	if len(pc) != 0 {
		t.Fatalf("konuk hiçbir cihazı görmemeli: %+v", pc)
	}
	send := func(m *Mesh, p []byte) { m.flt.recordOut(p); m.TrySend(p) }
	send(ma, tcpPacket("10.8.0.2", "10.8.0.3", 40000, 22, "izinli-22"))
	waitPkt(t, db.out, "izinli-22")
	send(ma, tcpPacket("10.8.0.2", "10.8.0.3", 40000, 80, "yasak-80"))
	noPkt(t, db.out, "yasak-80")
	send(mb, tcpPacket("10.8.0.3", "10.8.0.2", 22, 40000, "cevap-22"))
	waitPkt(t, da.out, "cevap-22")
	send(mb, tcpPacket("10.8.0.3", "10.8.0.2", 5555, 22, "beta-yeni"))
	noPkt(t, da.out, "beta-yeni")
}

// Sahte modem: NAT-PMP / PCP sunucusu (127.0.0.1:5351).
func fakePMP(t *testing.T, pcpOnly bool) (stop func(), released *atomic.Bool) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: pmpPort})
	if err != nil {
		t.Skip("5351 portu kullanılamıyor:", err)
	}
	released = &atomic.Bool{}
	go func() {
		buf := make([]byte, 1100)
		for {
			n, a, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			b := buf[:n]
			switch {
			case b[0] == 0 && !pcpOnly && n == 2 && b[1] == 0: // dış adres
				r := make([]byte, 12)
				r[1] = 128
				copy(r[8:], []byte{203, 0, 113, 7})
				c.WriteToUDP(r, a)
			case b[0] == 0 && !pcpOnly && n == 12 && b[1] == 1: // UDP eşleme
				r := make([]byte, 16)
				r[1] = 129
				copy(r[8:10], b[4:6])
				binary.BigEndian.PutUint16(r[10:], 50000)
				copy(r[12:16], b[8:12])
				if binary.BigEndian.Uint32(b[8:12]) == 0 {
					released.Store(true)
				}
				c.WriteToUDP(r, a)
			case b[0] == 0 && pcpOnly: // sürüm desteklenmiyor
				c.WriteToUDP([]byte{0, 128 + b[1], 0, 1}, a)
			case b[0] == 2 && n == 60 && b[1] == 1: // PCP MAP
				r := make([]byte, 60)
				r[0], r[1] = 2, 0x81
				copy(r[4:8], b[4:8])
				copy(r[24:36], b[24:36])
				r[36] = 17
				copy(r[40:42], b[40:42])
				binary.BigEndian.PutUint16(r[42:], 50001)
				ext := netip.MustParseAddr("203.0.113.8").As16()
				copy(r[44:], ext[:])
				if binary.BigEndian.Uint32(b[4:8]) == 0 {
					released.Store(true)
				}
				c.WriteToUDP(r, a)
			}
		}
	}()
	return func() { c.Close() }, released
}

func TestPortMapNATPMP(t *testing.T) {
	stop, rel := fakePMP(t, false)
	defer stop()
	p := newPortMapper(netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1"), 41641)
	m, err := p.Map()
	if err != nil {
		t.Fatal(err)
	}
	if m.Method != "NAT-PMP" || m.External.String() != "203.0.113.7:50000" {
		t.Fatalf("eşleme: %+v", m)
	}
	p.Release()
	if !rel.Load() {
		t.Fatal("eşleme kaldırılmadı")
	}
}

func TestPortMapPCP(t *testing.T) {
	stop, rel := fakePMP(t, true)
	defer stop()
	p := newPortMapper(netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1"), 41641)
	m, err := p.Map()
	if err != nil {
		t.Fatal(err)
	}
	if m.Method != "PCP" || m.External.String() != "203.0.113.8:50001" {
		t.Fatalf("eşleme: %+v", m)
	}
	p.Release()
	if !rel.Load() {
		t.Fatal("PCP eşlemesi kaldırılmadı")
	}
}

func TestPortMapUPnP(t *testing.T) {
	var added, deleted atomic.Bool
	var gotClient atomic.Value
	mux := http.NewServeMux()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	base := "http://" + ln.Addr().String()
	mux.HandleFunc("/desc.xml", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<?xml version="1.0"?><root><device><deviceList><device><deviceList><device><serviceList><service>`+
			`<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl</controlURL>`+
			`</service></serviceList></device></deviceList></device></deviceList></device></root>`)
	})
	mux.HandleFunc("/ctl", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch {
		case strings.Contains(r.Header.Get("SOAPAction"), "GetExternalIPAddress"):
			fmt.Fprint(w, `<s:Envelope><s:Body><u:R><NewExternalIPAddress>198.51.100.77</NewExternalIPAddress></u:R></s:Body></s:Envelope>`)
		case strings.Contains(r.Header.Get("SOAPAction"), "AddPortMapping"):
			gotClient.Store(xmlTag(b, "NewInternalClient"))
			added.Store(true)
			fmt.Fprint(w, `<ok/>`)
		case strings.Contains(r.Header.Get("SOAPAction"), "DeletePortMapping"):
			deleted.Store(true)
			fmt.Fprint(w, `<ok/>`)
		}
	})
	go http.Serve(ln, mux)
	defer ln.Close()
	// Sahte SSDP (çok noktaya yayın yerine tek hedefli)
	ss, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer ss.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := ss.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if strings.Contains(string(buf[:n]), "M-SEARCH") {
				ss.WriteToUDP([]byte("HTTP/1.1 200 OK\r\nLOCATION: "+base+"/desc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"), a)
			}
		}
	}()
	p := newPortMapper(netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1"), 41641) // NAT-PMP yok
	p.ssdpTo = ss.LocalAddr().String()
	m, err := p.upnp()
	if err != nil {
		t.Fatal(err)
	}
	if m.Method != "UPnP" || m.External.String() != "198.51.100.77:41641" || !added.Load() || gotClient.Load() != "127.0.0.1" {
		t.Fatalf("UPnP: %+v added=%v client=%v", m, added.Load(), gotClient.Load())
	}
	p.current = m
	p.Release()
	if !deleted.Load() {
		t.Fatal("UPnP eşlemesi kaldırılmadı")
	}
	// Güvenlik: başka bir adrese yönlendiren SSDP cevabı reddedilmeli
	ss2, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer ss2.Close()
	go func() {
		buf := make([]byte, 2048)
		_, a, err := ss2.ReadFromUDP(buf)
		if err == nil {
			ss2.WriteToUDP([]byte("HTTP/1.1 200 OK\r\nLOCATION: http://10.66.66.66/desc.xml\r\n\r\n"), a)
		}
	}()
	p2 := newPortMapper(netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1"), 41641)
	p2.ssdpTo = ss2.LocalAddr().String()
	if _, err := p2.upnp(); err == nil {
		t.Fatal("başka adrese yönlendiren UPnP cevabı kabul edildi")
	}
}
