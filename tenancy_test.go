package main

import (
	"net/netip"
	"testing"
)

func udpPkt(src, dst string, dport uint16, payload string) []byte {
	p := make([]byte, 28+len(payload))
	p[0], p[8], p[9] = 0x45, 64, 17
	p[2], p[3] = byte(len(p)>>8), byte(len(p))
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	p[20], p[21], p[22], p[23] = 0x30, 0x39, byte(dport>>8), byte(dport)
	copy(p[28:], payload)
	return p
}

func enableAccounts(t *testing.T, env *testEnv, open bool) {
	t.Helper()
	env.store.update(func(c *ServerConfig) error {
		c.Accounts = &AccountsConfig{Enabled: true, OpenSignup: open, Secret: randHex(32)}
		return nil
	})
}

func TestTenantIsolation(t *testing.T) {
	env := startServer(t)
	enableAccounts(t, env, true)
	d1, _ := env.store.AddUser("ofis") // sunucunun kendi ağı (ACL yok: her şey serbest)
	a, err := env.store.CreateAccount("ayse@ornek.com", "cok-gizli-parola")
	if err != nil {
		t.Fatal(err)
	}
	b, err := env.store.CreateAccount("Bora@Ornek.com ", "baska-gizli-parola")
	if err != nil {
		t.Fatal(err)
	}
	a1, _ := env.store.AddDevice(a.Network, "Ayşe'nin Telefonu")
	a2, _ := env.store.AddDevice(a.Network, "dizüstü")
	a3, _ := env.store.AddDevice(a.Network, "dizüstü")
	b1, _ := env.store.AddDevice(b.Network, "telefon")
	if a1.Name != "aysenin-telefonu" || a2.Name != "dizustu" || a3.Name != "dizustu-2" || b1.Name != "telefon" {
		t.Fatalf("cihaz adları: %q %q %q %q", a1.Name, a2.Name, a3.Name, b1.Name)
	}
	ip := func(name, network string) string {
		for _, u := range env.store.Get().Users {
			if shortName(u.Name) == name && u.Network == network {
				return u.IP
			}
		}
		t.Fatalf("%s yok", name)
		return ""
	}
	A1, A2, B1, D1 := ip("aysenin-telefonu", a.Network), ip("dizustu", a.Network), ip("telefon", b.Network), ip(d1.Name, "")
	gw := env.srv.gw.Addr().String()
	cases := []struct {
		from, to string
		port     uint16
		want     bool
	}{
		{A1, A2, 22, true},         // aynı ağ
		{A1, B1, 22, false},        // başka hesabın cihazı
		{B1, A1, 80, false},        // ters yön
		{D1, A1, 22, false},        // sunucunun ağı (ACL yok) da hesap ağlarına giremez
		{A1, D1, 22, false},        // hesap ağı sunucunun ağına giremez
		{A1, "8.8.8.8", 443, true}, // internet
		{A1, gw, 53, true},         // MagicDNS
		{A1, gw, 22, false},        // sunucunun kendisi kapalı
		{A1, "10.8.0.200", 22, false},
		{D1, "8.8.8.8", 443, true},
	}
	for _, c := range cases {
		if got := env.srv.aclAllow(udpPkt(c.from, c.to, c.port, "x"), netip.MustParseAddr(c.from)); got != c.want {
			t.Errorf("%s -> %s:%d = %v, beklenen %v", c.from, c.to, c.port, got, c.want)
		}
	}
	// MagicDNS: yalnızca kendi ağının adları
	d := &dnsServer{srv: env.srv}
	look := func(name, from string) string {
		a, ok := d.lookup(name+".gecit", netip.MustParseAddr(from))
		if !ok {
			return ""
		}
		return a.String()
	}
	if look("dizustu", A1) != A2 || look("telefon", A1) != "" || look("ofis", A1) != "" ||
		look("telefon", B1) != B1 || look("aysenin-telefonu", D1) != "" || look("ofis", D1) != D1 || look("sunucu", B1) != gw {
		t.Fatal("MagicDNS ağlar arası sızdırıyor")
	}
	// Başka ağın cihazı silinemez / kapatılamaz
	if env.store.DeleteDevice(b.Network, "dizustu") == nil || env.store.SetDeviceDisabled(a.Network, "telefon", true) == nil {
		t.Fatal("başka ağın cihazına dokunuldu")
	}
	// Cihazlara gönderilen kurallar yalnızca kendi ağını içerir
	acl := env.srv.aclFor(netip.MustParseAddr(A1))
	if !acl.allowed(netip.MustParseAddr(A1), netip.MustParseAddr(A2), 1) || acl.allowed(netip.MustParseAddr(A1), netip.MustParseAddr(B1), 1) {
		t.Fatal("cihaz kuralları yanlış")
	}
	// Uçtan uca: TLS tünelinden ağlar arası paket geçmez
	ca := connectClient(t, env, a1)
	ca.dev.in <- udpPkt(A1, B1, 9, "capraz")
	ca.dev.in <- udpPkt(A1, A2, 9, "ayniag")
	waitPkt(t, env.dev.out, "ayniag")
	noPkt(t, env.dev.out, "capraz")
	// Hesap silinince cihazları da gider
	if err := env.store.DeleteAccount(b.ID); err != nil || len(env.store.NetworkDevices(b.Network)) != 0 {
		t.Fatal("hesap silinmedi")
	}
}

func TestAccounts(t *testing.T) {
	env := startServer(t)
	if _, err := env.store.CreateAccount("a@b.co", "1234567890"); err != errNoAccounts {
		t.Fatal("hesaplar kapalıyken hesap açıldı")
	}
	enableAccounts(t, env, false)
	if _, err := env.store.CreateAccount("kotu", "1234567890"); err == nil {
		t.Fatal("geçersiz e-posta kabul edildi")
	}
	if _, err := env.store.CreateAccount("a@b.co", "kisa"); err == nil {
		t.Fatal("kısa parola kabul edildi")
	}
	own, err := env.store.CreateAccount("sahip@ornek.com", "1234567890")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.CreateAccount("ikinci@ornek.com", "1234567890"); err != errSignupClosed {
		t.Fatal("kayıt kapalıyken ikinci hesap açıldı")
	}
	if _, err := env.store.Authenticate("SAHIP@ornek.com", "1234567890"); err != nil {
		t.Fatal("doğru parola reddedildi")
	}
	if _, err := env.store.Authenticate("sahip@ornek.com", "yanlis-parola"); err != errBadLogin {
		t.Fatal("yanlış parola kabul edildi")
	}
	if _, err := env.store.Authenticate("yok@ornek.com", "1234567890"); err != errBadLogin {
		t.Fatal("olmayan hesap")
	}
	sec := env.store.Get().Accounts.Secret
	v := makeSession(sec, own.ID)
	if id, ok := parseSession(sec, v); !ok || id != own.ID {
		t.Fatal("oturum çerezi doğrulanmadı")
	}
	if _, ok := parseSession(sec, v[:len(v)-2]+"xx"); ok {
		t.Fatal("bozuk çerez kabul edildi")
	}
	if _, ok := parseSession(randHex(32), v); ok {
		t.Fatal("başka anahtarla imzalı çerez kabul edildi")
	}
}
