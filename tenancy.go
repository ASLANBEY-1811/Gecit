package main

import (
	"crypto/tls"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// Çok kiracılı yalıtım: her hesap ağının cihazları yalnızca birbirini (ve interneti) görür.
// Sunucunun kendi ağı ("" ağı) eskisi gibi çalışır; ağlar arası trafik her yolda düşürülür:
// sunucu (TLS ve UDP), eş listeleri ve alıcı cihazın kendi filtresi (P2P).
type tenantMap struct {
	netOf map[netip.Addr]string            // tüm cihazlar: IP -> ağ kimliği ("" = sunucunun ağı)
	acls  map[string]*ACL                  // hesap ağı -> derlenmiş kurallar
	names map[string]map[string]netip.Addr // ağ -> kısa ad -> IP (MagicDNS)
}

func (t *tenantMap) network(ip netip.Addr) string {
	if t == nil {
		return ""
	}
	return t.netOf[ip]
}

// buildTenants: hesap ağı yoksa nil (tek ağ, en hızlı yol).
func buildTenants(c ServerConfig, subnet netip.Prefix, gw netip.Addr, routes []netip.Prefix) *tenantMap {
	members := map[string][]netip.Addr{}
	for _, u := range c.Users {
		if u.Network != "" && !u.Disabled {
			if a, err := netip.ParseAddr(u.IP); err == nil {
				members[u.Network] = append(members[u.Network], a)
			}
		}
	}
	if len(members) == 0 && len(c.Networks) == 0 {
		return nil
	}
	t := &tenantMap{netOf: map[netip.Addr]string{}, acls: map[string]*ACL{}, names: map[string]map[string]netip.Addr{}}
	for _, u := range c.Users {
		a, err := netip.ParseAddr(u.IP)
		if err != nil {
			continue
		}
		t.netOf[a] = u.Network // devre dışı cihaz da ağına bağlı kalır (başka ağa sızamaz)
		if u.Network != "" && !u.Disabled {
			if t.names[u.Network] == nil {
				t.names[u.Network] = map[string]netip.Addr{}
			}
			t.names[u.Network][strings.ToLower(shortName(u.Name))] = a
		}
	}
	for n, ips := range members {
		// Ağ içi her şey serbest + internet; sunucunun paylaşılan ağları ve diğer ağlar kapalı.
		t.acls[n] = &ACL{
			Rules:  []aclRule{{From: ips, To: []aclTarget{{IPs: ips}, {Internet: true}}}},
			Subnet: subnet, GW: gw, Routes: routes,
		}
	}
	return t
}

// aclFor: cihazın ağına göre geçerli kurallar (nil = her şey serbest).
func (s *Server) aclFor(ip netip.Addr) *ACL {
	if t := s.tenants.Load(); t != nil {
		if n := t.netOf[ip]; n != "" {
			if a := t.acls[n]; a != nil {
				return a
			}
			return &ACL{Subnet: s.subnet(), GW: s.gw.Addr()} // üyesiz ağ: hiçbir şey
		}
	}
	return s.flt.acl.Load()
}

// sameNetwork: iki cihaz aynı ağda mı (eş listeleri ve yönlendirme için).
func (s *Server) sameNetwork(a, b netip.Addr) bool {
	t := s.tenants.Load()
	return t.network(a) == t.network(b)
}

// certReloader: sertifika dosyası değişince (ör. certbot yenilemesi) yeniden yükler.
type certReloader struct {
	store   *ConfigStore
	logf    func(string, ...any)
	mu      sync.Mutex
	cert    *tls.Certificate
	path    string
	mod     time.Time
	checked time.Time
}

func (r *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg := r.store.Get()
	if r.cert != nil && r.path == cfg.Cert && time.Since(r.checked) < 30*time.Second {
		return r.cert, nil
	}
	r.checked = time.Now()
	st, err := os.Stat(cfg.Cert)
	if err == nil && r.cert != nil && r.path == cfg.Cert && st.ModTime().Equal(r.mod) {
		return r.cert, nil
	}
	c, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
	if err != nil {
		if r.cert != nil {
			r.logf("uyarı: sertifika yüklenemedi, eskisi kullanılıyor: %v", err)
			return r.cert, nil
		}
		return nil, err
	}
	if r.cert != nil {
		r.logf("sertifika yenilendi / certificate reloaded: %s", cfg.Cert)
	}
	r.cert, r.path = &c, cfg.Cert
	if st != nil {
		r.mod = st.ModTime()
	}
	return r.cert, nil
}

// ensureAccountSecret: hesaplar açıksa oturum anahtarının var olduğundan emin olur.
func ensureAccountSecret(st *ConfigStore) {
	if a := st.Get().Accounts; a != nil && a.Enabled && a.Secret == "" {
		st.update(func(c *ServerConfig) error {
			if c.Accounts != nil && c.Accounts.Secret == "" {
				c.Accounts.Secret = randHex(32)
			}
			return nil
		})
	}
}

// cmdAccounts: hesap modunu açar/kapatır.
func cmdAccounts(cfgPath string, on, off, open bool, maxDev int) error {
	st, err := openStore(cfgPath)
	if err != nil {
		return err
	}
	err = st.update(func(c *ServerConfig) error {
		if c.Accounts == nil {
			c.Accounts = &AccountsConfig{}
		}
		if on {
			c.Accounts.Enabled = true
		}
		if off {
			c.Accounts.Enabled = false
		}
		c.Accounts.OpenSignup = open
		if maxDev > 0 {
			c.Accounts.MaxDevices = maxDev
		}
		if c.Accounts.Secret == "" {
			c.Accounts.Secret = randHex(32)
		}
		return nil
	})
	if err != nil {
		return err
	}
	c := st.Get()
	if c.Accounts.Enabled {
		fmt.Printf("✓ Hesaplar açık / accounts enabled. Konsol / console: https://%s/\n", c.PublicAddr)
		if c.Accounts.OpenSignup {
			fmt.Println("  Herkes hesap açabilir / anyone can sign up.")
		} else {
			fmt.Println("  Yalnızca ilk hesap açılabilir (sahip) / only the first account (owner) can sign up.")
		}
		if !c.CACert {
			fmt.Println("  Öneri / tip: tarayıcı uyarısı olmasın diye gerçek sertifika kullanın:")
			fmt.Println("    certbot certonly --standalone -d " + c.SNI + "   (önce gecit'i durdurun / stop gecit first)")
			fmt.Println("    gecit setcert -cert /etc/letsencrypt/live/" + c.SNI + "/fullchain.pem -key /etc/letsencrypt/live/" + c.SNI + "/privkey.pem")
		}
	} else {
		fmt.Println("✓ Hesaplar kapalı / accounts disabled.")
	}
	fmt.Println("  Sunucu çalışıyorsa / if the server is running: systemctl reload gecit")
	return nil
}

// cmdSetCert: gerçek bir CA sertifikasına geçer (yeni bağlantılar pin yerine CA ile doğrulanır).
func cmdSetCert(cfgPath, cert, key string) error {
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		return fmt.Errorf("sertifika okunamadı / cannot load certificate: %w", err)
	}
	st, err := openStore(cfgPath)
	if err != nil {
		return err
	}
	if err := st.update(func(c *ServerConfig) error { c.Cert, c.Key, c.CACert = cert, key, true; return nil }); err != nil {
		return err
	}
	fmt.Println("✓ Sertifika ayarlandı / certificate set. Yenilemeler kendiliğinden alınır / renewals are picked up automatically.")
	fmt.Println("  Not: eski (pinli) bağlantı adresleri yeni sertifikayla çalışmaz; cihazlara yeni adres verin.")
	fmt.Println("  Note: old pinned links won't match the new certificate; issue new links to devices.")
	fmt.Println("  Sunucuyu yeniden başlatın / restart: systemctl restart gecit")
	return nil
}
