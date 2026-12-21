package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type User struct {
	Name        string `json:"name"`
	TokenSHA256 string `json:"token_sha256"`
	IP          string `json:"ip"`
	Disabled    bool   `json:"disabled,omitempty"`
	Network     string `json:"network,omitempty"` // hesap ağı kimliği; boşsa sunucunun kendi ağı
	InstallID   string `json:"install_id,omitempty"` // uygulama kurulumu (aynı cihaz tekrar giriş yapınca yeni cihaz açılmaz)
}

// shortName: cihazın ağ içindeki adı (hesap ağlarında "telefon@ağ" -> "telefon").
func shortName(n string) string {
	if i := strings.IndexByte(n, '@'); i > 0 {
		return n[:i]
	}
	return n
}

type ServerConfig struct {
	Listen       string     `json:"listen"`
	PublicAddr   string     `json:"public_addr"` // istemcilerin bağlanacağı adres (host:port)
	SNI          string     `json:"sni"`
	Cert         string     `json:"cert"`
	Key          string     `json:"key"`
	Subnet       string     `json:"subnet"`
	DNS          string     `json:"dns"`
	MagicDNS     *bool      `json:"magic_dns,omitempty"` // cihaz adları (ad.gecit); varsayılan açık
	MTU          int        `json:"mtu"`
	TunName      string     `json:"tun_name"`
	NAT          bool       `json:"nat"`
	NATInterface string     `json:"nat_interface,omitempty"` // boşsa varsayılan rotadan bulunur
	PushRoutes   []string   `json:"push_routes,omitempty"`   // ev ağı vb. (ör. 192.168.1.0/24)
	MeshUDP      string     `json:"mesh_udp"`                // mesh UDP portu (ör. ":443"), boşsa mesh kapalı
	AdminListen  string     `json:"admin_listen"`            // yönetim paneli (ör. 127.0.0.1:7778)
	ACL          *ACLConfig `json:"acl,omitempty"`           // erişim kuralları; yoksa her şey serbest
	CACert       bool       `json:"ca_cert,omitempty"`       // sertifika gerçek bir CA'dan: bağlantılar pin yerine CA ile doğrulanır
	Users        []User     `json:"users"`

	Relays []RelayConfig `json:"relays,omitempty"` // bölgesel aktarıcılar (gecit relay)

	// Hesaplar (çok kiracılı merkezi hizmet): her hesabın birbirinden yalıtılmış kendi ağı vardır.
	Accounts *AccountsConfig `json:"accounts,omitempty"`
	Members  []Account       `json:"members,omitempty"`
	Networks []Network       `json:"networks,omitempty"`
}

type RelayConfig struct {
	Name   string `json:"name"`   // ör. "Frankfurt"
	Addr   string `json:"addr"`   // host:port (UDP)
	Secret string `json:"secret"` // aktarıcının relay.key dosyasındaki anahtar (hex)
}

type AccountsConfig struct {
	Enabled    bool   `json:"enabled"`
	OpenSignup bool   `json:"open_signup"`           // herkes hesap açabilir; kapalıysa yalnızca ilk hesap (sahip)
	Secret     string `json:"secret"`                // oturum çerezlerinin HMAC anahtarı (hex)
	MaxDevices int    `json:"max_devices,omitempty"` // ağ başına cihaz sınırı (0 = 100)
}

type Account struct {
	ID       string `json:"id"`
	Email    string `json:"email"`
	PassHash string `json:"pass"` // pbkdf2-sha256$tur$tuz$özet
	Network  string `json:"network"`
	Created  int64  `json:"created"`
}

type Network struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Owner   string `json:"owner"`
	Created int64  `json:"created"`
}

type ClientConfig struct {
	Name       string   `json:"name"`
	Server     string   `json:"server"` // host:port
	SNI        string   `json:"sni"`
	PinSHA256  string   `json:"pin_sha256"`
	Token      string   `json:"token"`
	FullTunnel bool     `json:"full_tunnel"`          // tüm trafiği VPN'den geçir
	Mesh       bool     `json:"mesh"`                 // cihazlar arası doğrudan (P2P) bağlantı
	MeshKey    string   `json:"mesh_key,omitempty"`   // X25519 özel anahtar (otomatik üretilir)
	ExitNode   string   `json:"exit_node,omitempty"`  // internete bu mesh cihazı üzerinden çık
	OfferExit  bool     `json:"offer_exit,omitempty"` // bu cihazı çıkış noktası yap (yalnızca Linux)
	NoUDP      bool     `json:"no_udp,omitempty"`     // UDP hızlı yolu kapat, yalnızca TLS (sıkı engellemeli ağlar)
	ShareLAN   []string `json:"share_lan,omitempty"`  // paylaşılacak yerel ağlar, ör. 192.168.1.0/24 (yalnızca Linux)
	NoLANs     bool     `json:"no_lans,omitempty"`    // diğer cihazların paylaştığı ağları kullanma
	Routes     []string `json:"routes,omitempty"`     // full_tunnel=false ise yalnızca bunlar
	SetDNS     bool     `json:"set_dns"`
	BlockIPv6  bool     `json:"block_ipv6"` // IPv6 sızıntısını engelle
	TunName    string   `json:"tun_name"`
}

func loadJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func saveJSON(path string, v any, mode os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadServerConfig(path string) (*ServerConfig, error) {
	c := &ServerConfig{}
	if err := loadJSON(path, c); err != nil {
		return nil, err
	}
	if c.MTU == 0 {
		c.MTU = 1400
	}
	if c.TunName == "" {
		c.TunName = "gecit0"
	}
	if c.DNS == "" {
		c.DNS = "1.1.1.1"
	}
	if c.Users == nil {
		c.Users = []User{}
	}
	if _, err := netip.ParsePrefix(c.Subnet); err != nil {
		return nil, fmt.Errorf("subnet geçersiz: %w", err)
	}
	for _, r := range c.PushRoutes {
		if _, err := netip.ParsePrefix(r); err != nil {
			return nil, fmt.Errorf("push_routes %q geçersiz: %w", r, err)
		}
	}
	if err := validateACL(c.ACL, c.Users); err != nil {
		return nil, fmt.Errorf("acl: %w", err)
	}
	return c, nil
}

func resolvePath(cfgPath, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(filepath.Dir(cfgPath), p)
}

// ConfigStore, sunucu yapılandırmasını eşzamanlı güvenli şekilde tutar ve kaydeder.
type ConfigStore struct {
	path     string
	mu       sync.Mutex
	cfg      ServerConfig
	onChange func(ServerConfig)
}

func openStore(path string) (*ConfigStore, error) {
	c, err := loadServerConfig(path)
	if err != nil {
		return nil, err
	}
	return &ConfigStore{path: path, cfg: *c}, nil
}

func (s *ConfigStore) Get() ServerConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.cfg
	c.Users = append([]User(nil), s.cfg.Users...)
	c.Cert = resolvePath(s.path, c.Cert)
	c.Key = resolvePath(s.path, c.Key)
	return c
}

func (s *ConfigStore) Reload() error {
	c, err := loadServerConfig(s.path)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg = *c
	s.mu.Unlock()
	if s.onChange != nil {
		s.onChange(s.Get())
	}
	return nil
}

// update, yapılandırmayı kilit altında değiştirir, diske yazar ve sunucuyu bilgilendirir.
func (s *ConfigStore) update(fn func(c *ServerConfig) error) error {
	s.mu.Lock()
	c := s.cfg
	c.Users = append([]User(nil), s.cfg.Users...)
	if err := fn(&c); err != nil {
		s.mu.Unlock()
		return err
	}
	if err := saveJSON(s.path, c, 0o600); err != nil {
		s.mu.Unlock()
		return err
	}
	s.cfg = c
	s.mu.Unlock()
	if s.onChange != nil {
		s.onChange(s.Get())
	}
	return nil
}

var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)

func (s *ConfigStore) clientConfig(u User, tok string) (ClientConfig, error) {
	c := s.Get()
	pin, err := readCertPin(c.Cert)
	if err != nil {
		return ClientConfig{}, err
	}
	if c.CACert {
		pin = "" // CA doğrulaması: sertifika yenilense de bağlantılar geçerli kalır
	}
	return ClientConfig{
		Name: shortName(u.Name), Server: c.PublicAddr, SNI: c.SNI, PinSHA256: pin, Token: tok,
		FullTunnel: true, Mesh: c.MeshUDP != "", SetDNS: true, BlockIPv6: true, TunName: "gecit0",
	}, nil
}

func (s *ConfigStore) AddUser(name string) (ClientConfig, error) {
	if !validName.MatchString(name) {
		return ClientConfig{}, errors.New("ad yalnızca harf, rakam, . _ - içerebilir (en çok 32) / invalid name")
	}
	tok := randToken()
	var u User
	err := s.update(func(c *ServerConfig) error {
		if c.PublicAddr == "" {
			return errors.New("public_addr ayarlanmamış / public_addr not set")
		}
		for _, x := range c.Users {
			if strings.EqualFold(x.Name, name) {
				return fmt.Errorf("%q zaten var / already exists", name)
			}
		}
		ip, err := nextFreeIP(c)
		if err != nil {
			return err
		}
		u = User{Name: name, TokenSHA256: tokenHash(tok), IP: ip.String()}
		c.Users = append(c.Users, u)
		return nil
	})
	if err != nil {
		return ClientConfig{}, err
	}
	return s.clientConfig(u, tok)
}

func (s *ConfigStore) ResetToken(name string) (ClientConfig, error) {
	tok := randToken()
	var u User
	err := s.update(func(c *ServerConfig) error {
		for i := range c.Users {
			if c.Users[i].Name == name {
				c.Users[i].TokenSHA256 = tokenHash(tok)
				u = c.Users[i]
				return nil
			}
		}
		return fmt.Errorf("%q bulunamadı / not found", name)
	})
	if err != nil {
		return ClientConfig{}, err
	}
	return s.clientConfig(u, tok)
}

func (s *ConfigStore) SetDisabled(name string, off bool) error {
	return s.update(func(c *ServerConfig) error {
		for i := range c.Users {
			if c.Users[i].Name == name {
				c.Users[i].Disabled = off
				return nil
			}
		}
		return fmt.Errorf("%q bulunamadı / not found", name)
	})
}

func (s *ConfigStore) DeleteUser(name string) error {
	return s.update(func(c *ServerConfig) error {
		for i := range c.Users {
			if c.Users[i].Name == name {
				c.Users = append(c.Users[:i], c.Users[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("%q bulunamadı / not found", name)
	})
}

func randToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func tokenHash(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

func certPin(der []byte) string {
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}

// genCert, 10 yıllık kendinden imzalı ECDSA P-256 sertifika üretir.
func genCert(sni, certPath, keyPath string) (string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(sni); ip != nil {
		tpl.DNSNames = nil
		tpl.IPAddresses = []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return "", err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return "", err
	}
	return certPin(der), nil
}

func readCertPin(certPath string) (string, error) {
	b, err := os.ReadFile(certPath)
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", errors.New("sertifika PEM okunamadı")
	}
	return certPin(blk.Bytes), nil
}

var yes = true

func (c *ServerConfig) magicDNS() bool { return c.MagicDNS == nil || *c.MagicDNS }

func cmdInit(dir, sni, listen, subnet, public string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	cfgPath := filepath.Join(dir, "server.json")
	if _, err := os.Stat(cfgPath); err == nil {
		return fmt.Errorf("%s zaten var; üzerine yazmıyorum", cfgPath)
	}
	if _, err := netip.ParsePrefix(subnet); err != nil {
		return fmt.Errorf("subnet geçersiz: %w", err)
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("-listen geçersiz: %w", err)
	}
	if public == "" {
		public = net.JoinHostPort(sni, port)
	}
	pin, err := genCert(sni, filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"))
	if err != nil {
		return err
	}
	c := ServerConfig{
		Listen: listen, PublicAddr: public, SNI: sni, Cert: "server.crt", Key: "server.key",
		Subnet: subnet, DNS: "1.1.1.1", MagicDNS: &yes, MTU: 1400, TunName: "gecit0", NAT: true,
		MeshUDP: ":" + port, AdminListen: "127.0.0.1:7778", Users: []User{},
	}
	if err := saveJSON(cfgPath, c, 0o600); err != nil {
		return err
	}
	fmt.Printf("✓ Sunucu yapılandırması / server config: %s\n  Sertifika parmak izi / cert pin: %s\n", cfgPath, pin)
	fmt.Printf("  Kullanıcı ekle / add user: gecit adduser -config %s -name telefon\n", cfgPath)
	return nil
}

func cmdAddUser(cfgPath, name string, showQR bool) error {
	st, err := openStore(cfgPath)
	if err != nil {
		return err
	}
	cc, err := st.AddUser(name)
	if err != nil {
		return err
	}
	out := filepath.Join(filepath.Dir(cfgPath), name+".json")
	if err := saveJSON(out, cc, 0o600); err != nil {
		return err
	}
	fmt.Printf("✓ %q eklendi / added.\n  İstemci dosyası / client file: %s\n", name, out)
	uri := clientURI(cc)
	fmt.Printf("  Bağlantı adresi / connection link:\n  %s\n", uri)
	if q, err := EncodeQR(uri, qrM); err == nil && showQR {
		fmt.Println("\n  Geçit uygulamasında \"QR okut\" ile tarayın / scan with \"Scan QR\" in the Geçit app:")
		fmt.Print(q.Terminal())
	}
	fmt.Println("  Sunucu çalışıyorsa / if the server is running: systemctl reload gecit")
	return nil
}

func nextFreeIP(c *ServerConfig) (netip.Addr, error) {
	pfx := netip.MustParsePrefix(c.Subnet).Masked()
	used := map[netip.Addr]bool{}
	for _, u := range c.Users {
		if a, err := netip.ParseAddr(u.IP); err == nil {
			used[a] = true
		}
	}
	gw := pfx.Addr().Next() // .1 sunucuya ait
	for a := gw.Next(); pfx.Contains(a); a = a.Next() {
		if !pfx.Contains(a.Next()) { // yayın adresi
			break
		}
		if !used[a] {
			return a, nil
		}
	}
	return netip.Addr{}, errors.New("alt ağda boş IP kalmadı")
}

func clientURI(c ClientConfig) string {
	q := url.Values{}
	q.Set("sni", c.SNI)
	if c.PinSHA256 != "" {
		q.Set("pin", c.PinSHA256)
	}
	if c.Mesh {
		q.Set("mesh", "1")
	}
	u := url.URL{Scheme: "gecit", User: url.User(c.Token), Host: c.Server, RawQuery: q.Encode(), Fragment: c.Name}
	return u.String()
}

func parseClientURI(s string) (*ClientConfig, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "gecit" || u.User == nil {
		return nil, errors.New("geçersiz gecit:// adresi")
	}
	q := u.Query()
	if h, p, err := net.SplitHostPort(u.Host); err != nil || h == "" || p == "" {
		return nil, errors.New("geçersiz gecit:// adresi (sunucu eksik)")
	}
	if pin := q.Get("pin"); pin != "" {
		if b, err := hex.DecodeString(pin); err != nil || len(b) != 32 {
			return nil, errors.New("geçersiz gecit:// adresi (pin)")
		}
	} else if sni := q.Get("sni"); sni == "" || net.ParseIP(sni) != nil {
		// Pin yoksa sertifika CA ile doğrulanır: bunun için bir alan adı gerekir.
		return nil, errors.New("geçersiz gecit:// adresi (pin veya alan adı eksik)")
	}
	return &ClientConfig{
		Name: u.Fragment, Server: u.Host, SNI: u.Query().Get("sni"),
		PinSHA256: u.Query().Get("pin"), Token: u.User.Username(),
		FullTunnel: q.Get("full") != "0", Mesh: q.Get("mesh") == "1", SetDNS: true, BlockIPv6: true, TunName: "gecit0",
	}, nil
}

// SetACL: erişim kurallarını kaydeder (nil = kapalı, her şey serbest).
func (s *ConfigStore) SetACL(a *ACLConfig) error {
	return s.update(func(c *ServerConfig) error {
		if err := validateACL(a, c.Users); err != nil {
			return err
		}
		c.ACL = a
		return nil
	})
}
