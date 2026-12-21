package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// appDir, istemci profillerinin ve ayarlarının tutulduğu klasör.
func appDir() string {
	if d := os.Getenv("GECIT_HOME"); d != "" {
		return d
	}
	d, err := os.UserConfigDir()
	if err != nil {
		d = "."
	}
	return filepath.Join(d, "Gecit")
}

type ProfileStore struct {
	dir string
	mu  sync.Mutex
}

type ProfileInfo struct {
	Name       string   `json:"name"`
	Server     string   `json:"server"`
	FullTunnel bool     `json:"full_tunnel"`
	Mesh       bool     `json:"mesh"`
	SetDNS     bool     `json:"set_dns"`
	BlockIPv6  bool     `json:"block_ipv6"`
	OfferExit  bool     `json:"offer_exit"`
	ExitNode   string   `json:"exit_node"`
	UDP        bool     `json:"udp"`
	ShareLAN   []string `json:"share_lan"`
}

func newProfileStore(dir string) (*ProfileStore, error) {
	if err := os.MkdirAll(filepath.Join(dir, "profiles"), 0o700); err != nil {
		return nil, err
	}
	return &ProfileStore{dir: dir}, nil
}

func (s *ProfileStore) path(name string) (string, error) {
	if !validName.MatchString(name) {
		return "", errors.New("geçersiz profil adı / invalid profile name")
	}
	return filepath.Join(s.dir, "profiles", name+".json"), nil
}

func (s *ProfileStore) List() []ProfileInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []ProfileInfo{}
	files, _ := filepath.Glob(filepath.Join(s.dir, "profiles", "*.json"))
	for _, f := range files {
		var c ClientConfig
		if loadJSON(f, &c) != nil {
			continue
		}
		name := strings.TrimSuffix(filepath.Base(f), ".json")
		out = append(out, ProfileInfo{name, c.Server, c.FullTunnel, c.Mesh, c.SetDNS, c.BlockIPv6, c.OfferExit, c.ExitNode, !c.NoUDP, c.ShareLAN})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *ProfileStore) Get(name string) (ClientConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.path(name)
	if err != nil {
		return ClientConfig{}, err
	}
	var c ClientConfig
	if err := loadJSON(p, &c); err != nil {
		return c, fmt.Errorf("profil %q okunamadı: %w", name, err)
	}
	return c, nil
}

func (s *ProfileStore) Save(name string, c ClientConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.path(name)
	if err != nil {
		return err
	}
	return saveJSON(p, c, 0o600)
}

func (s *ProfileStore) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.path(name)
	if err != nil {
		return err
	}
	return os.Remove(p)
}

// Import, gecit:// adresinden profil oluşturur ve adını döndürür.
func (s *ProfileStore) Import(uri, name string) (string, error) {
	c, err := parseClientURI(strings.TrimSpace(uri))
	if err != nil {
		return "", err
	}
	if name == "" {
		name = c.Name
	}
	if name == "" {
		name, _, _ = net.SplitHostPort(c.Server)
	}
	name = sanitizeName(name)
	if p, _ := s.path(name); p != "" {
		if _, err := os.Stat(p); err == nil {
			for i := 2; ; i++ {
				n := fmt.Sprintf("%s-%d", name, i)
				if pp, _ := s.path(n); pp != "" {
					if _, err := os.Stat(pp); err != nil {
						name = n
						break
					}
				}
			}
		}
	}
	return name, s.Save(name, *c)
}

func sanitizeName(n string) string {
	var b strings.Builder
	for _, r := range n {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	s := strings.Trim(b.String(), "-.")
	if s == "" {
		s = "profil"
	}
	if len(s) > 28 {
		s = s[:28]
	}
	return s
}

// settings: arayüz tercihleri (son profil, otomatik bağlanma).
type appSettings struct {
	LastProfile string `json:"last_profile"`
	AutoConnect bool   `json:"auto_connect"`
	Autostart   bool   `json:"autostart"`
}

func loadSettings(dir string) appSettings {
	var s appSettings
	loadJSON(filepath.Join(dir, "settings.json"), &s)
	return s
}

func saveSettings(dir string, s appSettings) error {
	return saveJSON(filepath.Join(dir, "settings.json"), s, 0o600)
}
