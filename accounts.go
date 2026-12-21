package main

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Hesaplar: e-posta + parola (PBKDF2-SHA256, 600.000 tur), her hesaba bir yalıtılmış ağ.

const (
	passIter       = 600_000
	minPassLen     = 10
	defaultMaxDevs = 100
)

var (
	errBadLogin     = errors.New("e-posta veya parola yanlış / wrong email or password")
	errSignupClosed = errors.New("yeni hesap açma kapalı / sign-up is closed")
	errNoAccounts   = errors.New("hesaplar kapalı / accounts are disabled")
	deviceNameClean = regexp.MustCompile(`[^a-z0-9-]+`)
)

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func hashPassword(pass string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	k, _ := pbkdf2.Key(sha256.New, pass, salt, passIter, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", passIter, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(k))
}

func checkPassword(stored, pass string) bool {
	f := strings.Split(stored, "$")
	if len(f) != 4 || f[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(f[1])
	salt, err2 := base64.RawStdEncoding.DecodeString(f[2])
	want, err3 := base64.RawStdEncoding.DecodeString(f[3])
	if err != nil || err2 != nil || err3 != nil || iter < 1000 || iter > 10_000_000 {
		return false
	}
	k, err := pbkdf2.Key(sha256.New, pass, salt, iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(k, want) == 1
}

// dummyHash: bilinmeyen e-postada da aynı süre harcanır (hesap varlığı sızmasın).
var dummyHash = hashPassword(randHex(16))

func normEmail(e string) (string, error) {
	e = strings.ToLower(strings.TrimSpace(e))
	a, err := mail.ParseAddress(e)
	if err != nil || a.Address != e || len(e) > 254 || !strings.Contains(e[strings.IndexByte(e, '@'):], ".") {
		return "", errors.New("geçerli bir e-posta adresi girin / enter a valid email")
	}
	return e, nil
}

func validPassword(p string) error {
	if utf8.RuneCountInString(p) < minPassLen {
		return fmt.Errorf("parola en az %d karakter olmalı / password must be at least %d characters", minPassLen, minPassLen)
	}
	if len(p) > 256 {
		return errors.New("parola çok uzun / password too long")
	}
	return nil
}

// cleanDeviceName: cihazın bildirdiği adı MagicDNS'e uygun kısa ada çevirir.
func cleanDeviceName(n string) string {
	n = strings.ToLower(strings.TrimSpace(n))
	n = strings.NewReplacer("ç", "c", "ğ", "g", "ı", "i", "ö", "o", "ş", "s", "ü", "u", " ", "-", "_", "-", ".", "-").Replace(n)
	n = strings.Trim(deviceNameClean.ReplaceAllString(n, ""), "-")
	if len(n) > 24 {
		n = strings.TrimRight(n[:24], "-")
	}
	if n == "" || n == "sunucu" || n == "server" {
		n = "cihaz"
	}
	return n
}

// CreateAccount: yeni hesap + kendi ağı. İlk hesap her zaman açılabilir (sunucu sahibi).
func (s *ConfigStore) CreateAccount(email, pass string) (Account, error) {
	email, err := normEmail(email)
	if err != nil {
		return Account{}, err
	}
	if err := validPassword(pass); err != nil {
		return Account{}, err
	}
	h := hashPassword(pass) // kilit dışında (yavaş)
	var a Account
	err = s.update(func(c *ServerConfig) error {
		if c.Accounts == nil || !c.Accounts.Enabled {
			return errNoAccounts
		}
		if !c.Accounts.OpenSignup && len(c.Members) > 0 {
			return errSignupClosed
		}
		for _, m := range c.Members {
			if m.Email == email {
				return errors.New("bu e-posta ile hesap zaten var / an account with this email exists")
			}
		}
		now := time.Now().Unix()
		a = Account{ID: randHex(8), Email: email, PassHash: h, Network: randHex(4), Created: now}
		name := strings.SplitN(email, "@", 2)[0]
		c.Networks = append(c.Networks, Network{ID: a.Network, Name: name, Owner: a.ID, Created: now})
		c.Members = append(c.Members, a)
		return nil
	})
	return a, err
}

func (s *ConfigStore) Authenticate(email, pass string) (Account, error) {
	email, _ = normEmail(email)
	var acct *Account
	c := s.Get()
	for i := range c.Members {
		if c.Members[i].Email == email {
			acct = &c.Members[i]
		}
	}
	if acct == nil {
		checkPassword(dummyHash, pass)
		return Account{}, errBadLogin
	}
	if !checkPassword(acct.PassHash, pass) {
		return Account{}, errBadLogin
	}
	return *acct, nil
}

func (s *ConfigStore) AccountByID(id string) (Account, bool) {
	for _, m := range s.Get().Members {
		if m.ID == id {
			return m, true
		}
	}
	return Account{}, false
}

func (s *ConfigStore) SetPassword(id, pass string) error {
	if err := validPassword(pass); err != nil {
		return err
	}
	h := hashPassword(pass)
	return s.update(func(c *ServerConfig) error {
		for i := range c.Members {
			if c.Members[i].ID == id {
				c.Members[i].PassHash = h
				return nil
			}
		}
		return errors.New("hesap yok / no account")
	})
}

// DeleteAccount: hesabı, ağını ve tüm cihazlarını siler.
func (s *ConfigStore) DeleteAccount(id string) error {
	return s.update(func(c *ServerConfig) error {
		net := ""
		for i := range c.Members {
			if c.Members[i].ID == id {
				net = c.Members[i].Network
				c.Members = append(c.Members[:i], c.Members[i+1:]...)
				break
			}
		}
		if net == "" {
			return errors.New("hesap yok / no account")
		}
		users := c.Users[:0]
		for _, u := range c.Users {
			if u.Network != net {
				users = append(users, u)
			}
		}
		c.Users = users
		nets := c.Networks[:0]
		for _, n := range c.Networks {
			if n.ID != net {
				nets = append(nets, n)
			}
		}
		c.Networks = nets
		return nil
	})
}

// AddDevice: hesabın ağına cihaz ekler; ad ağ içinde benzersiz yapılır (telefon, telefon-2…).
func (s *ConfigStore) AddDevice(network, name string) (ClientConfig, error) {
	return s.AddDeviceInstall(network, name, "")
}

// AddDeviceInstall: installID verilirse ve bu ağda o kurulumun cihazı varsa yeni cihaz açmaz;
// belirtecini yeniler ve aynı adla/IP ile döner (uygulamadan tekrar giriş).
func (s *ConfigStore) AddDeviceInstall(network, name, installID string) (ClientConfig, error) {
	if len(installID) > 64 {
		installID = installID[:64]
	}
	if network == "" {
		return ClientConfig{}, errors.New("ağ yok / no network")
	}
	base := cleanDeviceName(name)
	tok := randToken()
	var u User
	err := s.update(func(c *ServerConfig) error {
		if c.PublicAddr == "" {
			return errors.New("public_addr ayarlanmamış / public_addr not set")
		}
		max := defaultMaxDevs
		if c.Accounts != nil && c.Accounts.MaxDevices > 0 {
			max = c.Accounts.MaxDevices
		}
		if installID != "" {
			for i := range c.Users {
				if c.Users[i].Network == network && c.Users[i].InstallID == installID {
					c.Users[i].TokenSHA256 = tokenHash(tok)
					c.Users[i].Disabled = false
					u = c.Users[i]
					return nil
				}
			}
		}
		taken := map[string]bool{}
		count := 0
		for _, x := range c.Users {
			if x.Network == network {
				taken[shortName(x.Name)] = true
				count++
			}
		}
		if count >= max {
			return fmt.Errorf("cihaz sınırına ulaşıldı (%d) / device limit reached", max)
		}
		short := base
		for i := 2; taken[short]; i++ {
			short = fmt.Sprintf("%s-%d", base, i)
		}
		ip, err := nextFreeIP(c)
		if err != nil {
			return err
		}
		u = User{Name: short + "@" + network, TokenSHA256: tokenHash(tok), IP: ip.String(), Network: network, InstallID: installID}
		c.Users = append(c.Users, u)
		return nil
	})
	if err != nil {
		return ClientConfig{}, err
	}
	return s.clientConfig(u, tok)
}

func (s *ConfigStore) NetworkDevices(network string) []User {
	var out []User
	for _, u := range s.Get().Users {
		if u.Network == network && network != "" {
			out = append(out, u)
		}
	}
	return out
}

// deviceOp: hesabın ağındaki bir cihaz üzerinde işlem (başka ağın cihazına dokunulamaz).
func (s *ConfigStore) deviceOp(network, short string, del, disable bool) error {
	return s.update(func(c *ServerConfig) error {
		for i := range c.Users {
			u := &c.Users[i]
			if u.Network == network && network != "" && shortName(u.Name) == short {
				if del {
					c.Users = append(c.Users[:i], c.Users[i+1:]...)
				} else {
					u.Disabled = disable
				}
				return nil
			}
		}
		return fmt.Errorf("%q bulunamadı / not found", short)
	})
}

func (s *ConfigStore) DeleteDevice(network, short string) error {
	return s.deviceOp(network, short, true, false)
}

func (s *ConfigStore) SetDeviceDisabled(network, short string, off bool) error {
	return s.deviceOp(network, short, false, off)
}

// ---- oturum çerezleri: hesapID.sonKullanma.HMAC (sunucu yeniden başlasa da geçerli) ----

const sessionTTL = 30 * 24 * time.Hour

func sessionSign(secret, id string, exp int64) string {
	m := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(m, "%s.%d", id, exp)
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func makeSession(secret, id string) string {
	exp := time.Now().Add(sessionTTL).Unix()
	return fmt.Sprintf("%s.%d.%s", id, exp, sessionSign(secret, id, exp))
}

func parseSession(secret, v string) (string, bool) {
	f := strings.Split(v, ".")
	if len(f) != 3 || secret == "" {
		return "", false
	}
	exp, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", false
	}
	if !hmac.Equal([]byte(f[2]), []byte(sessionSign(secret, f[0], exp))) {
		return "", false
	}
	return f[0], true
}
