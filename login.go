package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// defaultServer: merkezi hizmetin adresi (derlemede -X main.defaultServer=... ile gömülür).
// Doluysa uygulama sunucu adresi sormaz; kullanıcı yalnızca e-posta ve parola yazar.
var defaultServer = ""

// Hesapla giriş (istemci): sunucudan kod alınır, kullanıcı tarayıcıda onaylar,
// uygulama bağlantı adresini alıp profil olarak kaydeder.
//
// Sunucu adresi: "vpn.ornek.com", "vpn.ornek.com:8443" ya da kendinden imzalı sertifikalı
// sunucular için parmak iziyle "vpn.ornek.com#<pin>" (kurulumun sonunda yazılır).

type loginTarget struct {
	addr string // host:port
	sni  string
	pin  string
}

func parseLoginTarget(s string) (loginTarget, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "gecit-login://")
	var t loginTarget
	if i := strings.IndexByte(s, '#'); i >= 0 {
		t.pin = strings.ToLower(strings.TrimSpace(s[i+1:]))
		s = s[:i]
		if b, err := hex.DecodeString(t.pin); err != nil || len(b) != 32 {
			return t, errors.New("parmak izi 64 onaltılık karakter olmalı / fingerprint must be 64 hex characters")
		}
	}
	s = strings.TrimRight(s, "/")
	if s == "" {
		return t, errors.New("sunucu adresi gerekli / server address required")
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = s, "443"
	}
	if host == "" || strings.ContainsAny(host, "/?@ ") {
		return t, errors.New("geçersiz sunucu adresi / invalid server address")
	}
	if t.pin == "" && net.ParseIP(host) != nil {
		return t, errors.New("IP adresiyle girişte parmak izi gerekli: adres#parmakizi / an IP needs a fingerprint: address#fingerprint")
	}
	t.addr, t.sni = net.JoinHostPort(host, port), host
	return t, nil
}

func (t loginTarget) client() *http.Client {
	tc := tlsConfig(&ClientConfig{SNI: t.sni, PinSHA256: t.pin})
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		TLSClientConfig: tc, ForceAttemptHTTP2: false, Proxy: nil,
		DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
	}}
}

func (t loginTarget) post(ctx context.Context, hc *http.Client, path string, body, out any) (int, error) {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+t.addr+path, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gecit", "1")
	resp, err := hc.Do(req)
	if err != nil {
		if errors.Is(err, errPinMismatch) || strings.Contains(err.Error(), "SERTİFİKA") {
			return 0, errPinMismatch
		}
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		return resp.StatusCode, errors.New("bu sunucuda hesaplar açık değil / accounts are not enabled on this server")
	}
	var e struct {
		Error string `json:"error"`
	}
	if resp.StatusCode >= 400 {
		json.NewDecoder(resp.Body).Decode(&e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return resp.StatusCode, errors.New(e.Error)
	}
	return resp.StatusCode, json.NewDecoder(resp.Body).Decode(out)
}

type loginCode struct {
	DeviceCode string `json:"device_code"`
	UserCode   string `json:"user_code"`
	URL        string `json:"verification_uri_complete"`
	Interval   int    `json:"interval"`
	ExpiresIn  int    `json:"expires_in"`
}

// deviceLogin: kodu alır, onCode ile gösterir, onaylanana dek bekler; gecit:// adresini döner.
func deviceLogin(ctx context.Context, server, name string, onCode func(loginCode)) (string, error) {
	t, err := parseLoginTarget(server)
	if err != nil {
		return "", err
	}
	hc := t.client()
	var lc loginCode
	if _, err := t.post(ctx, hc, "/api/v1/device/code", map[string]string{"name": name}, &lc); err != nil {
		return "", err
	}
	if lc.DeviceCode == "" || lc.UserCode == "" {
		return "", errors.New("sunucudan geçersiz yanıt / invalid server response")
	}
	// Bağlantı adresi tarayıcıda da aynı sunucuyu göstersin (vekil arkasında Host farklı olabilir).
	lc.URL = "https://" + strings.TrimSuffix(t.addr, ":443") + "/giris?kod=" + lc.UserCode
	onCode(lc)
	iv := time.Duration(max(lc.Interval, 1)) * time.Second
	deadline := time.Now().Add(time.Duration(max(lc.ExpiresIn, 60)) * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(iv):
		}
		var out struct {
			URI string `json:"uri"`
		}
		code, err := t.post(ctx, hc, "/api/v1/device/token", map[string]string{"device_code": lc.DeviceCode}, &out)
		switch {
		case code == http.StatusOK && out.URI != "":
			if t.pin != "" {
				// Kendinden imzalı sunucu: verilen adres aynı parmak izini taşımalı.
				if cc, err := parseClientURI(out.URI); err != nil || !strings.EqualFold(cc.PinSHA256, t.pin) {
					return "", errPinMismatch
				}
			}
			return out.URI, nil
		case code == http.StatusAccepted:
		case code == http.StatusGone:
			return "", err
		case err != nil && code == 0:
			// ağ hatası: tekrar dene
		case err != nil:
			return "", err
		}
	}
	return "", errors.New("kodun süresi doldu / the code expired")
}

func deviceHostname() string {
	h, _ := os.Hostname()
	if i := strings.IndexByte(h, '.'); i > 0 {
		h = h[:i]
	}
	if h == "" {
		h = "bilgisayar"
	}
	return h
}

// cmdLogin: komut satırından hesapla giriş.
func cmdLogin(server, name string) error {
	if name == "" {
		name = deviceHostname()
	}
	uri, err := deviceLogin(context.Background(), server, name, func(c loginCode) {
		fmt.Printf("\nTarayıcıda açın ve onaylayın / open in a browser and approve:\n\n  %s\n\n  Kod / code: %s\n\n", c.URL, c.UserCode)
		openBrowser(c.URL)
		fmt.Println("Onay bekleniyor / waiting for approval…")
	})
	if err != nil {
		return err
	}
	ps, err := newProfileStore(appDir())
	if err != nil {
		return err
	}
	pname, err := ps.Import(uri, "")
	if err != nil {
		return err
	}
	fmt.Printf("✓ Giriş yapıldı / signed in. Profil / profile: %s\n  Bağlanmak için / to connect: gecit connect -profile %s\n", pname, pname)
	return nil
}

// uiLogin: masaüstü arayüzündeki giriş akışının durumu.
type uiLogin struct {
	mu      sync.Mutex
	cancel  context.CancelFunc
	State   string `json:"state"` // idle | waiting | done | error
	Code    string `json:"code,omitempty"`
	URL     string `json:"url,omitempty"`
	Profile string `json:"profile,omitempty"`
	Error   string `json:"error,omitempty"`
}

func (l *uiLogin) snapshot() uiLogin {
	l.mu.Lock()
	defer l.mu.Unlock()
	return uiLogin{State: l.State, Code: l.Code, URL: l.URL, Profile: l.Profile, Error: l.Error}
}

// start: girişi arka planda başlatır; kod gelene kadar (en çok 20 sn) bekler.
func (l *uiLogin) start(server string, ps *ProfileStore, onDone func(profile string)) uiLogin {
	l.mu.Lock()
	if l.cancel != nil {
		l.cancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	l.cancel = cancel
	l.State, l.Code, l.URL, l.Profile, l.Error = "starting", "", "", "", ""
	l.mu.Unlock()
	got := make(chan struct{})
	var once sync.Once
	go func() {
		uri, err := deviceLogin(ctx, server, deviceHostname(), func(c loginCode) {
			l.mu.Lock()
			l.State, l.Code, l.URL = "waiting", c.UserCode, c.URL
			l.mu.Unlock()
			openBrowser(c.URL)
			once.Do(func() { close(got) })
		})
		var name string
		if err == nil {
			name, err = ps.Import(uri, "")
		}
		l.mu.Lock()
		if ctx.Err() == context.Canceled && err != nil {
			l.mu.Unlock()
			once.Do(func() { close(got) })
			return // kullanıcı vazgeçti ya da yeni giriş başladı
		}
		if err != nil {
			l.State, l.Error = "error", err.Error()
		} else {
			l.State, l.Profile = "done", name
		}
		l.mu.Unlock()
		once.Do(func() { close(got) })
		if err == nil && onDone != nil {
			onDone(name)
		}
	}()
	select {
	case <-got:
	case <-time.After(20 * time.Second):
	}
	return l.snapshot()
}

func (l *uiLogin) stop() {
	l.mu.Lock()
	if l.cancel != nil {
		l.cancel()
		l.cancel = nil
	}
	l.State = "idle"
	l.mu.Unlock()
}

// appLogin: e-posta + parola (ya da yeni hesap) ile doğrudan giriş; gecit:// adresini döner.
// installID aynı kaldıkça sunucu yeni cihaz açmaz (tekrar giriş aynı cihazı kullanır).
func appLogin(ctx context.Context, server, email, pass string, signup bool, device, installID string) (string, error) {
	t, err := parseLoginTarget(server)
	if err != nil {
		return "", err
	}
	var out struct {
		URI string `json:"uri"`
	}
	if _, err := t.post(ctx, t.client(), "/api/v1/app/login", map[string]any{
		"email": email, "password": pass, "signup": signup, "device": device, "install_id": installID,
	}, &out); err != nil {
		return "", err
	}
	cc, err := parseClientURI(out.URI)
	if err != nil {
		return "", errors.New("sunucudan geçersiz yanıt / invalid server response")
	}
	if t.pin != "" && !strings.EqualFold(cc.PinSHA256, t.pin) {
		return "", errPinMismatch
	}
	return out.URI, nil
}

// installID: bu bilgisayardaki kurulumun kalıcı kimliği.
func installID(dir string) string {
	p := filepath.Join(dir, "install-id")
	if b, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(b))) >= 16 {
		return strings.TrimSpace(string(b))
	}
	id := randHex(16)
	os.WriteFile(p, []byte(id), 0o600)
	return id
}
