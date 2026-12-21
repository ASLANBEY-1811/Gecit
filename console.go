package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Hesap konsolu: TLS dinleyicisindeki tünel/mesh dışı istekler (hesaplar açıksa) buraya gelir.
// Cihaz girişi RFC 8628 (cihaz yetkilendirme) gibi çalışır: uygulama kod ister, kullanıcı
// tarayıcıda giriş yapıp onaylar, uygulama bağlantı adresini alır.

//go:embed web/console.html
var consoleHTML []byte

//go:embed web/mark.svg
var consoleMark []byte

const (
	flowTTL        = 10 * time.Minute
	flowInterval   = 2 // saniye
	maxFlows       = 10_000
	sessionCookie  = "gecit_oturum"
	userCodeLetter = "BCDFGHJKLMNPQRSTVWXZ" // sesli harf yok: kelime oluşmaz
)

type deviceFlow struct {
	userCode string
	name     string
	exp      time.Time
	uri      string // onaylanınca dolar
	denied   bool
	busy     bool // onay sürüyor (iki kez onaylanıp iki cihaz eklenmesin)
	ip       netip.Addr
}

type console struct {
	srv     *Server
	ln      *chanListener
	hs      *http.Server
	mu      sync.Mutex
	flows   map[string]*deviceFlow // sha256(device_code) -> akış
	byUser  map[string]string      // kullanıcı kodu -> sha256(device_code)
	limit   rateLimiter
	hashing chan struct{} // eşzamanlı PBKDF2 sınırı (CPU DoS'a karşı)
}

func newConsole(s *Server) *console {
	c := &console{srv: s, ln: &chanListener{ch: make(chan net.Conn, 64), done: make(chan struct{})},
		flows: map[string]*deviceFlow{}, byUser: map[string]string{}, hashing: make(chan struct{}, 4)}
	c.limit.buckets = map[netip.Addr]*bucket{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", c.page)
	mux.HandleFunc("GET /giris", c.page)
	mux.HandleFunc("GET /login", c.page)
	mux.HandleFunc("GET /c/mark.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(consoleMark)
	})
	mux.HandleFunc("GET /api/v1/me", c.auth(c.me))
	mux.HandleFunc("POST /api/v1/signup", c.signup)
	mux.HandleFunc("POST /api/v1/login", c.login)
	mux.HandleFunc("POST /api/v1/logout", c.logout)
	mux.HandleFunc("POST /api/v1/password", c.auth(c.password))
	mux.HandleFunc("POST /api/v1/account/delete", c.auth(c.deleteAccount))
	mux.HandleFunc("POST /api/v1/devices/add", c.auth(c.addDevice))
	mux.HandleFunc("POST /api/v1/devices/delete", c.auth(c.deleteDevice))
	mux.HandleFunc("POST /api/v1/devices/disable", c.auth(c.disableDevice))
	mux.HandleFunc("POST /api/v1/app/login", c.appLogin)
	mux.HandleFunc("POST /api/v1/device/code", c.deviceCode)
	mux.HandleFunc("POST /api/v1/device/token", c.deviceToken)
	mux.HandleFunc("POST /api/v1/device/info", c.auth(c.deviceInfo))
	mux.HandleFunc("POST /api/v1/device/approve", c.auth(c.deviceApprove))
	c.hs = &http.Server{
		Handler:           c.secure(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go c.hs.Serve(c.ln)
	go c.gc()
	return c
}

func (c *console) enabled() bool {
	a := c.srv.store.Get().Accounts
	return a != nil && a.Enabled
}

// serve: zaten okunmuş ilk isteği geri oynatarak bağlantıyı HTTP sunucusuna devreder.
// true: bağlantı devredildi (çağıran kapatmamalı).
func (c *console) serve(conn net.Conn, br *bufio.Reader, req *http.Request) bool {
	if req.ContentLength > 64<<10 || len(req.TransferEncoding) > 0 {
		io.WriteString(conn, "HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return false
	}
	var buf bytes.Buffer
	if err := req.Write(&buf); err != nil {
		return false
	}
	conn.SetDeadline(time.Time{})
	rc := &replayConn{Conn: conn, r: io.MultiReader(&buf, br)}
	select {
	case c.ln.ch <- rc:
		return true
	case <-time.After(5 * time.Second):
		return false
	}
}

type replayConn struct {
	net.Conn
	r io.Reader
}

func (r *replayConn) Read(p []byte) (int, error) { return r.r.Read(p) }

type chanListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *chanListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *chanListener) Addr() net.Addr { return &net.TCPAddr{} }

// ---- güvenlik ----

func (c *console) secure(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Server", "gecit")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if c.srv.store.Get().CACert {
			hd.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if !c.enabled() {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodPost {
			// CSRF: başka sitelerden gelen formlar bu başlığı ekleyemez (CORS ön uçuşu gerekir).
			if r.Header.Get("X-Gecit") != "1" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		}
		h.ServeHTTP(w, r)
	})
}

type bucket struct {
	tokens float64
	last   time.Time
}

// rateLimiter: IP başına belirteç kovası (dakikada 20, en çok 20 birikir).
type rateLimiter struct {
	mu      sync.Mutex
	buckets map[netip.Addr]*bucket
}

func (l *rateLimiter) allow(ip netip.Addr, cost float64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b := l.buckets[ip]
	if b == nil {
		if len(l.buckets) > 100_000 {
			return false
		}
		b = &bucket{tokens: 20, last: now}
		l.buckets[ip] = b
	}
	b.tokens = min(20, b.tokens+now.Sub(b.last).Minutes()*20)
	b.last = now
	if b.tokens < cost {
		return false
	}
	b.tokens -= cost
	return true
}

func remoteIP(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func (c *console) gc() {
	t := time.NewTicker(time.Minute)
	for range t.C {
		now := time.Now()
		c.mu.Lock()
		for k, f := range c.flows {
			if now.After(f.exp) {
				delete(c.byUser, f.userCode)
				delete(c.flows, k)
			}
		}
		c.mu.Unlock()
		c.limit.mu.Lock()
		for ip, b := range c.limit.buckets {
			if now.Sub(b.last) > 10*time.Minute {
				delete(c.limit.buckets, ip)
			}
		}
		c.limit.mu.Unlock()
	}
}

// ---- yardımcılar ----

func cErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func readJSON(r *http.Request, v any) error {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		return errors.New("geçersiz istek / bad request")
	}
	return nil
}

// hash: PBKDF2 işlemini eşzamanlılık sınırıyla çalıştırır.
func (c *console) hash(f func()) {
	c.hashing <- struct{}{}
	defer func() { <-c.hashing }()
	f()
}

func (c *console) auth(h func(http.ResponseWriter, *http.Request, Account)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie(sessionCookie)
		if err == nil {
			if id, ok := parseSession(c.srv.store.Get().Accounts.Secret, ck.Value); ok {
				if a, ok := c.srv.store.AccountByID(id); ok {
					h(w, r, a)
					return
				}
			}
		}
		cErr(w, http.StatusUnauthorized, errors.New("giriş gerekli / sign-in required"))
	}
}

func (c *console) setSession(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: makeSession(c.srv.store.Get().Accounts.Secret, id),
		Path: "/", MaxAge: int(sessionTTL.Seconds()), HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

// ---- sayfa ----

func (c *console) page(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Write(consoleHTML)
}

// ---- hesap ----

type credReq struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (c *console) signup(w http.ResponseWriter, r *http.Request) {
	if !c.limit.allow(remoteIP(r), 5) {
		cErr(w, http.StatusTooManyRequests, errors.New("çok fazla deneme, biraz bekleyin / too many attempts"))
		return
	}
	var q credReq
	if err := readJSON(r, &q); err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	var a Account
	var err error
	c.hash(func() { a, err = c.srv.store.CreateAccount(q.Email, q.Password) })
	if err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	c.srv.logf("hesap açıldı / account created: %s", a.Email)
	c.setSession(w, a.ID)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (c *console) login(w http.ResponseWriter, r *http.Request) {
	if !c.limit.allow(remoteIP(r), 2) {
		cErr(w, http.StatusTooManyRequests, errors.New("çok fazla deneme, biraz bekleyin / too many attempts"))
		return
	}
	var q credReq
	if err := readJSON(r, &q); err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	var a Account
	var err error
	c.hash(func() { a, err = c.srv.store.Authenticate(q.Email, q.Password) })
	if err != nil {
		cErr(w, http.StatusUnauthorized, err)
		return
	}
	c.setSession(w, a.ID)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (c *console) logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (c *console) password(w http.ResponseWriter, r *http.Request, a Account) {
	var q struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	if err := readJSON(r, &q); err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	if !c.limit.allow(remoteIP(r), 2) {
		cErr(w, http.StatusTooManyRequests, errors.New("çok fazla deneme / too many attempts"))
		return
	}
	var err error
	c.hash(func() {
		if _, err = c.srv.store.Authenticate(a.Email, q.Old); err == nil {
			err = c.srv.store.SetPassword(a.ID, q.New)
		}
	})
	if err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (c *console) deleteAccount(w http.ResponseWriter, r *http.Request, a Account) {
	var q struct {
		Password string `json:"password"`
	}
	if err := readJSON(r, &q); err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	var err error
	c.hash(func() { _, err = c.srv.store.Authenticate(a.Email, q.Password) })
	if err == nil {
		err = c.srv.store.DeleteAccount(a.ID)
	}
	if err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	c.srv.logf("hesap silindi / account deleted: %s", a.Email)
	c.logout(w, r)
}

type deviceRow struct {
	Name     string `json:"name"`
	IP       string `json:"ip"`
	Online   bool   `json:"online"`
	UDP      bool   `json:"udp"`
	Disabled bool   `json:"disabled"`
	Since    int64  `json:"since,omitempty"`
}

func (c *console) me(w http.ResponseWriter, r *http.Request, a Account) {
	online := map[string]SessionInfo{}
	for _, s := range c.srv.Sessions() {
		online[s.User] = s
	}
	devs := []deviceRow{}
	for _, u := range c.srv.store.NetworkDevices(a.Network) {
		s, on := online[u.Name]
		d := deviceRow{Name: shortName(u.Name), IP: u.IP, Online: on, UDP: s.UDP, Disabled: u.Disabled}
		if on {
			d.Since = s.Since.Unix()
		}
		devs = append(devs, d)
	}
	netName := ""
	for _, n := range c.srv.store.Get().Networks {
		if n.ID == a.Network {
			netName = n.Name
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"email": a.Email, "network": netName, "devices": devs, "server": c.srv.store.Get().SNI})
}

type nameReq struct {
	Name     string `json:"name"`
	Disabled bool   `json:"disabled"`
}

func (c *console) addDevice(w http.ResponseWriter, r *http.Request, a Account) {
	var q nameReq
	if err := readJSON(r, &q); err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	cc, err := c.srv.store.AddDevice(a.Network, q.Name)
	if err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	uri := clientURI(cc)
	out := map[string]string{"name": cc.Name, "uri": uri}
	if qr, err := EncodeQR(uri, qrM); err == nil {
		out["qr"] = qr.SVG("#14213D", "#FFFFFF")
	}
	writeJSON(w, http.StatusOK, out)
}

func (c *console) deleteDevice(w http.ResponseWriter, r *http.Request, a Account) {
	var q nameReq
	if err := readJSON(r, &q); err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	if err := c.srv.store.DeleteDevice(a.Network, q.Name); err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (c *console) disableDevice(w http.ResponseWriter, r *http.Request, a Account) {
	var q nameReq
	if err := readJSON(r, &q); err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	if err := c.srv.store.SetDeviceDisabled(a.Network, q.Name, q.Disabled); err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- cihaz girişi (uygulamalar) ----

func newUserCode() string {
	b := make([]byte, 8)
	rand.Read(b)
	out := make([]byte, 0, 9)
	for i, x := range b {
		if i == 4 {
			out = append(out, '-')
		}
		out = append(out, userCodeLetter[int(x)%len(userCodeLetter)])
	}
	return string(out)
}

func normUserCode(s string) string {
	s = strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(s), "-", ""), " ", ""))
	if len(s) != 8 {
		return ""
	}
	return s[:4] + "-" + s[4:]
}

func deviceKey(deviceCode string) string {
	h := sha256.Sum256([]byte(deviceCode))
	return hex.EncodeToString(h[:])
}

func (c *console) baseURL(r *http.Request) string {
	host := r.Host
	if host == "" {
		host = c.srv.store.Get().PublicAddr
	}
	return "https://" + host
}

func (c *console) deviceCode(w http.ResponseWriter, r *http.Request) {
	ip := remoteIP(r)
	if !c.limit.allow(ip, 2) {
		cErr(w, http.StatusTooManyRequests, errors.New("çok fazla istek / too many requests"))
		return
	}
	var q nameReq
	readJSON(r, &q)
	dc := randToken()
	c.mu.Lock()
	if len(c.flows) >= maxFlows {
		c.mu.Unlock()
		cErr(w, http.StatusServiceUnavailable, errors.New("sunucu meşgul / busy"))
		return
	}
	uc := newUserCode()
	for c.byUser[uc] != "" {
		uc = newUserCode()
	}
	f := &deviceFlow{userCode: uc, name: cleanDeviceName(q.Name), exp: time.Now().Add(flowTTL), ip: ip}
	c.flows[deviceKey(dc)] = f
	c.byUser[uc] = deviceKey(dc)
	c.mu.Unlock()
	base := c.baseURL(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code": dc, "user_code": uc, "verification_uri": base + "/giris",
		"verification_uri_complete": base + "/giris?kod=" + uc, "interval": flowInterval, "expires_in": int(flowTTL.Seconds()),
	})
}

// deviceToken: uygulama kısa aralıklarla sorar. 202 = bekleniyor, 200 = bağlantı adresi, 410 = süre doldu/ret.
func (c *console) deviceToken(w http.ResponseWriter, r *http.Request) {
	var q struct {
		DeviceCode string `json:"device_code"`
	}
	if err := readJSON(r, &q); err != nil || q.DeviceCode == "" {
		cErr(w, http.StatusBadRequest, errors.New("device_code gerekli"))
		return
	}
	k := deviceKey(q.DeviceCode)
	c.mu.Lock()
	f := c.flows[k]
	switch {
	case f == nil || time.Now().After(f.exp):
		c.mu.Unlock()
		cErr(w, http.StatusGone, errors.New("kodun süresi doldu / code expired"))
	case f.denied:
		delete(c.flows, k)
		delete(c.byUser, f.userCode)
		c.mu.Unlock()
		cErr(w, http.StatusGone, errors.New("giriş reddedildi / sign-in denied"))
	case f.uri != "":
		uri := f.uri
		delete(c.flows, k) // bağlantı adresi yalnızca bir kez verilir
		delete(c.byUser, f.userCode)
		c.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{"uri": uri})
	default:
		c.mu.Unlock()
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
	}
}

func (c *console) lookupFlow(code string) (*deviceFlow, string) {
	uc := normUserCode(code)
	k := c.byUser[uc]
	f := c.flows[k]
	if f == nil || time.Now().After(f.exp) || f.uri != "" || f.denied || f.busy {
		return nil, ""
	}
	return f, k
}

func (c *console) deviceInfo(w http.ResponseWriter, r *http.Request, a Account) {
	var q struct {
		Code string `json:"code"`
	}
	readJSON(r, &q)
	if !c.limit.allow(remoteIP(r), 1) {
		cErr(w, http.StatusTooManyRequests, errors.New("çok fazla deneme / too many attempts"))
		return
	}
	c.mu.Lock()
	f, _ := c.lookupFlow(q.Code)
	var name string
	if f != nil {
		name = f.name
	}
	c.mu.Unlock()
	if f == nil {
		cErr(w, http.StatusNotFound, errors.New("kod geçersiz ya da süresi doldu / invalid or expired code"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"name": name})
}

func (c *console) deviceApprove(w http.ResponseWriter, r *http.Request, a Account) {
	var q struct {
		Code    string `json:"code"`
		Approve bool   `json:"approve"`
	}
	if err := readJSON(r, &q); err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	if !c.limit.allow(remoteIP(r), 1) {
		cErr(w, http.StatusTooManyRequests, errors.New("çok fazla deneme / too many attempts"))
		return
	}
	c.mu.Lock()
	f, _ := c.lookupFlow(q.Code)
	if f == nil {
		c.mu.Unlock()
		cErr(w, http.StatusNotFound, errors.New("kod geçersiz ya da süresi doldu / invalid or expired code"))
		return
	}
	if !q.Approve {
		f.denied = true
		c.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	name := f.name
	f.busy = true
	c.mu.Unlock()
	cc, err := c.srv.store.AddDevice(a.Network, name)
	c.mu.Lock()
	f.busy = false
	if err == nil {
		f.uri = clientURI(cc)
		f.exp = time.Now().Add(2 * time.Minute) // uygulamanın almasına süre
	}
	c.mu.Unlock()
	if err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	c.srv.logf("cihaz eklendi / device added: %s (%s)", cc.Name, a.Email)
	writeJSON(w, http.StatusOK, map[string]string{"name": cc.Name})
}

// appLogin: uygulamanın kendi giriş ekranı. E-posta + parola (ya da yeni hesap) ile doğrudan
// bu cihazı hesabın ağına ekler ve bağlantı adresini döner. Tarayıcı gerekmez.
func (c *console) appLogin(w http.ResponseWriter, r *http.Request) {
	if !c.limit.allow(remoteIP(r), 3) {
		cErr(w, http.StatusTooManyRequests, errors.New("çok fazla deneme, biraz bekleyin / too many attempts, wait a little"))
		return
	}
	var q struct {
		Email     string `json:"email"`
		Password  string `json:"password"`
		Signup    bool   `json:"signup"`
		Device    string `json:"device"`
		InstallID string `json:"install_id"`
	}
	if err := readJSON(r, &q); err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	var a Account
	var err error
	c.hash(func() {
		if q.Signup {
			a, err = c.srv.store.CreateAccount(q.Email, q.Password)
		} else {
			a, err = c.srv.store.Authenticate(q.Email, q.Password)
		}
	})
	if err != nil {
		code := http.StatusBadRequest
		if err == errBadLogin {
			code = http.StatusUnauthorized
		}
		cErr(w, code, err)
		return
	}
	cc, err := c.srv.store.AddDeviceInstall(a.Network, q.Device, q.InstallID)
	if err != nil {
		cErr(w, http.StatusBadRequest, err)
		return
	}
	if q.Signup {
		c.srv.logf("hesap açıldı / account created: %s", a.Email)
	}
	c.srv.logf("uygulamadan giriş / app sign-in: %s (%s)", cc.Name, a.Email)
	writeJSON(w, http.StatusOK, map[string]string{"uri": clientURI(cc), "email": a.Email, "device": cc.Name})
}
