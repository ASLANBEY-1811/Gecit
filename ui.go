package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web
var webFS embed.FS

// uiServer: yerel web arayüzü. Yalnızca anahtar çerezi olan tarayıcı erişebilir;
// özel başlık zorunluluğu CSRF'i, Host kontrolü DNS rebinding'i engeller.
type uiServer struct {
	mode     string // client | server
	key      string
	ln       net.Listener
	loopback bool

	eng      *Engine
	quit     chan struct{}
	quitOnce sync.Once
	profiles *ProfileStore
	dir      string
	srv      *Server
	login    uiLogin
}

func loadOrCreateKey(path string) (string, error) {
	if b, err := os.ReadFile(path); err == nil {
		if k := strings.TrimSpace(string(b)); len(k) == 32 {
			return k, nil
		}
	}
	b := make([]byte, 16)
	rand.Read(b)
	k := hex.EncodeToString(b)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	return k, os.WriteFile(path, []byte(k+"\n"), 0o600)
}

func newUIServer(addr, keyFile, mode string) (*uiServer, error) {
	key, err := loadOrCreateKey(keyFile)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	host, _, _ := net.SplitHostPort(ln.Addr().String())
	ip := net.ParseIP(host)
	u := &uiServer{mode: mode, key: key, ln: ln, loopback: ip != nil && ip.IsLoopback()}
	if !u.loopback {
		log.Printf("UYARI / WARNING: panel %s adresinde şifresiz HTTP ile açık; SSH tüneli önerilir", addr)
	}
	return u, nil
}

func (u *uiServer) URL() string {
	_, port, _ := net.SplitHostPort(u.ln.Addr().String())
	host := "127.0.0.1"
	if !u.loopback {
		h, _, _ := net.SplitHostPort(u.ln.Addr().String())
		host = h
	}
	return fmt.Sprintf("http://%s/?key=%s", net.JoinHostPort(host, port), u.key)
}

func (u *uiServer) validKey(k string) bool {
	return len(k) == len(u.key) && subtle.ConstantTimeCompare([]byte(k), []byte(u.key)) == 1
}

func (u *uiServer) authed(r *http.Request) bool {
	c, err := r.Cookie("gecit_ui")
	return err == nil && u.validKey(c.Value)
}

func (u *uiServer) hostOK(r *http.Request) bool {
	if !u.loopback {
		return true
	}
	h := r.Host
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func (u *uiServer) serve() {
	static, _ := fs.Sub(webFS, "web")
	files := http.FileServer(http.FS(static))
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !u.hostOK(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if k := r.URL.Query().Get("key"); k != "" {
			if u.validKey(k) {
				http.SetCookie(w, &http.Cookie{Name: "gecit_ui", Value: u.key, Path: "/", HttpOnly: true,
					SameSite: http.SameSiteStrictMode, MaxAge: 365 * 24 * 3600})
			}
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.URL.Path == "/" || r.URL.Path == "/index.html" || r.URL.Path == "/locked.html" {
			page := "web/locked.html"
			if u.authed(r) {
				page = "web/index.html"
			}
			b, _ := webFS.ReadFile(page)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Write(b)
			return
		}
		files.ServeHTTP(w, r)
	})
	mux.HandleFunc("/api/", u.api)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if err := srv.Serve(u.ln); err != nil {
		log.Printf("panel: %v", err)
	}
}

type apiErr struct {
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (u *uiServer) api(w http.ResponseWriter, r *http.Request) {
	if !u.hostOK(r) || !u.authed(r) || r.Header.Get("X-Gecit") != "1" {
		writeJSON(w, http.StatusUnauthorized, apiErr{"unauthorized"})
		return
	}
	var body map[string]any
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && err.Error() != "EOF" {
			writeJSON(w, 400, apiErr{"bad json"})
			return
		}
	} else if r.Method != http.MethodGet {
		writeJSON(w, 405, apiErr{"method"})
		return
	}
	str := func(k string) string { s, _ := body[k].(string); return strings.TrimSpace(s) }
	boolean := func(k string) (bool, bool) { b, ok := body[k].(bool); return b, ok }

	var res any
	var err error
	path := strings.TrimPrefix(r.URL.Path, "/api/")
	if path == "logs" {
		writeJSON(w, 200, map[string]any{"lines": logRing.Lines()})
		return
	}
	if path == "info" {
		writeJSON(w, 200, map[string]any{"mode": u.mode, "version": version, "os": runtime.GOOS + "/" + runtime.GOARCH})
		return
	}
	if u.mode == "client" {
		switch path {
		case "status":
			st := loadSettings(u.dir)
			res = map[string]any{"status": u.eng.Status(), "profiles": u.profiles.List(), "settings": st, "default_server": defaultServer}
		case "connect":
			name := str("profile")
			var c ClientConfig
			if c, err = u.profiles.Get(name); err == nil {
				err = u.eng.Connect(name, c, func(nc ClientConfig) error { return u.profiles.Save(name, nc) })
				st := loadSettings(u.dir)
				st.LastProfile = name
				saveSettings(u.dir, st)
			}
			res = map[string]bool{"ok": err == nil}
		case "disconnect":
			go u.eng.Disconnect()
			res = map[string]bool{"ok": true}
		case "quit":
			if u.quit != nil {
				u.quitOnce.Do(func() { close(u.quit) })
			}
			res = map[string]bool{"ok": true}
		case "login/start":
			res = u.login.start(str("server"), u.profiles, func(name string) {
				st := loadSettings(u.dir)
				st.LastProfile = name
				saveSettings(u.dir, st)
				if c, err := u.profiles.Get(name); err == nil {
					u.eng.Connect(name, c, func(nc ClientConfig) error { return u.profiles.Save(name, nc) })
				}
			})
		case "login/app":
			pw, _ := body["password"].(string) // parola kırpılmaz
			ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
			var uri, name string
			server := str("server")
			if server == "" {
				server = defaultServer
			}
			uri, err = appLogin(ctx, server, str("email"), pw, str("signup") == "1", deviceHostname(), installID(u.dir))
			cancel()
			if err == nil {
				name, err = u.profiles.Import(uri, "")
			}
			if err == nil {
				st := loadSettings(u.dir)
				st.LastProfile = name
				saveSettings(u.dir, st)
				if c, e := u.profiles.Get(name); e == nil {
					u.eng.Connect(name, c, func(nc ClientConfig) error { return u.profiles.Save(name, nc) })
				}
				res = map[string]string{"profile": name}
			}
		case "login/status":
			res = u.login.snapshot()
		case "login/cancel":
			u.login.stop()
			res = map[string]bool{"ok": true}
		case "import":
			var name string
			name, err = u.profiles.Import(str("uri"), str("name"))
			res = map[string]string{"name": name}
		case "profile/update":
			name := str("name")
			var c ClientConfig
			if c, err = u.profiles.Get(name); err == nil {
				if v, ok := boolean("full_tunnel"); ok {
					c.FullTunnel = v
				}
				if v, ok := boolean("mesh"); ok {
					c.Mesh = v
				}
				if v, ok := boolean("set_dns"); ok {
					c.SetDNS = v
				}
				if v, ok := boolean("block_ipv6"); ok {
					c.BlockIPv6 = v
				}
				if v, ok := boolean("offer_exit"); ok {
					c.OfferExit = v
				}
				if v, ok := boolean("udp"); ok {
					c.NoUDP = !v
				}
				if raw, ok := body["share_lan"].(string); ok {
					var lans []string
					for _, s := range strings.Split(raw, ",") {
						s = strings.TrimSpace(s)
						if s == "" {
							continue
						}
						p, perr := netip.ParsePrefix(s)
						if perr != nil || !p.Addr().Is4() {
							err = fmt.Errorf("geçersiz ağ / invalid network %q (ör. 192.168.1.0/24)", s)
							break
						}
						lans = append(lans, p.Masked().String())
					}
					c.ShareLAN = lans
				}
				if err == nil {
					err = u.profiles.Save(name, c)
				}
			}
			res = map[string]bool{"ok": err == nil}
		case "exit":
			// Çıkış noktasını anında değiştir ve profile kaydet.
			st := u.eng.Status()
			name := str("name")
			var c ClientConfig
			if c, err = u.profiles.Get(st.Profile); err == nil {
				c.ExitNode = name
				if name != "" {
					c.FullTunnel = true // çıkış noktası tam tünel gerektirir
				}
				if err = u.profiles.Save(st.Profile, c); err == nil {
					u.eng.SetExit(name)
				}
			}
			res = map[string]bool{"ok": err == nil}
		case "profile/delete":
			if st := u.eng.Status(); st.Profile == str("name") && st.State != "disconnected" {
				err = errors.New("önce bağlantıyı kesin / disconnect first")
			} else {
				err = u.profiles.Delete(str("name"))
			}
			res = map[string]bool{"ok": err == nil}
		case "settings":
			st := loadSettings(u.dir)
			if v, ok := boolean("auto_connect"); ok {
				st.AutoConnect = v
			}
			if v, ok := boolean("autostart"); ok {
				if err = platAutostart(v); err != nil {
					break
				}
				st.Autostart = v
			}
			err = saveSettings(u.dir, st)
			res = st
		default:
			writeJSON(w, 404, apiErr{"not found"})
			return
		}
	} else {
		st := u.srv.store
		switch path {
		case "server":
			cfg := st.Get()
			online := map[string]bool{}
			sess := u.srv.Sessions()
			for _, s := range sess {
				online[s.User] = true
			}
			mesh := u.srv.mesh.Nodes()
			inMesh := map[string]bool{}
			for _, n := range mesh {
				inMesh[n.Name] = true
			}
			type userRow struct {
				Name     string `json:"name"`
				IP       string `json:"ip"`
				Disabled bool   `json:"disabled"`
				Online   bool   `json:"online"`
				Mesh     bool   `json:"mesh"`
			}
			users := []userRow{}
			for _, x := range cfg.Users {
				users = append(users, userRow{x.Name, x.IP, x.Disabled, online[x.Name], inMesh[x.Name]})
			}
			res = map[string]any{"users": users, "sessions": sess, "mesh": mesh, "subnet": cfg.Subnet, "acl": cfg.ACL,
				"public": cfg.PublicAddr, "mesh_enabled": cfg.MeshUDP != "", "uptime": int(time.Since(u.srv.start).Seconds())}
		case "users/add":
			var cc ClientConfig
			if cc, err = st.AddUser(str("name")); err == nil {
				res = map[string]any{"uri": clientURI(cc), "qr": qrDataURI(clientURI(cc))}
			}
		case "users/reset":
			var cc ClientConfig
			if cc, err = st.ResetToken(str("name")); err == nil {
				res = map[string]any{"uri": clientURI(cc), "qr": qrDataURI(clientURI(cc))}
			}
		case "users/disable":
			v, _ := boolean("disabled")
			err = st.SetDisabled(str("name"), v)
			res = map[string]bool{"ok": err == nil}
		case "acl":
			var a *ACLConfig
			if raw, ok := body["acl"]; ok && raw != nil {
				b, _ := json.Marshal(raw)
				a = &ACLConfig{}
				if err = json.Unmarshal(b, a); err != nil {
					break
				}
			}
			err = st.SetACL(a)
			res = map[string]bool{"ok": err == nil}
		case "users/delete":
			err = st.DeleteUser(str("name"))
			res = map[string]bool{"ok": err == nil}
		default:
			writeJSON(w, 404, apiErr{"not found"})
			return
		}
	}
	if err != nil {
		writeJSON(w, 400, apiErr{err.Error()})
		return
	}
	writeJSON(w, 200, res)
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		// root olarak çalışırken tarayıcıyı asıl kullanıcı adına açmayı dene
		if su := os.Getenv("SUDO_USER"); su != "" {
			cmd = exec.Command("sudo", "-u", su, "xdg-open", url)
		} else {
			cmd = exec.Command("xdg-open", url)
		}
	}
	if err := cmd.Start(); err == nil {
		go cmd.Wait()
	}
}

// runApp: masaüstü uygulaması — profil yönetimi + arayüz + motor.
func runApp(addr string, browser bool) error {
	dir := appDir()
	ps, err := newProfileStore(dir)
	if err != nil {
		return err
	}
	// Günlüğü dosyaya da yaz (konsolsuz çalışırken sorun gidermek için)
	if f, err := os.OpenFile(filepath.Join(dir, "gecit.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644); err == nil {
		log.SetOutput(io.MultiWriter(os.Stderr, logRing, f))
		defer f.Close()
	}
	keyFile := filepath.Join(dir, "ui.key")
	u, err := newUIServer(addr, keyFile, "client")
	if err != nil {
		if strings.Contains(err.Error(), "address already in use") || strings.Contains(err.Error(), "Only one usage") {
			// Zaten çalışıyor: yalnızca arayüzü aç.
			if k, kerr := os.ReadFile(keyFile); kerr == nil && browser {
				openBrowser(fmt.Sprintf("http://%s/?key=%s", addr, strings.TrimSpace(string(k))))
				return nil
			}
			return fmt.Errorf("Geçit zaten çalışıyor olabilir / already running? (%v)", err)
		}
		return err
	}
	giveToUser(dir, keyFile, filepath.Join(dir, "profiles"), filepath.Join(dir, "gecit.log"))
	u.eng, u.profiles, u.dir = newEngine(), ps, dir
	u.quit = make(chan struct{})
	go u.serve()
	url := u.URL()
	log.Printf("Geçit arayüzü / UI: %s", url)
	st := loadSettings(dir)
	if st.AutoConnect && st.LastProfile != "" {
		if c, err := ps.Get(st.LastProfile); err == nil {
			u.eng.Connect(st.LastProfile, c, func(nc ClientConfig) error { return ps.Save(st.LastProfile, nc) })
		}
	}
	startTray(u, url) // yalnızca Windows'ta; diğerlerinde boş
	if browser {
		openBrowser(url)
	}
	waitSignalOr(u.quit, u.eng.Disconnect)
	return nil
}

// giveToUser: sudo/yönetici ile çalışırken oluşturulan dosyaları asıl kullanıcıya
// devreder (başlatıcı betikler ui.key'i okuyabilsin).
func giveToUser(paths ...string) {
	uid, err1 := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, err2 := strconv.Atoi(os.Getenv("SUDO_GID"))
	if err1 != nil || err2 != nil || runtime.GOOS == "windows" {
		return
	}
	for _, p := range paths {
		os.Chown(p, uid, gid)
	}
}

// qrDataURI: bağlantı adresinin QR kodunu <img> için data: URI olarak döner.
func qrDataURI(text string) string {
	q, err := EncodeQR(text, qrM)
	if err != nil {
		return ""
	}
	return "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(q.SVG("#0C182D", "#FFFFFF")))
}
