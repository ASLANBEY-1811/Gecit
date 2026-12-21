package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"
)

type webClient struct {
	t    *testing.T
	base string
	hc   *http.Client
}

func newWebClient(t *testing.T, env *testEnv) *webClient {
	jar, _ := cookiejar.New(nil)
	return &webClient{t: t, base: "https://" + env.addr, hc: &http.Client{Jar: jar, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}}
}

func (w *webClient) post(path string, body any, csrf bool) (int, map[string]any) {
	w.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", w.base+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if csrf {
		req.Header.Set("X-Gecit", "1")
	}
	resp, err := w.hc.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (w *webClient) get(path string) (int, string) {
	resp, err := w.hc.Get(w.base + path)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestConsoleDeviceLogin(t *testing.T) {
	env := startServer(t)
	web := newWebClient(t, env)
	// Hesaplar kapalı: eski davranış (sahte nginx sayfası)
	if _, body := web.get("/"); !strings.Contains(body, "nginx") {
		t.Fatal("hesaplar kapalıyken konsol açıldı")
	}
	enableAccounts(t, env, true)
	if code, body := web.get("/"); code != 200 || !strings.Contains(body, "Geçit") {
		t.Fatalf("konsol sayfası: %d", code)
	}
	// CSRF başlığı olmadan POST reddedilir
	if code, _ := web.post("/api/v1/signup", map[string]string{"email": "a@ornek.com", "password": "1234567890"}, false); code != 403 {
		t.Fatalf("CSRF koruması yok: %d", code)
	}
	if code, r := web.post("/api/v1/signup", map[string]string{"email": "a@ornek.com", "password": "1234567890"}, true); code != 200 {
		t.Fatalf("hesap açılamadı: %d %v", code, r)
	}
	// Uygulama: kod ister (oturumsuz)
	app := newWebClient(t, env)
	code, dc := app.post("/api/v1/device/code", map[string]string{"name": "Ahmet'in PC"}, true)
	if code != 200 || dc["user_code"] == nil || !strings.HasPrefix(dc["verification_uri_complete"].(string), "https://") {
		t.Fatalf("cihaz kodu: %d %v", code, dc)
	}
	devCode, userCode := dc["device_code"].(string), dc["user_code"].(string)
	if code, _ := app.post("/api/v1/device/token", map[string]string{"device_code": devCode}, true); code != 202 {
		t.Fatalf("onaysız token: %d", code)
	}
	// Oturumu olmayan biri onaylayamaz
	if code, _ := app.post("/api/v1/device/approve", map[string]any{"code": userCode, "approve": true}, true); code != 401 {
		t.Fatalf("oturumsuz onay: %d", code)
	}
	// Tarayıcı: kodu görür ve onaylar (küçük harf/tiresiz yazılsa da)
	loose := strings.ToLower(strings.ReplaceAll(userCode, "-", ""))
	if code, r := web.post("/api/v1/device/info", map[string]string{"code": loose}, true); code != 200 || r["name"] != "ahmetin-pc" {
		t.Fatalf("kod bilgisi: %d %v", code, r)
	}
	if code, r := web.post("/api/v1/device/approve", map[string]any{"code": userCode, "approve": true}, true); code != 200 {
		t.Fatalf("onay: %d %v", code, r)
	}
	if code, _ := web.post("/api/v1/device/approve", map[string]any{"code": userCode, "approve": true}, true); code != 404 {
		t.Fatal("aynı kod iki kez onaylandı")
	}
	code, tok := app.post("/api/v1/device/token", map[string]string{"device_code": devCode}, true)
	if code != 200 || tok["uri"] == nil {
		t.Fatalf("token: %d %v", code, tok)
	}
	if code, _ := app.post("/api/v1/device/token", map[string]string{"device_code": devCode}, true); code != 410 {
		t.Fatal("bağlantı adresi ikinci kez verildi")
	}
	// Alınan adresle gerçekten bağlanılır
	cc, err := parseClientURI(tok["uri"].(string))
	if err != nil {
		t.Fatal(err)
	}
	cc.Server = env.addr
	cl := connectClient(t, env, *cc)
	cl.dev.in <- udpPkt(cl.info.Addr.Addr().String(), "8.8.8.8", 53, "hesapla-baglandi")
	waitPkt(t, env.dev.out, "hesapla-baglandi")
	// Pano: cihaz bağlı görünür
	_, body := web.get("/api/v1/me")
	var me struct {
		Devices []deviceRow `json:"devices"`
	}
	json.Unmarshal([]byte(body), &me)
	if len(me.Devices) != 1 || me.Devices[0].Name != "ahmetin-pc" || !me.Devices[0].Online {
		t.Fatalf("pano: %s", body)
	}
	// Ret akışı
	_, dc2 := app.post("/api/v1/device/code", map[string]string{"name": "x"}, true)
	web.post("/api/v1/device/approve", map[string]any{"code": dc2["user_code"], "approve": false}, true)
	if code, _ := app.post("/api/v1/device/token", map[string]string{"device_code": dc2["device_code"].(string)}, true); code != 410 {
		t.Fatal("reddedilen cihaz bağlantı aldı")
	}
	// Başka hesap bu cihazı göremez/silemez
	other := newWebClient(t, env)
	other.post("/api/v1/signup", map[string]string{"email": "b@ornek.com", "password": "1234567890"}, true)
	if code, _ := other.post("/api/v1/devices/delete", map[string]string{"name": "ahmetin-pc"}, true); code != 400 {
		t.Fatal("başka hesabın cihazı silindi")
	}
	if _, body := other.get("/api/v1/me"); strings.Contains(body, "ahmetin-pc") {
		t.Fatal("başka hesabın cihazı görünüyor")
	}
	// Tünel token'ı hâlâ tünel isteğinde çalışır; konsol yanlış parolayı reddeder
	if code, _ := newWebClient(t, env).post("/api/v1/login", map[string]string{"email": "a@ornek.com", "password": "yanlis-parola"}, true); code != 401 {
		t.Fatal("yanlış parola kabul edildi")
	}
	// Çıkış: oturum geçersizleşir
	web.post("/api/v1/logout", map[string]string{}, true)
	if code, _ := web.get("/api/v1/me"); code != 401 {
		t.Fatal("çıkıştan sonra oturum sürüyor")
	}
}

func TestClientDeviceLogin(t *testing.T) {
	env := startServer(t)
	enableAccounts(t, env, true)
	web := newWebClient(t, env)
	web.post("/api/v1/signup", map[string]string{"email": "c@ornek.com", "password": "1234567890"}, true)
	pin, err := readCertPin(env.store.Get().Cert)
	if err != nil {
		t.Fatal(err)
	}
	// Yanlış parmak izi: bağlanmadan reddedilir
	bad := strings.Repeat("ab", 32)
	if _, err := deviceLogin(context.Background(), env.addr+"#"+bad, "pc", func(loginCode) {}); err != errPinMismatch {
		t.Fatalf("yanlış parmak izi kabul edildi: %v", err)
	}
	// IP ile parmak izsiz giriş istenmez (CA doğrulaması yapılamaz)
	if _, err := deviceLogin(context.Background(), env.addr, "pc", func(loginCode) {}); err == nil {
		t.Fatal("IP ile parmak izsiz giriş kabul edildi")
	}
	got := make(chan loginCode, 1)
	done := make(chan error, 1)
	var uri string
	go func() {
		var err error
		uri, err = deviceLogin(context.Background(), env.addr+"#"+strings.ToUpper(pin), "Masaüstü PC", func(c loginCode) { got <- c })
		done <- err
	}()
	var lc loginCode
	select {
	case lc = <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("kod gelmedi")
	}
	if !strings.Contains(lc.URL, "/giris?kod="+lc.UserCode) {
		t.Fatalf("giriş adresi: %s", lc.URL)
	}
	if code, _ := web.post("/api/v1/device/approve", map[string]any{"code": lc.UserCode, "approve": true}, true); code != 200 {
		t.Fatal("onaylanamadı")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("giriş tamamlanmadı")
	}
	cc, err := parseClientURI(uri)
	if err != nil || cc.Name != "masaustu-pc" || cc.PinSHA256 != pin {
		t.Fatalf("profil: %v %+v", err, cc)
	}
}

func TestAppLogin(t *testing.T) {
	env := startServer(t)
	enableAccounts(t, env, true)
	app := newWebClient(t, env)
	code, r := app.post("/api/v1/app/login", map[string]any{"email": "ib@ornek.com", "password": "uzun-parola-1", "signup": true, "device": "Galaxy S24", "install_id": "kurulum-1"}, true)
	if code != 200 || r["device"] != "galaxy-s24" {
		t.Fatalf("hesap açarak giriş: %d %v", code, r)
	}
	cc1, err := parseClientURI(r["uri"].(string))
	if err != nil {
		t.Fatal(err)
	}
	// Aynı telefon tekrar giriş yapar: yeni cihaz açılmaz, eski belirteç geçersizleşir
	code, r = app.post("/api/v1/app/login", map[string]any{"email": "IB@ornek.com", "password": "uzun-parola-1", "device": "Galaxy S24", "install_id": "kurulum-1"}, true)
	cc2, _ := parseClientURI(r["uri"].(string))
	if code != 200 || len(env.store.NetworkDevices(env.store.Get().Members[0].Network)) != 1 || cc2.Token == cc1.Token {
		t.Fatalf("tekrar giriş yeni cihaz açtı ya da belirteci yenilemedi: %d", code)
	}
	// Başka bir cihaz aynı hesapla: aynı ağa ikinci cihaz
	code, r = app.post("/api/v1/app/login", map[string]any{"email": "ib@ornek.com", "password": "uzun-parola-1", "device": "Masaüstü", "install_id": "kurulum-2"}, true)
	if code != 200 || len(env.store.NetworkDevices(env.store.Get().Members[0].Network)) != 2 {
		t.Fatalf("ikinci cihaz: %d %v", code, r)
	}
	cc3, _ := parseClientURI(r["uri"].(string))
	cc3.Server = env.addr
	connectClient(t, env, *cc3)
	if code, _ := app.post("/api/v1/app/login", map[string]any{"email": "ib@ornek.com", "password": "yanlis-parola"}, true); code != 401 {
		t.Fatalf("yanlış parola: %d", code)
	}
}
