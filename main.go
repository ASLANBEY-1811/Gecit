package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
)

const version = "1.4.2"

const usage = `Geçit %s — kişisel VPN ve cihaz ağı / personal VPN and device mesh

Masaüstü / Desktop:
  gecit app      [-ui 127.0.0.1:7777] [-no-browser]   arayüzü açar / opens the app
  gecit import   'gecit://…'                           profil ekler / adds a profile
  gecit connect  -profile ad | -config dosya.json | -uri 'gecit://…'
                                                       arayüzsüz bağlanır / headless
  gecit login    sunucu.ornek.com                      hesapla giriş yapar / signs in with an account

Sunucu (Linux) / Server:
  gecit init     -sni vpn.ornek.com [-dir /etc/gecit] [-listen :443] [-public HOST:443] [-subnet 10.8.0.0/24]
  gecit adduser  -name telefon [-config /etc/gecit/server.json]
  gecit server   [-config /etc/gecit/server.json]
  gecit accounts -on [-open] [-max-devices 100] | -off   hesaplar ve web konsolu / accounts + web console
  gecit setcert  -cert fullchain.pem -key privkey.pem  gerçek sertifika (Let's Encrypt) / real certificate
  gecit pin      [-config /etc/gecit/server.json]      sertifika parmak izi / certificate fingerprint
  gecit addrelay -name Frankfurt -addr fra.ornek.com:443 -secret HEX [-delete]
                                                       bölgesel aktarıcı ekler / adds a regional relay

Aktarıcı (herhangi bir Linux VPS) / Relay:
  gecit relay    [-listen :443] [-name Frankfurt] [-key /etc/gecit/relay.key]

  gecit version
`

func main() {
	setupLogging()
	if len(os.Args) < 2 && (runtime.GOOS == "windows" || runtime.GOOS == "darwin") {
		os.Args = append(os.Args, "app") // çift tıklayınca uygulama açılsın
	}
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	fs.Usage = func() { fmt.Fprintf(os.Stderr, usage, version); fs.PrintDefaults() }
	var err error
	switch os.Args[1] {
	case "init":
		dir := fs.String("dir", "/etc/gecit", "yapılandırma klasörü / config folder")
		sni := fs.String("sni", "", "sunucu alan adı veya IP / server domain or IP")
		listen := fs.String("listen", ":443", "dinlenecek adres / listen address")
		public := fs.String("public", "", "istemcilerin bağlanacağı adres / address clients dial (varsayılan sni:port)")
		subnet := fs.String("subnet", "10.8.0.0/24", "VPN iç ağı / VPN subnet")
		fs.Parse(os.Args[2:])
		if *sni == "" {
			log.Fatal("-sni gerekli / required (ör. -sni vpn.ornek.com veya sunucu IP'si)")
		}
		err = cmdInit(*dir, *sni, *listen, *subnet, *public)
	case "adduser":
		cfg := fs.String("config", "/etc/gecit/server.json", "sunucu yapılandırması / server config")
		name := fs.String("name", "", "kullanıcı/cihaz adı / user or device name")
		qr := fs.Bool("qr", true, "terminalde QR kodu göster / print a QR code")
		fs.Parse(os.Args[2:])
		if *name == "" {
			log.Fatal("-name gerekli / required")
		}
		err = cmdAddUser(*cfg, *name, *qr)
	case "login":
		name := fs.String("name", "", "cihaz adı (varsayılan bilgisayar adı) / device name")
		fs.Parse(os.Args[2:])
		if fs.NArg() != 1 {
			log.Fatal("kullanım / usage: gecit login sunucu.ornek.com")
		}
		err = cmdLogin(fs.Arg(0), *name)
	case "accounts":
		cfg := fs.String("config", "/etc/gecit/server.json", "sunucu yapılandırması / server config")
		on := fs.Bool("on", false, "hesapları aç / enable accounts")
		off := fs.Bool("off", false, "hesapları kapat / disable accounts")
		open := fs.Bool("open", false, "herkes hesap açabilsin (merkezi hizmet) / open sign-up")
		maxDev := fs.Int("max-devices", 0, "ağ başına cihaz sınırı / devices per network")
		fs.Parse(os.Args[2:])
		if *on == *off {
			log.Fatal("-on ya da -off verin / pass -on or -off")
		}
		err = cmdAccounts(*cfg, *on, *off, *open, *maxDev)
	case "relay":
		listen := fs.String("listen", ":443", "UDP dinleme adresi / UDP listen address")
		key := fs.String("key", "/etc/gecit/relay.key", "aktarıcı anahtarı (yoksa oluşturulur) / relay key")
		name := fs.String("name", "aktarici", "bölge adı (ör. Frankfurt) / region name")
		fs.Parse(os.Args[2:])
		err = runRelay(*listen, *key, *name)
	case "addrelay":
		cfg := fs.String("config", "/etc/gecit/server.json", "sunucu yapılandırması / server config")
		name := fs.String("name", "", "bölge adı / region name")
		addr := fs.String("addr", "", "aktarıcı adresi host:port / relay address")
		secret := fs.String("secret", "", "aktarıcı anahtarı (hex) / relay key")
		del := fs.Bool("delete", false, "aktarıcıyı kaldır / remove the relay")
		fs.Parse(os.Args[2:])
		err = cmdAddRelay(*cfg, *name, *addr, *secret, *del)
	case "pin":
		cfg := fs.String("config", "/etc/gecit/server.json", "sunucu yapılandırması / server config")
		fs.Parse(os.Args[2:])
		var st *ConfigStore
		if st, err = openStore(*cfg); err == nil {
			var pin string
			if pin, err = readCertPin(st.Get().Cert); err == nil {
				fmt.Println(pin)
			}
		}
	case "setcert":
		cfg := fs.String("config", "/etc/gecit/server.json", "sunucu yapılandırması / server config")
		cert := fs.String("cert", "", "sertifika zinciri (fullchain.pem) / certificate chain")
		key := fs.String("key", "", "özel anahtar (privkey.pem) / private key")
		fs.Parse(os.Args[2:])
		if *cert == "" || *key == "" {
			log.Fatal("-cert ve -key gerekli / required")
		}
		err = cmdSetCert(*cfg, *cert, *key)
	case "server":
		cfg := fs.String("config", "/etc/gecit/server.json", "sunucu yapılandırması / server config")
		fs.Parse(os.Args[2:])
		err = runServer(*cfg)
	case "app":
		addr := fs.String("ui", "127.0.0.1:7777", "arayüz adresi / UI address")
		nob := fs.Bool("no-browser", false, "tarayıcıyı açma / don't open a browser")
		fs.Parse(os.Args[2:])
		err = runApp(*addr, !*nob)
	case "import":
		fs.Parse(os.Args[2:])
		if fs.NArg() != 1 {
			log.Fatal("kullanım / usage: gecit import 'gecit://…'")
		}
		var ps *ProfileStore
		if ps, err = newProfileStore(appDir()); err == nil {
			var name string
			if name, err = ps.Import(fs.Arg(0), ""); err == nil {
				fmt.Printf("✓ Profil eklendi / profile added: %s (%s)\n", name, filepath.Join(appDir(), "profiles"))
			}
		}
	case "connect", "client":
		profile := fs.String("profile", "", "kayıtlı profil adı / saved profile name")
		cfgPath := fs.String("config", "", "istemci yapılandırma dosyası / client config file")
		uri := fs.String("uri", "", "gecit:// bağlantı adresi / connection link")
		fs.Parse(os.Args[2:])
		err = runHeadless(*profile, *cfgPath, *uri)
	case "version", "-v", "--version":
		fmt.Println("gecit", version)
	default:
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
	if err != nil {
		if os.Args[1] == "app" {
			errorBox("Geçit", err.Error())
		}
		log.Fatal(err)
	}
}

func runHeadless(profile, cfgPath, uri string) error {
	var cc ClientConfig
	var save func(ClientConfig) error
	switch {
	case profile != "":
		ps, err := newProfileStore(appDir())
		if err != nil {
			return err
		}
		if cc, err = ps.Get(profile); err != nil {
			return err
		}
		save = func(c ClientConfig) error { return ps.Save(profile, c) }
	case cfgPath != "":
		if err := loadJSON(cfgPath, &cc); err != nil {
			return err
		}
		profile = cc.Name
		save = func(c ClientConfig) error { return saveJSON(cfgPath, c, 0o600) }
	case uri != "":
		c, err := parseClientURI(uri)
		if err != nil {
			return err
		}
		cc, profile = *c, c.Name
	default:
		return fmt.Errorf("-profile, -config veya -uri gerekli / required")
	}
	eng := newEngine()
	if err := eng.Connect(profile, cc, save); err != nil {
		return err
	}
	eng.mu.Lock()
	done := eng.done
	eng.mu.Unlock()
	go func() {
		// Kalıcı hata (ör. token reddedildi) olursa çık; temizlik bitmiş olur.
		<-done
		if st := eng.Status(); st.State == "error" {
			log.Fatalf("hata / error: %s", st.Error)
		}
		os.Exit(0)
	}()
	waitSignal(eng.Disconnect)
	return nil
}
