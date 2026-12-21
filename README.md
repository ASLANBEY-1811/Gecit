<p align="center"><img src="web/icon.svg" width="96" alt="Geçit"></p>

<h1 align="center">Geçit</h1>
<p align="center"><b>Senin özel geçidin. / Your private passage.</b><br>
Kendi sunucunda çalışan VPN + Tailscale benzeri cihaz ağı (mesh).</p>

[English below](#english)

---

## Geçit nedir?

Geçit iki işi tek programda yapar:

1. **VPN:** Telefonunun, bilgisayarının tüm internet trafiğini şifreleyip kendi sunucun üzerinden çıkarır.
   Trafik 443 portunda sıradan HTTPS gibi görünür. Bu yüzden engellemelere karşı klasik VPN'lerden daha dayanıklıdır.
2. **Mesh (Tailscale benzeri):** Cihazların (ev bilgisayarı, laptop, sunucu…) birbirini sabit `10.8.0.x`
   adresleriyle görür. Mümkün olduğunda **doğrudan** (P2P, NAT delme ile) bağlanırlar. Olmazsa trafik
   otomatik olarak sunucu üzerinden akar.

| Özellik | |
|---|---|
| Şifreleme | TLS 1.3 + kuantum sonrası X25519MLKEM768 (tünel), X25519 + ML-KEM-768 + AES-256-GCM (mesh P2P) |
| Hız | Çekirdek başına ~5 Gbit/s (tünel ve P2P), paket başına neredeyse sıfır bellek ayırma |
| Sertifika doğrulama | SHA-256 parmak izi sabitleme (pinning): ortadaki adam saldırısına karşı |
| Gizlenme | Doğru anahtarı olmayan herkes sıradan bir nginx sitesi görür |
| Sızıntı koruması | DNS sunucu üzerinden, IPv6 engellenir, sunucu rotası ayrı tutulur |
| Arayüz | Türkçe / İngilizce, açık / koyu tema, canlı hız grafiği, bağlantı kalitesi (ping), bildirimler |
| Cihaz adları | `laptop.gecit`, `ev-pc.gecit` gibi adlarla erişim (MagicDNS) |
| Çıkış noktası | İnternete sunucu yerine evdeki bir Linux cihaz üzerinden çıkma (exit node) |
| Kolay kurulum | QR kodla telefon ekleme, Windows tepsi simgesi, bilgisayar açılınca otomatik başlama |
| UDP hızlı yol | VPN trafiği şifreli UDP ile akar (%1 paket kaybında TCP'den ~14 kat hızlı); UDP engelliyse HTTPS görünümlü TLS'e otomatik döner |
| Erişim kuralları | "telefon yalnızca nas:22", "misafir yalnızca internet" gibi kurallar; yönetim panelinde düzenleyici |
| Yerel ağ paylaşımı | Evdeki bir Linux cihaz tüm ev ağını (yazıcı, kamera, NAS) güvenle paylaşır |
| Modem port açma | UPnP, NAT-PMP ve PCP ile mesh portu modemde otomatik açılır, doğrudan bağlantı şansı artar |
| Platformlar | Sunucu: Linux · Masaüstü: Linux, Windows, macOS · Mobil: Android, iOS (kaynak kod) |
| Bağımlılık | Yok. Tek dosya, yalnızca Go standart kütüphanesi |

## Hızlı başlangıç

### 1. Sunucu (Linux VPS, ör. Ubuntu) — tek komut

```sh
curl -fsSL https://raw.githubusercontent.com/ASLANBEY-1811/Gecit/main/install.sh | sudo sh
```

Betik her şeyi kendisi yapar: programı indirir (SHA256 doğrulamalı; hazır sürüm yoksa kaynaktan derler),
sunucunun genel IP'sini bulur, sertifika ve yapılandırmayı oluşturur, güvenlik duvarını (ufw/firewalld)
açar, servisi başlatır ve **ilk cihazın QR kodunu terminalde gösterir**. Telefondaki Geçit uygulamasıyla
okutmanız yeterli.

Seçenekler: `… | sudo sh -s -- --host vpn.alanadiniz.com --port 443 --device telefon`.
Aynı komutu tekrar çalıştırmak programı günceller; cihazlara ve ayarlara dokunmaz.
Kaldırmak için: `… | sudo sh -s -- --uninstall`.

Bulut sağlayıcınızın güvenlik duvarında **TCP 443** ve **UDP 443**'ü açın (UDP hızlı yol ve P2P içindir).

**Docker ile:** `docker compose up -d`, sonra `docker compose logs gecit` (QR kodu günlükte çıkar).
**Bulut sunucusu açarken:** `packaging/cloud/cloud-init.yaml` içeriğini "User data" alanına yapıştırın;
sunucu açılırken Geçit kendiliğinden kurulur.

Yeni cihaz ekleyin:

```sh
sudo gecit adduser -name dizustu      # bağlantı adresi + terminal QR kodu
sudo systemctl reload gecit
```

Yönetim panelinden kullanıcı eklerseniz bir **QR kod** da çıkar: telefonun kamerasıyla okutmanız yeterli.

**Yönetim paneli** (kullanıcı ekle/sil, QR kod, kim bağlı, trafik): kendi bilgisayarınızdan

```sh
ssh -L 7778:127.0.0.1:7778 kullanici@sunucu
```

sonra kurulumun sonunda gösterilen `http://127.0.0.1:7778/?key=…` adresini açın. Panel yalnızca sunucunun
kendi içinden erişilebilir, internete açık değildir.

### 2. Uygulamayı indirin

Hazır dosyalar GitHub'daki **Releases** sayfasındadır (her sürümde otomatik derlenir):

| Cihaz | Dosya | Kurulum |
|---|---|---|
| **Windows** | `Gecit-Setup-…-x64.exe` | Çalıştırın, kurun. Masaüstündeki **Geçit** simgesine tıklayın. |
| **macOS** | `Gecit-…-macOS.dmg` | Açın, Geçit'i **Uygulamalar**'a sürükleyin. İlk açılışta sağ tık → **Aç**. |
| **Android** | `Gecit-…-android.apk` | Telefonda açın, "bilinmeyen kaynaklardan yükleme" iznini verin. |
| **iPhone** | `…-iOS-imzasiz-unsigned.ipa` | Apple Developer hesabıyla imzalanması gerekir ([mobile/README.md](mobile/README.md)). |
| **Linux** | `gecit-…-linux-amd64.tar.gz` | `./gecit-app.sh` |

Uygulama açılınca **Profiller** → bağlantı adresini yapıştırın → **Bağlantı** → kemere dokunun.
Android'de `gecit://` bağlantısına dokunmak profili doğrudan ekler.

Komut satırından: `sudo gecit import 'gecit://…'` ve `sudo gecit connect -profile telefon`.

## Hesaplar: herkes kendi ağını açsın (Tailscale gibi)

Sunucuyu `--accounts` ile kurarsanız (`… | sudo sh -s -- --accounts`) ya da sonradan `sudo gecit accounts -on -open`
çalıştırırsanız, sunucu bir **web konsolu** da sunar (`https://sunucunuz/`). Herkes e-posta ve parolayla hesap
açar. Her hesabın **kendi yalıtılmış ağı** vardır: cihazlar, cihaz adları (MagicDNS) ve P2P bağlantılar yalnızca o
ağın içinde görünür. Başka bir hesabın cihazına hiçbir yoldan paket geçmez (sunucuda, UDP hızlı yolda ve
cihazların kendi filtresinde ayrı ayrı denetlenir).

Cihaz eklemek için bağlantı adresi kopyalamak gerekmez:

1. Uygulamada **Hesapla giriş yap**'a dokunun ve sunucu adresini yazın.
2. Tarayıcı açılır. Giriş yapın, ekrandaki kodun cihazdakiyle aynı olduğunu görüp **Cihazı ekle**'ye basın.
3. Uygulama bağlantıyı kendisi alır ve bağlanır.

Komut satırında: `gecit login vpn.alanadiniz.com`. Gerçek sertifikası olmayan sunucularda kurulumun sonunda
yazılan `adres#parmakizi` biçimini kullanın (parmak izi: `sudo gecit pin`).

Tarayıcı uyarısı olmasın diye gerçek bir sertifika önerilir:
`certbot certonly --standalone -d vpn.alanadiniz.com` (önce `systemctl stop gecit`), sonra
`sudo gecit setcert -cert /etc/letsencrypt/live/…/fullchain.pem -key /etc/letsencrypt/live/…/privkey.pem`.
Yenilenen sertifika yeniden başlatmadan kullanılır. Parolalar PBKDF2-SHA256 (600.000 tur) ile saklanır,
giriş denemeleri IP başına sınırlanır.

## Bölgesel aktarıcılar (dünyanın iki ucundaki cihazlar)

İki cihaz arasında doğrudan bağlantı kurulamazsa (ör. iki taraf da mobil şebekede, simetrik NAT arkasında),
trafik varsayılan olarak ana sunucudan dolanır. Farklı bölgelere ucuz VPS'ler üzerinde **aktarıcı** kurarak
her cihazın en yakın noktadan geçmesini sağlayabilirsiniz:

```sh
# Aktarıcı sunucusunda (ör. Frankfurt'taki bir VPS):
curl -fsSL https://raw.githubusercontent.com/ASLANBEY-1811/Gecit/main/install.sh | sudo sh -s -- --relay Frankfurt
# Ekranda çıkan komutu ana sunucuda çalıştırın:
sudo gecit addrelay -name Frankfurt -addr 203.0.113.5:443 -secret … && sudo systemctl reload gecit
```

Cihazlar tüm aktarıcılara kayıt olup gecikmeyi ölçer ve en yakınını kullanır. Aktarıcı yalnızca **uçtan uca
şifreli** paketleri iletir; anahtarlar cihazlardadır, aktarıcı içeriği göremez. Yalnızca ana sunucunun
imzaladığı belirteçle kayıt olan cihazlar kullanabilir, cihaz başına hız sınırı vardır. Doğrudan yol bulunursa
cihazlar birkaç saniye içinde kendiliğinden ona geçer.

## Mesh nasıl çalışır?

```
   laptop (10.8.0.2) ◄──── doğrudan şifreli UDP ────► ev-pc (10.8.0.3)
          │                                               │
          └──── TLS ────► Geçit sunucusu ◄──── TLS ───────┘
                     (koordinasyon + yedek yol)
```

1. Her cihaz kendi X25519 anahtarını üretir. Özel anahtar cihazdan hiç çıkmaz.
2. Sunucu yalnızca açık anahtarları ve adresleri dağıtır. Cihazın dışarıdan görünen adresini imzalı
   UDP ping'leriyle öğrenir (STUN benzeri).
3. İki cihaz aynı anda birbirine UDP gönderir (NAT delme), Noise IK benzeri bir el sıkışmayla şifreli
   oturum kurar. Anahtarlar 2 dakikada bir yenilenir, tekrar saldırılarına karşı kayan pencere vardır.
4. Doğrudan bağlantı kurulamazsa (ör. iki taraf da sıkı NAT arkasında) trafik **otomatik olarak**
   sunucu tüneli üzerinden gider. Uygulamadaki **Cihazlar** sekmesi hangisinin kullanıldığını gösterir.

Yalnızca mesh istiyorsanız (internetiniz normal yolundan gitsin), profilde **Tüm trafik VPN'den**
seçeneğini kapatın.

### Cihaz adları (MagicDNS)

Her cihaz, yönetim panelindeki adıyla bulunur: `ssh kullanici@ev-pc.gecit`, `http://nas.gecit:8080`.
Sunucunun kendisi `sunucu.gecit`'tir. Ad çözümlemesi sunucu üzerinden şifreli yapılır.
Tam tünelde tüm DNS sorgularınız da sunucu üzerinden gider. Bölünmüş tünelde yalnızca `.gecit` adları gider.
Kapatmak için `server.json`'a `"magic_dns": false` ekleyin.

### Yerel ağ paylaşımı (alt ağ yönlendirici)

Evdeki bir Linux cihaz (ör. Raspberry Pi), **Profiller**'de **Yerel ağımı paylaş** alanına
`192.168.1.0/24` gibi ev ağını yazarsa, diğer cihazlarınız o ağdaki yazıcıya, kameraya ve NAS'a
dışarıdan erişebilir. Mümkünse doğrudan (P2P), değilse sunucu üzerinden. Kendi yerel ağınızla
çakışan paylaşımlar otomatik olarak atlanır.

### Erişim kuralları (ACL)

Yönetim panelinde **Erişim** sekmesinden ya da `server.json` içinde:

```json
"acl": {
  "groups": { "aile": ["anne", "baba"] },
  "rules": [
    { "from": ["group:aile"], "to": ["*:*", "internet"] },
    { "from": ["telefon"],    "to": ["nas:22,80", "192.168.1.0/24:*"] },
    { "from": ["konuk"],      "to": ["internet"] }
  ]
}
```

Kurallar açıkken izin verilmeyen her şey engellenir. Cevap trafiği bağlantı takibiyle kendiliğinden
geçer. "internet" izni, paylaşılan ev ağlarına erişim anlamına gelmez; onlar ayrıca (ör.
`192.168.1.0/24:*`) izin ister. Kurallar sunucuda ve doğrudan bağlantılarda alıcı cihazda uygulanır.
Birbirine hiç izni olmayan cihazlar birbirini göremez bile.

### Çıkış noktası (exit node)

İnternete sunucunun değil, örneğin **evinizin** bağlantısından çıkmak için:

1. Evdeki Linux cihazda (bilgisayar, Raspberry Pi) Geçit'i açın. **Profiller**'de **Tüm trafik VPN'den**
   kapalı, **Bu cihazı çıkış noktası yap** açık olsun.
2. Dışarıdaki cihazda **Cihazlar** sekmesinde o cihazın kartındaki **İnternete buradan çık**'a basın.

İki cihaz doğrudan (P2P) bağlanamazsa trafik güvenli biçimde sunucudan çıkmaya devam eder.
Çıkış noktası yalnızca genel internete izin verir: diğer cihazlar onun ev ağına erişemez.

Ev ağınıza erişmek için sunucuyu evdeki bir Linux makinesine kurun ve `server.json` içinde
`"push_routes": ["192.168.1.0/24"]` ekleyin.

## Yapılandırma (`/etc/gecit/server.json`)

| Alan | Açıklama |
|---|---|
| `listen` | Dinlenecek TCP adresi (varsayılan `:443`) |
| `public_addr` | İstemcilerin bağlanacağı adres; bağlantı adreslerine yazılır |
| `sni` | Sertifikadaki ve TLS'teki ad |
| `subnet` | VPN iç ağı (varsayılan `10.8.0.0/24`, sunucu `.1`) |
| `dns` | İstemcilere verilen DNS (varsayılan `1.1.1.1`) |
| `nat` | İstemcilerin internete sunucu üzerinden çıkması |
| `mesh_udp` | Mesh UDP portu. Boş bırakılırsa mesh kapanır |
| `push_routes` | İstemcilere eklenecek ek ağlar (ev ağı vb.) |
| `admin_listen` | Yönetim paneli adresi (varsayılan `127.0.0.1:7778`, boşsa kapalı) |

Değişiklikten sonra: `sudo systemctl reload gecit` (kullanıcılar) veya `restart` (diğer ayarlar).

## Güvenlik notları

- Sunucu tüneli tamamen TLS 1.3'e dayanır. Kendi şifreleme algoritmamız **yoktur**.
- **Kuantum sonrası koruma:** Masaüstü istemci ile sunucu arasındaki TLS bağlantısı hibrit
  X25519MLKEM768 anahtar değişimi kullanır. Mesh el sıkışması da X25519 ile ML-KEM-768'i (FIPS 203)
  birleştirir. Bugün kaydedilen trafik, ileride kuantum bilgisayarla da çözülemez.
- **Saldırı sınırları:** Sunucu IP başına en çok 16, toplamda 1024 doğrulanmamış bağlantı kabul eder.
  Mesh saniyede en çok 100 el sıkışma işler.
- **Ağ yalıtımı:** Bir mesh cihazı, diğerine yalnızca o cihazın kendi adresine paket gönderebilir.
  Başka bir cihazın yerel ağına (ör. ev modemi, yazıcı) erişemez.
- **Kopma koruması (kill switch):** Bağlantı koparsa rotalar yerinde kalır. Trafik şifresiz
  dışarı sızmaz, yeniden bağlanana kadar bekletilir.
- Mesh katmanı yalnızca standart ilkel öğeleri (X25519, HKDF-SHA256, AES-GCM) WireGuard/Noise'a benzer
  biçimde birleştirir. Testlerle doğrulanmıştır, ancak **bağımsız bir güvenlik denetiminden geçmemiştir**.
  Hayati risk taşıyan kullanımlardan önce denetim önerilir.
- Token'lar sunucuda yalnızca SHA-256 özeti olarak saklanır. Bağlantı adresi kaybolursa panelden
  **Yeni anahtar** ile eskisi geçersiz kılınır.
- Yerel arayüz yalnızca `127.0.0.1`'de çalışır ve rastgele anahtar ister (CSRF ve DNS rebinding korumalı).

## Bilinen sınırlamalar

- UDP engelli ağlarda trafik TLS (TCP) üzerinden gider. Bu yol çok kayıplı ağlarda daha yavaştır.
- Go'nun TLS parmak izi tarayıcılardan farklıdır. Çok gelişmiş DPI bunu ayırt edebilir.
- Android doğrudan P2P yapar. iPhone'da hızlı yol sunucuya UDP'dir (iOS 26+; eski sürümlerde TLS),
  iPhone'dan diğer cihazlara trafik sunucu üzerinden geçer.
- Windows, macOS, Android ve iOS sürümleri GitHub'da otomatik derlenir. Linux sürümü her derlemede
  gerçek ağ testlerinden geçer (`e2e/run.sh`). Diğer sistemlerde elle deneme henüz yapılmadı.

## Geliştirme

```sh
go test -race ./...            # birim + entegrasyon testleri (sahte TUN, gerçek TLS, mesh P2P)
go test -run X -bench . .      # hız ölçümleri (tünel, P2P, şifreleme)
sudo ./e2e/run.sh              # Linux ağ ad alanlarıyla uçtan uca test (TUN, NAT, rotalar, DNS, mesh)
./build.sh                     # tüm platformlar için dist/
```

---

<a name="english"></a>
## English

**Geçit** (Turkish for "passage") is a self-hosted VPN and Tailscale-style device mesh in a single
dependency-free Go binary.

- **VPN:** encrypts all traffic to your own server over TLS 1.3 on port 443, so it looks like ordinary
  HTTPS. Certificate pinning stops man-in-the-middle attacks. Anyone without a valid key sees a plain nginx page.
- **Mesh:** every device gets a stable `10.8.0.x` address. Devices connect **directly** (UDP hole punching,
  Noise-IK-style handshake with X25519 + AES-256-GCM, 2-minute rekeying, replay protection). They fall back
  to relaying through the server automatically.
- **UI:** bilingual (Turkish/English) local web app with light and dark themes, live speed chart, latency/quality indicator and notifications.
  The admin panel shows QR codes for adding phones.
- **MagicDNS:** reach devices by name (`laptop.gecit`). **Exit nodes:** route your internet through a Linux device at home.
- **UDP fast path:** the VPN runs over encrypted UDP (~14x faster than TCP at 1% loss) and falls back to HTTPS-looking TLS when UDP is blocked.
- **Access rules (ACL)**, **subnet routers** (share a home LAN) and **automatic router port mapping** (UPnP, NAT-PMP, PCP).
- **Desktop:** Windows tray icon, start at login on Windows/macOS/Linux.

### Quick start

```sh
curl -fsSL https://raw.githubusercontent.com/ASLANBEY-1811/Gecit/main/install.sh | sudo sh
```

One command on a Linux VPS: it downloads and verifies the program, creates the configuration, opens the
firewall, starts the service and prints the first device's QR code in the terminal. Re-run it to update.
Docker: `docker compose up -d && docker compose logs gecit`. Cloud servers: paste
`packaging/cloud/cloud-init.yaml` into the "User data" field. Open TCP 443 + UDP 443.
More devices: `sudo gecit adduser -name laptop && sudo systemctl reload gecit`.

Scan the QR code with the Geçit app, or send the printed `gecit://…` link to the device. On desktops, start `Gecit.cmd` (Windows, needs
`wintun.dll` from wintun.net next to `gecit.exe`), `Gecit.command` (macOS) or `gecit-app.sh` (Linux).
Then paste the link under **Profiles** and tap the arch on **Connection**.

Admin panel: `ssh -L 7778:127.0.0.1:7778 you@server`, then open the `http://127.0.0.1:7778/?key=…` URL
printed by the installer.

### Accounts (Tailscale-style)

Install with `--accounts` (or run `sudo gecit accounts -on -open`) and the server also serves a web console at
`https://your-server/`. Anyone can create an account. Each account gets its own isolated network: devices, device
names and P2P links are visible only inside it, and the server, the UDP fast path and each device's own filter all
drop traffic between networks. To add a device, tap **Sign in with account** in the app, enter the server address,
approve the code in the browser, and the app connects by itself (`gecit login vpn.example.com` on the command
line). For a self-signed server use the `address#fingerprint` form printed by the installer (`sudo gecit pin`).
A real certificate is recommended: get one with certbot, then `sudo gecit setcert -cert … -key …`; renewals are
picked up without a restart.

### Regional relays

When two devices can't connect directly (e.g. both behind symmetric NAT on mobile networks), install relays in
other regions: `curl … | sudo sh -s -- --relay Frankfurt` on any VPS, then run the printed
`gecit addrelay …` command on the main server. Devices register with every relay, measure latency and use the
nearest one. Relays only forward end-to-end encrypted packets, accept only devices holding a token signed by
the main server, and devices switch back to a direct path as soon as one works.

### Security and limitations

The server tunnel relies entirely on TLS 1.3 with hybrid post-quantum key exchange (X25519MLKEM768), with no custom cryptography.
The mesh handshake is hybrid X25519 + ML-KEM-768. The mesh layer composes standard primitives
in a WireGuard/Noise-like design and is covered by tests, but it has **not been independently audited**.
The tunnel runs over TCP. Go's TLS fingerprint differs from browsers'. Mobile apps have no direct P2P yet.
Windows and macOS builds compile but haven't been run on those systems. The Linux build passes 22
real-network end-to-end tests.
