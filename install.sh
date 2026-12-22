#!/bin/sh
# Geçit — tek komutla sunucu kurulumu / one-command server install
#
#   curl -fsSL https://raw.githubusercontent.com/ASLANBEY-1811/Gecit/main/install.sh | sudo sh
#
# Seçenekler / options (… | sudo sh -s -- --host vpn.ornek.com --device telefon):
#   --host ADRES     alan adı ya da IP (boşsa genel IP algılanır) / domain or IP (auto-detected)
#   --port PORT      TCP+UDP portu, varsayılan 443 / TCP+UDP port (default 443)
#   --device AD      ilk cihazın adı, varsayılan "telefon" / first device name
#   --source         sürüm paketi yerine kaynaktan derle / build from source
#   --binary DOSYA   hazır gecit ikilisini kullan (çevrimdışı) / use a local binary
#   --accounts       hesaplar + web konsolu (herkes kendi ağını açar) / accounts + web console
#   --auto-cert      ücretsiz alan adı (IP.sslip.io) + Let's Encrypt sertifikası: uygulamalar
#                    parmak izi istemez, adres yalnızca alan adıdır (TCP 80 da açık olmalı)
#   --relay AD       bu sunucuyu bölgesel aktarıcı yap (ör. --relay Frankfurt) / make this a regional relay
#   --uninstall      kaldır (yapılandırma /etc/gecit'te kalır) / remove (keeps /etc/gecit)
#
# Tekrar çalıştırmak güvenlidir: yapılandırmaya ve cihazlara dokunmaz, programı günceller.
# Re-running is safe: it keeps the configuration and devices, and updates the program.
set -eu

REPO="ASLANBEY-1811/Gecit"
HOST=""
PORT=443
DEVICE="telefon"
SOURCE=0
BINARY=""
UNINSTALL=0
ACCOUNTS=0
RELAY=""
AUTOCERT=0
ETC=/etc/gecit
BIN=/usr/local/bin/gecit
UNIT=/etc/systemd/system/gecit.service

say() { printf '\033[1;36m›\033[0m %s\n' "$*"; }
ok() { printf '\033[1;32m✓\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST="${2:?}"; shift 2 ;;
    --port) PORT="${2:?}"; shift 2 ;;
    --device) DEVICE="${2:?}"; shift 2 ;;
    --source) SOURCE=1; shift ;;
    --binary) BINARY="${2:?}"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    --accounts) ACCOUNTS=1; shift ;;
    --relay) RELAY="${2:?}"; shift 2 ;;
    --auto-cert) AUTOCERT=1; shift ;;
    -h|--help) sed -n '2,16p' "$0" 2>/dev/null || true; exit 0 ;;
    *) die "bilinmeyen seçenek / unknown option: $1" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "root olarak çalıştırın / run as root:  curl -fsSL … | sudo sh"
[ "$(uname -s)" = Linux ] || die "sunucu yalnızca Linux'ta çalışır / the server runs on Linux only"
case "$PORT" in ''|*[!0-9]*) die "geçersiz port / invalid port: $PORT" ;; esac
[ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "geçersiz port / invalid port: $PORT"
case "$DEVICE" in ''|*[!A-Za-z0-9_-]*) die "cihaz adı yalnızca harf, rakam, - ve _ / device name: letters, digits, - and _" ;; esac
HAVE_SYSTEMD=0
[ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 && HAVE_SYSTEMD=1

RUNIT=/etc/systemd/system/gecit-relay.service
case "$RELAY" in *[!A-Za-z0-9_-]*) die "aktarıcı adı yalnızca harf, rakam, - ve _ / relay name: letters, digits, - and _" ;; esac

if [ "$UNINSTALL" -eq 1 ]; then
  if [ "$HAVE_SYSTEMD" -eq 1 ]; then systemctl disable --now gecit gecit-relay 2>/dev/null || true; fi
  rm -f "$UNIT" "$RUNIT" "$BIN"
  [ "$HAVE_SYSTEMD" -eq 1 ] && systemctl daemon-reload
  ok "Geçit kaldırıldı / removed. Yapılandırma / configuration: $ETC (silmek için / to delete: rm -rf $ETC)"
  exit 0
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  armv7*|armv6*) ARCH=arm ;;
  *) die "desteklenmeyen işlemci / unsupported CPU: $(uname -m)" ;;
esac

fetch() { # fetch URL [DOSYA]
  if command -v curl >/dev/null 2>&1; then
    if [ $# -eq 2 ]; then curl -fsSL --retry 3 -o "$2" "$1"; else curl -fsSL --retry 3 "$1"; fi
  elif command -v wget >/dev/null 2>&1; then
    if [ $# -eq 2 ]; then wget -q -O "$2" "$1"; else wget -q -O - "$1"; fi
  else
    die "curl ya da wget gerekli / curl or wget required"
  fi
}

sha_of() { sha256sum "$1" | cut -d' ' -f1; }

pkg_install() { # paket yöneticisinden kur / install from the package manager
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q "$@" >/dev/null
  elif command -v yum >/dev/null 2>&1; then yum install -y -q "$@" >/dev/null
  elif command -v apk >/dev/null 2>&1; then apk add -q "$@" >/dev/null
  elif command -v pacman >/dev/null 2>&1; then pacman -Sy --noconfirm "$@" >/dev/null
  elif command -v zypper >/dev/null 2>&1; then zypper -q install -y "$@" >/dev/null
  else return 1
  fi
}

# --- ön koşullar / prerequisites ---
if [ -z "$RELAY" ] && [ ! -c /dev/net/tun ]; then
  modprobe tun 2>/dev/null || true
  if [ ! -c /dev/net/tun ]; then
    mkdir -p /dev/net && mknod /dev/net/tun c 10 200 2>/dev/null && chmod 0666 /dev/net/tun || true
  fi
fi
[ -n "$RELAY" ] || [ -c /dev/net/tun ] || die "TUN aygıtı yok: VPS panelinden TUN/TAP'ı açın / TUN not available: enable TUN/TAP in your VPS panel"
if [ -z "$RELAY" ] && ! command -v iptables >/dev/null 2>&1; then
  say "iptables kuruluyor / installing iptables"
  pkg_install iptables || die "iptables kurulamadı / could not install iptables"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

# --- program / binary ---
get_release() {
  API=$(fetch "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null) || return 1
  URL=$(printf '%s' "$API" | grep -o "\"browser_download_url\": *\"[^\"]*-linux-$ARCH\.tar\.gz\"" | head -1 | sed 's/.*"\(https[^"]*\)"/\1/')
  SUMS=$(printf '%s' "$API" | grep -o '"browser_download_url": *"[^"]*SHA256SUMS"' | head -1 | sed 's/.*"\(https[^"]*\)"/\1/')
  [ -n "$URL" ] && [ -n "$SUMS" ] || return 1
  say "sürüm paketi indiriliyor / downloading release: ${URL##*/}"
  fetch "$URL" "$TMP/pkg.tar.gz" && fetch "$SUMS" "$TMP/SHA256SUMS" || return 1
  WANT=$(grep " ${URL##*/}\$" "$TMP/SHA256SUMS" | cut -d' ' -f1)
  [ -n "$WANT" ] && [ "$WANT" = "$(sha_of "$TMP/pkg.tar.gz")" ] || die "SHA256 doğrulaması başarısız / checksum mismatch: ${URL##*/}"
  ok "SHA256 doğrulandı / verified"
  tar -xzf "$TMP/pkg.tar.gz" -C "$TMP" && cp "$TMP"/gecit-*-linux-"$ARCH"/gecit "$TMP/gecit"
}

build_source() {
  GO=""
  if command -v go >/dev/null 2>&1; then
    V=$(go env GOVERSION 2>/dev/null | sed 's/^go//')
    MAJ=${V%%.*}; REST=${V#*.}; MIN=${REST%%.*}
    if [ "${MAJ:-0}" -gt 1 ] || { [ "${MAJ:-0}" -eq 1 ] && [ "${MIN:-0}" -ge 24 ]; }; then GO=go; fi
  fi
  if [ -z "$GO" ]; then
    GOV=$(fetch "https://go.dev/VERSION?m=text" | head -1)
    case "$GOV" in go1.*) ;; *) die "Go sürümü alınamadı / could not get Go version" ;; esac
    F="$GOV.linux-$ARCH.tar.gz"
    say "Go indiriliyor / downloading $F"
    fetch "https://dl.google.com/go/$F" "$TMP/go.tgz"
    WANT=$(fetch "https://dl.google.com/go/$F.sha256" | tr -d ' \n')
    [ "$WANT" = "$(sha_of "$TMP/go.tgz")" ] || die "Go SHA256 doğrulaması başarısız / checksum mismatch"
    tar -xzf "$TMP/go.tgz" -C "$TMP"
    GO="$TMP/go/bin/go"
  fi
  say "kaynak indiriliyor / downloading source ($REPO@main)"
  fetch "https://codeload.github.com/$REPO/tar.gz/refs/heads/main" "$TMP/src.tgz"
  mkdir -p "$TMP/src" && tar -xzf "$TMP/src.tgz" -C "$TMP/src" --strip-components=1
  say "derleniyor / building (1-2 dk / min)"
  (cd "$TMP/src" && HOME="$TMP" GOCACHE="$TMP/cache" GOPATH="$TMP/gopath" GOFLAGS=-mod=mod CGO_ENABLED=0 \
    "$GO" build -trimpath -ldflags "-s -w" -o "$TMP/gecit" .)
}

if [ -n "$BINARY" ]; then
  [ -f "$BINARY" ] || die "dosya yok / not found: $BINARY"
  cp "$BINARY" "$TMP/gecit"
elif [ "$SOURCE" -eq 1 ] || ! get_release; then
  [ "$SOURCE" -eq 1 ] || say "hazır sürüm bulunamadı, kaynaktan derlenecek / no release found, building from source"
  build_source
fi
chmod 0755 "$TMP/gecit"
"$TMP/gecit" version >/dev/null 2>&1 || die "indirilen program çalışmıyor / downloaded binary does not run"
UPDATE=0
[ -f "$BIN" ] && UPDATE=1
install -m 0755 "$TMP/gecit" "$BIN.new" && mv -f "$BIN.new" "$BIN"
ok "$("$BIN" version) → $BIN"

# --- aktarıcı kurulumu / relay install ---
if [ -n "$RELAY" ]; then
  mkdir -p "$ETC" && chmod 700 "$ETC"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow "$PORT/udp" >/dev/null && ok "ufw: $PORT/udp açık / open"
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd -q --permanent --add-port="$PORT/udp" && firewall-cmd -q --reload && ok "firewalld: $PORT/udp açık / open"
  fi
  if [ "$HAVE_SYSTEMD" -eq 1 ]; then
    cat > "$RUNIT" <<UNITEOF
[Unit]
Description=Geçit bölgesel aktarıcı / regional relay ($RELAY)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$BIN relay -listen :$PORT -name $RELAY -key $ETC/relay.key
Restart=always
RestartSec=3
DynamicUser=no
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
ProtectSystem=full
ReadWritePaths=$ETC
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
UNITEOF
    systemctl daemon-reload
    systemctl enable gecit-relay >/dev/null 2>&1
    if [ "$UPDATE" -eq 1 ]; then systemctl restart gecit-relay; else systemctl start gecit-relay; fi
    i=0
    while [ ! -s "$ETC/relay.key" ] && [ $i -lt 10 ]; do i=$((i + 1)); sleep 1; done
    systemctl is-active --quiet gecit-relay || { journalctl -u gecit-relay -n 20 --no-pager >&2 || true; die "aktarıcı başlamadı / relay did not start"; }
    ok "aktarıcı çalışıyor / relay running (systemctl status gecit-relay)"
  else
    say "systemd yok: elle başlatın / no systemd, start it with:  $BIN relay -listen :$PORT -name $RELAY -key $ETC/relay.key"
    [ -s "$ETC/relay.key" ] || { umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$ETC/relay.key"; echo >> "$ETC/relay.key"; }
  fi
  if [ -z "$HOST" ]; then
    for u in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
      HOST=$(fetch "$u" 2>/dev/null | tr -d ' \n\r' || true)
      case "$HOST" in *[!0-9.]*|'') HOST="" ;; *) break ;; esac
    done
    [ -n "$HOST" ] || HOST="BU_SUNUCUNUN_ADRESI"
  fi
  cat <<MSG

✓ Geçit aktarıcısı hazır / relay is ready: $RELAY

  • Bulut güvenlik duvarında UDP $PORT açık olmalı / your cloud firewall must allow UDP $PORT.
  • Ana sunucuda şunu çalıştırın / run this on the main server:

      sudo gecit addrelay -name $RELAY -addr $HOST:$PORT -secret $(cat "$ETC/relay.key" | tr -d ' \n') && sudo systemctl reload gecit

  Aktarıcı yalnızca uçtan uca şifreli paketleri iletir; içeriği göremez.
  The relay only forwards end-to-end encrypted packets; it cannot read them.
MSG
  exit 0
fi

# --- yapılandırma / configuration ---
if [ ! -f "$ETC/server.json" ]; then
  if [ -z "$HOST" ]; then
    for u in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
      HOST=$(fetch "$u" 2>/dev/null | tr -d ' \n\r' || true)
      case "$HOST" in *[!0-9.]*|'') HOST="" ;; *) break ;; esac
    done
    [ -n "$HOST" ] || die "genel IP algılanamadı; --host ile verin / could not detect public IP; pass --host"
    say "sunucu adresi / server address: $HOST"
  fi
  if [ "$AUTOCERT" -eq 1 ]; then
    case "$HOST" in *[!0-9.]*) ;; *) HOST="$(echo "$HOST" | tr . -).sslip.io"; say "alan adı / domain: $HOST" ;; esac
  fi
  SUBNET=10.8.0.0/24
  [ "$ACCOUNTS" -eq 1 ] && SUBNET=100.64.0.0/16 # çok sayıda hesap ve cihaz için geniş ağ
  "$BIN" init -dir "$ETC" -sni "$HOST" -listen ":$PORT" -subnet "$SUBNET" >/dev/null
  ok "yapılandırma oluşturuldu / configuration created: $ETC/server.json"
fi

if [ "$ACCOUNTS" -eq 1 ]; then
  "$BIN" accounts -config "$ETC/server.json" -on -open | head -3
fi

# Güncellemede port yapılandırmadan okunur / on update the port comes from the config
P=$(grep -o '"listen": *"[^"]*"' "$ETC/server.json" | head -1 | sed 's/.*:\([0-9]*\)"$/\1/')
[ -n "$P" ] && PORT=$P

# --- güvenlik duvarı / firewall ---
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow "$PORT/tcp" >/dev/null && ufw allow "$PORT/udp" >/dev/null && ok "ufw: $PORT/tcp+udp açık / open"
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd -q --permanent --add-port="$PORT/tcp" --add-port="$PORT/udp" && firewall-cmd -q --reload && ok "firewalld: $PORT/tcp+udp açık / open"
fi
# Oracle Cloud vb.: Ubuntu kalıbında iptables INPUT zinciri sonda REJECT ile gelir
if iptables -S INPUT 2>/dev/null | grep -q -- "-j REJECT"; then
  for proto in tcp udp; do
    iptables -C INPUT -p $proto --dport "$PORT" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p $proto --dport "$PORT" -j ACCEPT
  done
  if command -v netfilter-persistent >/dev/null 2>&1; then netfilter-persistent save >/dev/null 2>&1 || true
  elif [ -d /etc/iptables ]; then iptables-save > /etc/iptables/rules.v4; fi
  ok "iptables: $PORT/tcp+udp açık / open (kalıcı / persistent)"
fi

# --- Let's Encrypt (isteğe bağlı) ---
if [ "$AUTOCERT" -eq 1 ]; then
  CN=$(grep -o '"sni": *"[^"]*"' "$ETC/server.json" | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
  LE=/etc/letsencrypt/live/$CN
  if [ ! -s "$LE/fullchain.pem" ]; then
    if iptables -S INPUT 2>/dev/null | grep -q -- "-j REJECT"; then
      iptables -C INPUT -p tcp --dport 80 -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport 80 -j ACCEPT
      command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1 || true
    fi
    command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active" && ufw allow 80/tcp >/dev/null
    command -v certbot >/dev/null 2>&1 || { say "certbot kuruluyor / installing certbot"; pkg_install certbot || true; }
    if command -v certbot >/dev/null 2>&1; then
      say "Let's Encrypt sertifikası alınıyor / requesting certificate: $CN"
      certbot certonly --standalone --non-interactive --agree-tos --register-unsafely-without-email -d "$CN" >/dev/null 2>&1 || true
    fi
  fi
  if [ -s "$LE/fullchain.pem" ]; then
    "$BIN" setcert -config "$ETC/server.json" -cert "$LE/fullchain.pem" -key "$LE/privkey.pem" >/dev/null
    mkdir -p /etc/letsencrypt/renewal-hooks/deploy
    printf '#!/bin/sh\nsystemctl reload gecit 2>/dev/null || true\n' > /etc/letsencrypt/renewal-hooks/deploy/gecit.sh
    chmod 755 /etc/letsencrypt/renewal-hooks/deploy/gecit.sh
    ok "gerçek sertifika / real certificate: $CN (kendiliğinden yenilenir / auto-renews)"
  else
    say "sertifika alınamadı, kendinden imzalı sertifikayla devam (TCP 80 açık mı?) / could not get a certificate, keeping self-signed (is TCP 80 open?)"
  fi
fi

# --- servis / service ---
if [ "$HAVE_SYSTEMD" -eq 1 ]; then
  cat > "$UNIT" <<'UNITEOF'
[Unit]
Description=Geçit VPN sunucusu / server
Documentation=https://github.com/ASLANBEY-1811/Gecit
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/gecit server -config /etc/gecit/server.json
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=3
LimitNOFILE=65535
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
ProtectSystem=full
ReadWritePaths=/etc/gecit

[Install]
WantedBy=multi-user.target
UNITEOF
  systemctl daemon-reload
  systemctl enable gecit >/dev/null 2>&1
  if [ "$UPDATE" -eq 1 ]; then systemctl restart gecit; else systemctl start gecit; fi
  i=0
  while ! systemctl is-active --quiet gecit; do
    i=$((i + 1))
    [ $i -lt 10 ] || { journalctl -u gecit -n 20 --no-pager >&2 || true; die "servis başlamadı / service did not start"; }
    sleep 1
  done
  ok "servis çalışıyor / service running (systemctl status gecit)"
else
  say "systemd yok: elle başlatın / no systemd, start it with:  $BIN server -config $ETC/server.json"
fi

# --- ilk cihaz / first device ---
if [ "$ACCOUNTS" -eq 0 ] && ! grep -q '"token_sha256"' "$ETC/server.json"; then
  echo
  "$BIN" adduser -config "$ETC/server.json" -name "$DEVICE" | grep -v "systemctl reload"
  [ "$HAVE_SYSTEMD" -eq 1 ] && systemctl reload gecit
fi

ADDR=$(grep -o '"sni": *"[^"]*"' "$ETC/server.json" | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
i=0
while [ ! -s "$ETC/admin.key" ] && [ "$HAVE_SYSTEMD" -eq 1 ] && [ $i -lt 5 ]; do i=$((i + 1)); sleep 1; done
if [ -s "$ETC/admin.key" ]; then
  PANEL="http://127.0.0.1:7778/?key=$(cat "$ETC/admin.key")"
else
  PANEL="http://127.0.0.1:7778/?key=… (sunucu ilk açılışta $ETC/admin.key dosyasına yazar / written to $ETC/admin.key on first start)"
fi
cat <<MSG

$( [ "$UPDATE" -eq 1 ] && echo "✓ Geçit güncellendi / updated." || echo "✓ Geçit sunucusu hazır / server is ready." )

  • Bulut sağlayıcınızın güvenlik duvarında TCP $PORT ve UDP $PORT açık olmalı.
    Your cloud firewall must allow TCP $PORT and UDP $PORT.
  • Yeni cihaz / new device:   sudo gecit adduser -name dizustu && sudo systemctl reload gecit
  • Yönetim paneli / admin panel (kendi bilgisayarınızdan / from your computer):
      ssh -L 7778:127.0.0.1:7778 root@$ADDR
      $PANEL
  • Güncelleme / update: aynı komutu tekrar çalıştırın / run the same command again.
MSG
if grep -q '"enabled": *true' "$ETC/server.json" 2>/dev/null; then
  HP="$ADDR"; [ "$PORT" = 443 ] || HP="$ADDR:$PORT"
  LOGIN="$HP"
  if ! grep -q '"ca_cert": *true' "$ETC/server.json"; then
    FP=$("$BIN" pin -config "$ETC/server.json" 2>/dev/null || true)
    case "$FP" in [0-9a-f][0-9a-f]*) [ ${#FP} -eq 64 ] && LOGIN="$HP#$FP" ;; esac
  fi
  cat <<MSG2
  • Hesap konsolu / account console:  https://$HP/
  • Uygulamada "Hesapla giriş" / "Sign in with account" in the app:
      $LOGIN
MSG2
fi
