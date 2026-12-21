#!/bin/sh
# Geçit sunucu kurulumu / server install (Ubuntu, Debian, Fedora, Arch…)
# Kullanım / usage:  sudo ./install-server.sh vpn.alanadiniz.com   (veya sunucunun IP adresi)
set -eu
[ "$(id -u)" -eq 0 ] || { echo "root olarak çalıştırın / run as root (sudo)"; exit 1; }
HOST="${1:-}"
if [ -z "$HOST" ]; then
  HOST=$(curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null || true)
  [ -n "$HOST" ] || { echo "Kullanım / usage: $0 <alan-adı-veya-IP>"; exit 1; }
  echo "Sunucu adresi algılandı / detected: $HOST"
fi
DIR=$(cd "$(dirname "$0")" && pwd)
[ -c /dev/net/tun ] || { modprobe tun 2>/dev/null || true; }
[ -c /dev/net/tun ] || { echo "/dev/net/tun yok: VPS sağlayıcınızdan TUN'u etkinleştirmesini isteyin / TUN not available"; exit 1; }
command -v iptables >/dev/null || {
  echo "iptables kuruluyor / installing iptables…"
  (apt-get update -qq && apt-get install -y -qq iptables) 2>/dev/null || dnf install -y iptables 2>/dev/null || pacman -S --noconfirm iptables
}
install -m 0755 "$DIR/gecit" /usr/local/bin/gecit
if [ ! -f /etc/gecit/server.json ]; then
  /usr/local/bin/gecit init -dir /etc/gecit -sni "$HOST" -listen :443
fi
install -m 0644 "$DIR/gecit.service" /etc/systemd/system/gecit.service
systemctl daemon-reload
systemctl enable --now gecit
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw allow 443/tcp >/dev/null; ufw allow 443/udp >/dev/null
  echo "ufw: 443/tcp ve 443/udp açıldı / opened"
fi
sleep 1
systemctl --no-pager --lines=5 status gecit || true
KEY=$(cat /etc/gecit/admin.key 2>/dev/null || echo "?")
cat <<MSG

✓ Geçit sunucusu çalışıyor / server is running.

Bulut güvenlik duvarınızda TCP 443 ve UDP 443'ü açmayı unutmayın.
Remember to open TCP 443 and UDP 443 in your cloud firewall.

Cihaz ekleme / add a device:
  sudo gecit adduser -name telefon && sudo systemctl reload gecit

Yönetim paneli / admin panel (kendi bilgisayarınızdan / from your computer):
  ssh -L 7778:127.0.0.1:7778 kullanici@$HOST
  sonra tarayıcıda / then open:  http://127.0.0.1:7778/?key=$KEY
MSG
