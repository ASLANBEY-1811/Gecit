#!/bin/sh
# Geçit Docker başlangıcı: ilk açılışta yapılandırma + ilk cihaz (QR günlükte), sonra sunucu.
set -eu
ETC=/etc/gecit
PORT="${GECIT_PORT:-443}"
DEVICE="${GECIT_DEVICE:-telefon}"
[ -c /dev/net/tun ] || { echo "✗ /dev/net/tun yok: --device /dev/net/tun --cap-add NET_ADMIN ile çalıştırın"; exit 1; }
if [ ! -f "$ETC/server.json" ]; then
  HOST="${GECIT_HOST:-}"
  if [ -z "$HOST" ]; then
    for u in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
      HOST=$(wget -qO- -T 5 "$u" 2>/dev/null | tr -d ' \n\r' || true)
      case "$HOST" in *[!0-9.]*|'') HOST="" ;; *) break ;; esac
    done
    [ -n "$HOST" ] || { echo "✗ genel IP algılanamadı: GECIT_HOST ortam değişkenini verin / set GECIT_HOST"; exit 1; }
  fi
  gecit init -dir "$ETC" -sni "$HOST" -listen ":$PORT" >/dev/null
  echo "✓ yapılandırma oluşturuldu / configuration created ($HOST:$PORT)"
  gecit adduser -config "$ETC/server.json" -name "$DEVICE" | grep -v "systemctl reload"
  echo "Yeni cihaz / new device:  docker exec gecit gecit adduser -name dizustu && docker restart gecit"
fi
exec gecit server -config "$ETC/server.json"
