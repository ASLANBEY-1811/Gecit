#!/bin/sh
# Geçit masaüstü uygulamasını başlatır (TUN için yönetici izni gerekir).
DIR=$(cd "$(dirname "$0")" && pwd)
BIN="$DIR/gecit"; [ -x "$BIN" ] || BIN=gecit
if [ "$(id -u)" -ne 0 ]; then
  if command -v pkexec >/dev/null && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
    exec pkexec env SUDO_USER="$USER" DISPLAY="${DISPLAY:-}" XAUTHORITY="${XAUTHORITY:-}" WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-}" XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-}" GECIT_HOME="$HOME/.config/Gecit" "$BIN" app
  fi
  exec sudo GECIT_HOME="$HOME/.config/Gecit" "$BIN" app
fi
exec "$BIN" app
