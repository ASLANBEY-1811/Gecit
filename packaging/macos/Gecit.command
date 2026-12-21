#!/bin/sh
# Geçit'i başlatır (VPN arayüzü için yönetici parolası istenir).
DIR=$(cd "$(dirname "$0")" && pwd)
xattr -d com.apple.quarantine "$DIR/gecit" 2>/dev/null
echo "Geçit başlatılıyor / starting — Mac parolanız istenecek / you'll be asked for your Mac password."
exec sudo GECIT_HOME="$HOME/Library/Application Support/Gecit" SUDO_USER="$USER" "$DIR/gecit" app
