#!/bin/sh
# Tüm platformlar için Geçit paketlerini dist/ altına üretir.
set -eu
cd "$(dirname "$0")"
V=$(grep 'const version' main.go | cut -d'"' -f2)
rm -rf dist && mkdir -p dist
build() { # os arch
  n=gecit-$V-$1-$2; d=dist/$n; mkdir -p $d
  ext=""; [ "$1" = windows ] && ext=.exe
  CGO_ENABLED=0 GOOS=$1 GOARCH=$2 go build -trimpath -ldflags "-s -w" -o $d/gecit$ext .
  cp README.md web/icon.svg $d/
  case $1 in
    linux)   cp packaging/linux/* $d/ ;;
    windows) cp packaging/windows/Gecit.cmd $d/ ;;
    darwin)  cp packaging/macos/Gecit.command $d/ ;;
  esac
  (cd dist && if [ "$1" = linux ]; then tar czf $n.tar.gz $n; else zip -qr $n.zip $n; fi && rm -rf $n)
  echo "  $n"
}
build linux amd64; build linux arm64; build linux arm
build windows amd64; build windows arm64
build darwin arm64; build darwin amd64
git ls-files -z 2>/dev/null | xargs -0 zip -q dist/gecit-$V-kaynak-source.zip 2>/dev/null || zip -qr dist/gecit-$V-kaynak-source.zip . -x 'dist/*' '.git/*' gecit
(cd dist && sha256sum * > SHA256SUMS)
