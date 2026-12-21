//go:build !linux

package main

import "errors"

func runServer(string) error {
	return errors.New("Geçit sunucusu yalnızca Linux'ta çalışır / the Geçit server runs on Linux only")
}
