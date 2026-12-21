package main

// Tünel protokolü
//
// 1. İstemci, sunucuya TLS 1.3 ile bağlanır (port 443, normal HTTPS gibi görünür).
//    İstemci sunucu sertifikasını SHA-256 parmak izi ile doğrular (pinning).
// 2. TLS içinde istemci, WebSocket yükseltmesine benzeyen bir HTTP isteği gönderir:
//      GET /ws HTTP/1.1  +  Authorization: Bearer <token>
// 3. Token geçerliyse sunucu "101 Switching Protocols" döner ve atanan IP'yi
//    X-Tunnel-* başlıklarında bildirir. Geçersizse sıradan bir web sunucusu gibi
//    404 / karşılama sayfası döner (aktif taramaya karşı gizlenme).
// 4. Sonrasında her iki yönde çerçeveler akar:
//      [2 bayt uzunluk, big-endian][IP paketi]
//    Uzunluk 0 = canlı tutma (keepalive) çerçevesi.

import (
	"bufio"
	"errors"
	"io"
	"net/netip"
	"time"
)

const (
	tunnelPath        = "/ws"
	keepaliveInterval = 20 * time.Second
	idleTimeout       = 75 * time.Second
	handshakeTimeout  = 10 * time.Second
	maxPacket         = 65535
	queueLen          = 1024
)

var errFrameTooBig = errors.New("çerçeve çok büyük")

// Paket tamponu havuzu: paket başına bellek ayırmayı ortadan kaldırır
// (kanal tabanlı serbest liste; sync.Pool'un aksine dilim için ayırma yapmaz).
const pktBufSize = 2048

var pktFree = make(chan []byte, 8192)

func getPkt(n int) []byte {
	if n <= pktBufSize {
		select {
		case b := <-pktFree:
			return b[:n]
		default:
			return make([]byte, n, pktBufSize)
		}
	}
	return make([]byte, n)
}

func putPkt(b []byte) {
	if cap(b) == pktBufSize {
		select {
		case pktFree <- b[:0]:
		default:
		}
	}
}

func writeFrame(w *bufio.Writer, p []byte) error {
	if len(p) > maxPacket {
		return errFrameTooBig
	}
	// WriteByte: başlık için bellek ayrılmaz.
	if err := w.WriteByte(byte(len(p) >> 8)); err != nil {
		return err
	}
	if err := w.WriteByte(byte(len(p))); err != nil {
		return err
	}
	_, err := w.Write(p)
	return err
}

// readFrame buf içine bir çerçeve okur; keepalive için n=0 döner.
func readFrame(r *bufio.Reader, buf []byte) (int, error) {
	hi, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	lo, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	n := int(hi)<<8 | int(lo)
	if n > len(buf) {
		return 0, errFrameTooBig
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return 0, err
	}
	return n, nil
}

// frameWriter, kuyruktaki paketleri toplu yazar ve boşta keepalive gönderir.
// done kapanınca veya yazma hatasında döner.
func frameWriter(w *bufio.Writer, out <-chan []byte, done <-chan struct{}) error {
	t := time.NewTicker(keepaliveInterval)
	defer t.Stop()
	for {
		select {
		case <-done:
			return nil
		case p := <-out:
			err := writeFrame(w, p)
			putPkt(p)
			if err != nil {
				return err
			}
			// Kuyrukta bekleyenleri aynı TLS kaydında gönder.
			for len(out) > 0 && w.Buffered() < 48*1024 {
				q := <-out
				err := writeFrame(w, q)
				putPkt(q)
				if err != nil {
					return err
				}
			}
			if err := w.Flush(); err != nil {
				return err
			}
		case <-t.C:
			if err := writeFrame(w, nil); err != nil {
				return err
			}
			if err := w.Flush(); err != nil {
				return err
			}
		}
	}
}

// IPv4 başlık yardımcıları
func ipv4Src(p []byte) (netip.Addr, bool) {
	if len(p) < 20 || p[0]>>4 != 4 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte(p[12:16])), true
}

func ipv4Dst(p []byte) (netip.Addr, bool) {
	if len(p) < 20 || p[0]>>4 != 4 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte(p[16:20])), true
}

// Device, TUN arayüzünün soyutlaması (testlerde sahte cihaz kullanılır).
type Device interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Close() error
}
