package main

// MagicDNS: sunucu, tünel adresinde (ör. 10.8.0.1:53) DNS hizmeti verir.
//   <kullanıcı>.gecit  -> o cihazın tünel IP'si (ör. laptop.gecit -> 10.8.0.2)
//   sunucu.gecit / server.gecit -> sunucunun tünel IP'si
//   diğer her şey -> yapılandırılan üst DNS'e iletilir (sunucu üzerinden, gizli)

import (
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"time"
)

const dnsDomain = "gecit"

type dnsServer struct {
	srv      *Server
	listenIP netip.Addr
	upstream string // host:53
	subnet   netip.Prefix
	udp      *net.UDPConn
	tcp      *net.TCPListener
}

// parseQName, soru bölümündeki adı okur; adı (küçük harf, sonda nokta yok) ve
// soru bölümünün bittiği konumu döner.
func parseQName(msg []byte, off int) (string, int, error) {
	var labels []string
	for steps := 0; steps < 128; steps++ {
		if off >= len(msg) {
			return "", 0, errors.New("kısa")
		}
		l := int(msg[off])
		off++
		if l == 0 {
			return strings.ToLower(strings.Join(labels, ".")), off, nil
		}
		if l&0xC0 != 0 || off+l > len(msg) { // sorularda sıkıştırma beklenmez
			return "", 0, errors.New("geçersiz ad")
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
	}
	return "", 0, errors.New("çok uzun")
}

// lookup: .gecit adını IP'ye çevirir.
func (d *dnsServer) lookup(name string, from netip.Addr) (netip.Addr, bool) {
	host, ok := strings.CutSuffix(name, "."+dnsDomain)
	if !ok || host == "" {
		return netip.Addr{}, false
	}
	if host == "sunucu" || host == "server" {
		return d.srv.gw.Addr(), true
	}
	t := d.srv.tenants.Load()
	if n := t.network(from); n != "" {
		a, ok := t.names[n][host] // hesap ağı: yalnızca kendi cihazları
		return a, ok
	}
	for _, u := range d.srv.store.Get().Users {
		if !u.Disabled && u.Network == "" && strings.EqualFold(u.Name, host) {
			if a, err := netip.ParseAddr(u.IP); err == nil {
				return a, true
			}
		}
	}
	return netip.Addr{}, false
}

// answerLocal: .gecit sorgusuysa yanıtı üretir; değilse nil döner.
func (d *dnsServer) answerLocal(q []byte, from netip.Addr) []byte {
	if len(q) < 12 || q[2]&0x80 != 0 || binary.BigEndian.Uint16(q[4:6]) != 1 {
		return nil
	}
	name, end, err := parseQName(q, 12)
	if err != nil || end+4 > len(q) {
		return nil
	}
	if name != dnsDomain && !strings.HasSuffix(name, "."+dnsDomain) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(q[end : end+2])
	resp := make([]byte, 0, end+4+16)
	resp = append(resp, q[:end+4]...)        // başlık + soru
	resp[2] = 0x84 | (q[2] & 0x01)           // QR, AA, RD'yi koru
	resp[3] = 0x80                           // RA, RCODE=0
	binary.BigEndian.PutUint16(resp[6:], 0)  // ANCOUNT
	binary.BigEndian.PutUint16(resp[8:], 0)  // NSCOUNT
	binary.BigEndian.PutUint16(resp[10:], 0) // ARCOUNT
	ip, ok := d.lookup(name, from)
	if !ok {
		resp[3] |= 3 // NXDOMAIN
		return resp
	}
	if qtype == 1 || qtype == 255 { // A veya ANY
		binary.BigEndian.PutUint16(resp[6:], 1)
		a := ip.As4()
		resp = append(resp, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		resp = append(resp, a[:]...)
	}
	return resp // AAAA vb.: NOERROR, yanıt yok
}

func (d *dnsServer) forward(q []byte, network string) ([]byte, error) {
	c, err := net.DialTimeout(network, d.upstream, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if network == "udp" {
		if _, err := c.Write(q); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if n < 2 || buf[0] != q[0] || buf[1] != q[1] {
			return nil, errors.New("kimlik uyuşmuyor")
		}
		return buf[:n], nil
	}
	pre := []byte{byte(len(q) >> 8), byte(len(q))}
	if _, err := c.Write(append(pre, q...)); err != nil {
		return nil, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(lb[:]))
	_, err = io.ReadFull(c, resp)
	return resp, err
}

func (d *dnsServer) allowed(a netip.Addr) bool { return d.subnet.Contains(a.Unmap()) }

func (d *dnsServer) serveUDP() {
	buf := make([]byte, 4096)
	for {
		n, src, err := d.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if !d.allowed(src.Addr()) || n < 12 {
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		if r := d.answerLocal(q, src.Addr()); r != nil {
			d.udp.WriteToUDPAddrPort(r, src)
			continue
		}
		go func() {
			if r, err := d.forward(q, "udp"); err == nil {
				d.udp.WriteToUDPAddrPort(r, src)
			}
		}()
	}
}

func (d *dnsServer) serveTCP() {
	for {
		c, err := d.tcp.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go func() {
			defer c.Close()
			ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
			if err != nil || !d.allowed(ap.Addr()) {
				return
			}
			for {
				c.SetDeadline(time.Now().Add(10 * time.Second))
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(c, q); err != nil || len(q) < 12 {
					return
				}
				r := d.answerLocal(q, ap.Addr())
				if r == nil {
					if r, err = d.forward(q, "tcp"); err != nil {
						return
					}
				}
				if _, err := c.Write(append([]byte{byte(len(r) >> 8), byte(len(r))}, r...)); err != nil {
					return
				}
			}
		}()
	}
}

// startDNS, tünel IP'sinde DNS'i başlatır.
func startDNS(s *Server, upstream string) (*dnsServer, error) {
	cfg := s.store.Get()
	ip := s.gw.Addr()
	if upstream == "" || upstream == ip.String() {
		upstream = "1.1.1.1"
	}
	d := &dnsServer{srv: s, listenIP: ip, upstream: net.JoinHostPort(upstream, "53"),
		subnet: netip.MustParsePrefix(cfg.Subnet).Masked()}
	addr := netip.AddrPortFrom(ip, 53)
	u, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	t, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		u.Close()
		return nil, err
	}
	d.udp, d.tcp = u, t
	go d.serveUDP()
	go d.serveTCP()
	log.Printf("MagicDNS: %s (*.%s), üst DNS / upstream %s", addr, dnsDomain, d.upstream)
	return d, nil
}

func (d *dnsServer) Close() {
	d.udp.Close()
	d.tcp.Close()
}
