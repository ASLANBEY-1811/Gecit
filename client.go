package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type tunnelInfo struct {
	Addr    netip.Prefix
	Gateway netip.Addr
	MTU     int
	DNS     netip.Addr
	Domain  string // MagicDNS alanı (ör. "gecit"); boşsa yok
	Routes  []netip.Prefix
}

var errAuth = errors.New("sunucu bağlantıyı reddetti (token geçersiz veya devre dışı)")

func tlsConfig(cfg *ClientConfig) *tls.Config {
	pin := strings.ToLower(cfg.PinSHA256)
	if pin == "" {
		// Sertifika gerçek bir CA'dan (ör. Let's Encrypt): standart zincir + ad doğrulaması.
		return &tls.Config{ServerName: cfg.SNI, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}
	}
	return &tls.Config{
		ServerName: cfg.SNI,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"},
		// Kendinden imzalı sertifika: CA zinciri yerine parmak izi doğrulanır.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("sunucu sertifika göndermedi")
			}
			got := certPin(cs.PeerCertificates[0].Raw)
			if len(pin) != 64 || subtle.ConstantTimeCompare([]byte(got), []byte(pin)) != 1 {
				return errPinMismatch
			}
			return nil
		},
	}
}

var errPinMismatch = errors.New("SERTİFİKA EŞLEŞMİYOR / CERTIFICATE MISMATCH — ortadaki adam saldırısı olabilir")

func dialTLS(ctx context.Context, addr string, cfg *ClientConfig) (net.Conn, error) {
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: handshakeTimeout, KeepAlive: 15 * time.Second}, Config: tlsConfig(cfg)}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*tls.Conn); ok {
		if nc, ok := tc.NetConn().(*net.TCPConn); ok {
			nc.SetNoDelay(true)
		}
	}
	return c, nil
}

// dialTunnel, sunucuya bağlanır, sertifikayı doğrular ve tünel el sıkışmasını yapar.
func dialTunnel(ctx context.Context, addr string, cfg *ClientConfig) (net.Conn, *bufio.Reader, *tunnelInfo, error) {
	c, err := dialTLS(ctx, addr, cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	host := cfg.SNI
	if host == "" {
		host = addr
	}
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Version: 13\r\nAuthorization: Bearer %s\r\n\r\n", tunnelPath, host, cfg.Token)
	br := bufio.NewReaderSize(c, 64*1024)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		c.Close()
		return nil, nil, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		c.Close()
		return nil, nil, nil, errAuth
	}
	info := &tunnelInfo{}
	if info.Addr, err = netip.ParsePrefix(resp.Header.Get("X-Tunnel-Addr")); err != nil {
		c.Close()
		return nil, nil, nil, fmt.Errorf("sunucu geçersiz adres gönderdi: %w", err)
	}
	info.Gateway, _ = netip.ParseAddr(resp.Header.Get("X-Tunnel-Gateway"))
	info.DNS, _ = netip.ParseAddr(resp.Header.Get("X-Tunnel-DNS"))
	if d := strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Tunnel-Domain"))); validName.MatchString(d) {
		info.Domain = d
	}
	info.MTU, _ = strconv.Atoi(resp.Header.Get("X-Tunnel-MTU"))
	if info.MTU < 576 || info.MTU > 9000 {
		info.MTU = 1400
	}
	for _, r := range strings.Split(resp.Header.Get("X-Tunnel-Routes"), ",") {
		if p, err := netip.ParsePrefix(strings.TrimSpace(r)); err == nil {
			info.Routes = append(info.Routes, p.Masked())
		}
	}
	c.SetDeadline(time.Time{})
	return c, br, info, nil
}

// pump, tek bir bağlantı boyunca paketleri taşır; bağlantı veya ctx bitince döner.
// out, TUN'dan okunan ve sunucuya gidecek paket kuyruğudur.
func pump(ctx context.Context, c net.Conn, br *bufio.Reader, dev Device, out chan []byte, rx *atomic.Uint64, intercept func([]byte) bool) error {
	done := make(chan struct{})
	werr := make(chan error, 1)
	go func() {
		werr <- frameWriter(bufio.NewWriterSize(c, 64*1024), out, done)
		c.Close()
	}()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer func() { stop(); close(done); c.Close() }()
	buf := make([]byte, maxPacket)
	for {
		c.SetReadDeadline(time.Now().Add(idleTimeout))
		n, err := readFrame(br, buf)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			select {
			case e := <-werr:
				if e != nil {
					return e
				}
			default:
			}
			return err
		}
		if n == 0 {
			continue
		}
		rx.Add(uint64(n))
		if intercept != nil && intercept(buf[:n]) {
			continue
		}
		if _, err := dev.Write(buf[:n]); err != nil {
			return fmt.Errorf("tun yazma: %w", err)
		}
	}
}

// tunReader, TUN'dan sürekli okur. Mesh eşine gidenler doğrudan UDP ile,
// diğerleri sunucu tüneli ile gönderilir; bağlantı yokken düşürülür.
func tunReader(dev Device, out chan []byte, mesh func() *Mesh, tx *atomic.Uint64) {
	buf := make([]byte, maxPacket)
	for {
		n, err := dev.Read(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		m := mesh()
		if m != nil {
			m.flt.recordOut(buf[:n]) // kendi başlattığımız akışların cevapları içeri alınabilsin
			if m.TrySend(buf[:n]) {
				tx.Add(uint64(n))
				continue
			}
		}
		p := getPkt(n)
		copy(p, buf[:n])
		select {
		case out <- p:
			tx.Add(uint64(n))
		default:
			putPkt(p)
		}
	}
}

// resolveServer, sunucu adını bir kez çözer (yeniden bağlanırken DNS tünelden
// geçmeye çalışıp takılmasın diye).
func resolveServer(server string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		return netip.AddrPort{}, err
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(a.Unmap(), uint16(p)), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip4", host)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, fmt.Errorf("%s çözülemedi: %v", host, err)
	}
	return netip.AddrPortFrom(ips[0].Unmap(), uint16(p)), nil
}
