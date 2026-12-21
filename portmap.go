package main

// Modemde otomatik port açma: NAT-PMP (RFC 6886), PCP (RFC 6887) ve UPnP IGD.
// Mesh UDP portu modemde açılınca, iki cihaz da NAT arkasında olsa bile
// doğrudan bağlantı çok daha sık kurulur (sıkı NAT'larda bile).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	pmpPort      = 5351
	mapLifetime  = 2 * time.Hour
	pmpTimeout   = 1500 * time.Millisecond
	upnpTimeout  = 2 * time.Second
	ssdpAddr     = "239.255.255.250:1900"
	mapDescGecit = "Gecit"
)

// portMapping: modemde açılmış bir port.
type portMapping struct {
	Method   string         // "NAT-PMP", "PCP", "UPnP"
	External netip.AddrPort // dışarıdan erişilecek adres
	Lifetime time.Duration
	release  func()
}

type portMapper struct {
	gateway netip.Addr
	localIP netip.Addr
	port    uint16
	bind    func(*net.UDPConn) // tam tünelde soketleri fiziksel arayüze bağlamak için
	ssdpTo  string             // test için değiştirilebilir
	httpc   *http.Client
	mu      sync.Mutex
	current *portMapping
}

func newPortMapper(gw, local netip.Addr, port uint16) *portMapper {
	return &portMapper{gateway: gw, localIP: local, port: port, ssdpTo: ssdpAddr,
		httpc: &http.Client{Timeout: upnpTimeout, Transport: &http.Transport{Proxy: nil}}}
}

func (p *portMapper) udp(to string) (*net.UDPConn, *net.UDPAddr, error) {
	ra, err := net.ResolveUDPAddr("udp4", to)
	if err != nil {
		return nil, nil, err
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: p.localIP.AsSlice()})
	if err != nil {
		c, err = net.ListenUDP("udp4", nil)
		if err != nil {
			return nil, nil, err
		}
	}
	if p.bind != nil {
		p.bind(c)
	}
	return c, ra, nil
}

// exchange: tek istek gönderip cevap bekler (yeniden denemeli).
func (p *portMapper) exchange(req []byte, check func([]byte) bool) ([]byte, error) {
	c, ra, err := p.udp(net.JoinHostPort(p.gateway.String(), strconv.Itoa(pmpPort)))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	buf := make([]byte, 1100)
	deadline := time.Now().Add(pmpTimeout)
	for wait := 250 * time.Millisecond; time.Now().Before(deadline); wait *= 2 {
		c.WriteToUDP(req, ra)
		c.SetReadDeadline(time.Now().Add(min(wait, time.Until(deadline))))
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				break
			}
			if from.IP.Equal(ra.IP) && check(buf[:n]) {
				return buf[:n], nil
			}
		}
	}
	return nil, errors.New("cevap yok")
}

// ---- NAT-PMP ----

func (p *portMapper) natPMP() (*portMapping, error) {
	// Kısa hata cevaplarını da kabul et: PCP modemleri v0'a "sürüm desteklenmiyor" der.
	resp, err := p.exchange([]byte{0, 0}, func(b []byte) bool { return len(b) >= 4 && b[1] == 128 })
	if err != nil {
		return nil, err
	}
	if rc := binary.BigEndian.Uint16(resp[2:4]); rc != 0 || len(resp) < 12 || resp[0] != 0 {
		return nil, fmt.Errorf("NAT-PMP desteklenmiyor (kod %d)", rc)
	}
	ext := netip.AddrFrom4([4]byte(resp[8:12]))
	mapReq := func(life uint32) []byte {
		r := make([]byte, 12)
		r[1] = 1 // UDP
		binary.BigEndian.PutUint16(r[4:], p.port)
		binary.BigEndian.PutUint16(r[6:], p.port)
		binary.BigEndian.PutUint32(r[8:], life)
		return r
	}
	resp, err = p.exchange(mapReq(uint32(mapLifetime.Seconds())), func(b []byte) bool {
		return len(b) >= 16 && b[0] == 0 && b[1] == 129 && binary.BigEndian.Uint16(b[8:10]) == p.port
	})
	if err != nil {
		return nil, err
	}
	if rc := binary.BigEndian.Uint16(resp[2:4]); rc != 0 {
		return nil, fmt.Errorf("NAT-PMP eşleme hata kodu %d", rc)
	}
	extPort := binary.BigEndian.Uint16(resp[10:12])
	life := time.Duration(binary.BigEndian.Uint32(resp[12:16])) * time.Second
	if !ext.IsValid() || ext.IsUnspecified() || extPort == 0 {
		return nil, errors.New("NAT-PMP geçersiz cevap")
	}
	return &portMapping{Method: "NAT-PMP", External: netip.AddrPortFrom(ext, extPort), Lifetime: life,
		release: func() { p.exchange(mapReq(0), func(b []byte) bool { return len(b) >= 16 && b[1] == 129 }) }}, nil
}

// ---- PCP ----

func (p *portMapper) pcp() (*portMapping, error) {
	nonce := make([]byte, 12)
	rand.Read(nonce)
	mapReq := func(life uint32) []byte {
		r := make([]byte, 60)
		r[0], r[1] = 2, 1 // sürüm 2, MAP
		binary.BigEndian.PutUint32(r[4:], life)
		ip := p.localIP.As16() // IPv4-eşlemeli
		copy(r[8:24], ip[:])
		copy(r[24:36], nonce)
		r[36] = 17 // UDP
		binary.BigEndian.PutUint16(r[40:], p.port)
		binary.BigEndian.PutUint16(r[42:], p.port)
		r[54], r[55] = 0xff, 0xff // önerilen dış IP ::ffff:0.0.0.0
		return r
	}
	resp, err := p.exchange(mapReq(uint32(mapLifetime.Seconds())), func(b []byte) bool {
		return len(b) >= 60 && b[0] == 2 && b[1] == 0x81 && bytes.Equal(b[24:36], nonce)
	})
	if err != nil {
		return nil, err
	}
	if resp[3] != 0 {
		return nil, fmt.Errorf("PCP sonuç kodu %d", resp[3])
	}
	life := time.Duration(binary.BigEndian.Uint32(resp[4:8])) * time.Second
	extPort := binary.BigEndian.Uint16(resp[42:44])
	ext := netip.AddrFrom16([16]byte(resp[44:60])).Unmap()
	if !ext.Is4() || ext.IsUnspecified() || extPort == 0 {
		return nil, errors.New("PCP geçersiz cevap")
	}
	return &portMapping{Method: "PCP", External: netip.AddrPortFrom(ext, extPort), Lifetime: life,
		release: func() { p.exchange(mapReq(0), func(b []byte) bool { return len(b) >= 60 && b[1] == 0x81 }) }}, nil
}

// ---- UPnP IGD ----

type upnpService struct {
	Type    string `xml:"serviceType"`
	Control string `xml:"controlURL"`
}

type upnpDevice struct {
	Services []upnpService `xml:"serviceList>service"`
	Devices  []upnpDevice  `xml:"deviceList>device"`
}

func (d *upnpDevice) find() (upnpService, bool) {
	for _, s := range d.Services {
		if strings.Contains(s.Type, ":WANIPConnection:") || strings.Contains(s.Type, ":WANPPPConnection:") {
			return s, true
		}
	}
	for i := range d.Devices {
		if s, ok := d.Devices[i].find(); ok {
			return s, true
		}
	}
	return upnpService{}, false
}

// ssdpDiscover: ağ geçidinin UPnP açıklama adresini bulur.
func (p *portMapper) ssdpDiscover() (string, error) {
	c, ra, err := p.udp(p.ssdpTo)
	if err != nil {
		return "", err
	}
	defer c.Close()
	msg := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n" +
		"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
	c.SetDeadline(time.Now().Add(upnpTimeout))
	for i := 0; i < 2; i++ {
		c.WriteToUDP([]byte(msg), ra)
	}
	buf := make([]byte, 2048)
	for {
		n, from, err := c.ReadFromUDP(buf)
		if err != nil {
			return "", errors.New("UPnP ağ geçidi bulunamadı")
		}
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(buf[:n])), nil)
		if err != nil {
			continue
		}
		loc := resp.Header.Get("Location")
		u, err := url.Parse(loc)
		if err != nil || u.Scheme != "http" {
			continue
		}
		// Güvenlik: yalnızca cevabı gönderen cihazın kendi adresine bağlan.
		if h := u.Hostname(); net.ParseIP(h) == nil || !net.ParseIP(h).Equal(from.IP) {
			continue
		}
		return loc, nil
	}
}

func (p *portMapper) soap(ctrl, svc, action, args string) ([]byte, error) {
	body := `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" ` +
		`s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:` + action + ` xmlns:u="` + svc + `">` +
		args + `</u:` + action + `></s:Body></s:Envelope>`
	req, _ := http.NewRequest("POST", ctrl, strings.NewReader(body))
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+svc+"#"+action+`"`)
	resp, err := p.httpc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("UPnP %s: %s", action, resp.Status)
	}
	return b, nil
}

func xmlTag(b []byte, tag string) string {
	s := string(b)
	i := strings.Index(s, "<"+tag+">")
	j := strings.Index(s, "</"+tag+">")
	if i < 0 || j < i {
		return ""
	}
	return strings.TrimSpace(s[i+len(tag)+2 : j])
}

func (p *portMapper) upnp() (*portMapping, error) {
	loc, err := p.ssdpDiscover()
	if err != nil {
		return nil, err
	}
	resp, err := p.httpc.Get(loc)
	if err != nil {
		return nil, err
	}
	var root struct {
		URLBase string     `xml:"URLBase"`
		Device  upnpDevice `xml:"device"`
	}
	err = xml.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&root)
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("UPnP açıklaması okunamadı: %w", err)
	}
	svc, ok := root.Device.find()
	if !ok {
		return nil, errors.New("UPnP WAN hizmeti yok")
	}
	base, _ := url.Parse(loc)
	if root.URLBase != "" {
		if b, err := url.Parse(root.URLBase); err == nil {
			base = b
		}
	}
	cu, err := base.Parse(svc.Control)
	if err != nil || cu.Hostname() != base.Hostname() {
		return nil, errors.New("UPnP denetim adresi geçersiz")
	}
	ctrl := cu.String()
	b, err := p.soap(ctrl, svc.Type, "GetExternalIPAddress", "")
	if err != nil {
		return nil, err
	}
	ext, err := netip.ParseAddr(xmlTag(b, "NewExternalIPAddress"))
	if err != nil || !ext.Is4() {
		return nil, errors.New("UPnP dış IP alınamadı")
	}
	port := strconv.Itoa(int(p.port))
	args := "<NewRemoteHost></NewRemoteHost><NewExternalPort>" + port + "</NewExternalPort><NewProtocol>UDP</NewProtocol>" +
		"<NewInternalPort>" + port + "</NewInternalPort><NewInternalClient>" + p.localIP.String() + "</NewInternalClient>" +
		"<NewEnabled>1</NewEnabled><NewPortMappingDescription>" + mapDescGecit + "</NewPortMappingDescription>" +
		"<NewLeaseDuration>" + strconv.Itoa(int(mapLifetime.Seconds())) + "</NewLeaseDuration>"
	if _, err := p.soap(ctrl, svc.Type, "AddPortMapping", args); err != nil {
		// Bazı modemler yalnızca süresiz eşlemeyi kabul eder.
		args = strings.Replace(args, "<NewLeaseDuration>"+strconv.Itoa(int(mapLifetime.Seconds())), "<NewLeaseDuration>0", 1)
		if _, err := p.soap(ctrl, svc.Type, "AddPortMapping", args); err != nil {
			return nil, err
		}
	}
	del := "<NewRemoteHost></NewRemoteHost><NewExternalPort>" + port + "</NewExternalPort><NewProtocol>UDP</NewProtocol>"
	return &portMapping{Method: "UPnP", External: netip.AddrPortFrom(ext, p.port), Lifetime: mapLifetime,
		release: func() { p.soap(ctrl, svc.Type, "DeletePortMapping", del) }}, nil
}

// Map: sırayla NAT-PMP, PCP ve UPnP dener; ilk başarılıyı döner.
func (p *portMapper) Map() (*portMapping, error) {
	var errs []string
	for _, try := range []func() (*portMapping, error){p.natPMP, p.pcp, p.upnp} {
		m, err := try()
		if err == nil {
			if m.External.Addr().IsPrivate() {
				// Modemin dış adresi de özel: çift NAT (ör. operatör CGNAT) — işe yaramaz.
				if m.release != nil {
					m.release()
				}
				return nil, fmt.Errorf("%s: modemin dış adresi özel ağda (%s), çift NAT", m.Method, m.External.Addr())
			}
			p.mu.Lock()
			p.current = m
			p.mu.Unlock()
			return m, nil
		}
		errs = append(errs, err.Error())
	}
	return nil, errors.New(strings.Join(errs, "; "))
}

// Release: modemdeki eşlemeyi kaldırır.
func (p *portMapper) Release() {
	p.mu.Lock()
	m := p.current
	p.current = nil
	p.mu.Unlock()
	if m != nil && m.release != nil {
		m.release()
	}
}

// run: eşlemeyi kurar, süresi yarılandıkça yeniler; ctx bitince kaldırır.
func (p *portMapper) run(ctx context.Context, onChange func(netip.AddrPort, string)) {
	defer func() {
		p.mu.Lock()
		has := p.current != nil
		p.mu.Unlock()
		if has {
			p.Release()
		}
	}()
	retry := 30 * time.Second
	var last netip.AddrPort
	for {
		// Eşleme denemesi ayrı yürür: kapanış, süren bir denemeyi beklemesin.
		type res struct {
			m   *portMapping
			err error
		}
		ch := make(chan res, 1)
		go func() { m, err := p.Map(); ch <- res{m, err} }()
		var m *portMapping
		var err error
		select {
		case <-ctx.Done():
			go func() { // geç gelen başarılı eşlemeyi de kaldır
				if r := <-ch; r.err == nil {
					p.Release()
				}
			}()
			return
		case r := <-ch:
			m, err = r.m, r.err
		}
		wait := retry
		if err == nil {
			if m.External != last {
				onChange(m.External, m.Method)
				last = m.External
			}
			wait = max(m.Lifetime/2, time.Minute)
		} else if last.IsValid() {
			onChange(netip.AddrPort{}, "")
			last = netip.AddrPort{}
			wait = retry
		} else {
			wait = 10 * time.Minute // modem desteklemiyor: seyrek dene
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
