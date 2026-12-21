package main

// Erişim kuralları (ACL).
//
// server.json:
//   "acl": {
//     "groups": { "aile": ["anne", "baba"] },
//     "rules": [
//       { "from": ["group:aile"], "to": ["nas:22,80,443", "internet"] },
//       { "from": ["telefon"],    "to": ["*:*"] },
//       { "from": ["konuk"],      "to": ["internet"] }
//     ]
//   }
//
// "acl" yoksa her şey serbesttir (eski davranış). Varsa: kurallarda izin
// verilmeyen her şey yasaktır. Hedefler: "<kullanıcı|group:ad|*>:<portlar|*>",
// "sunucu:<portlar>" (sunucunun kendisi), "internet" (VPN ağı dışı her yer).
// Cevap paketleri bağlantı takibiyle otomatik geçer. Sunucu DNS'i (53) ve ping
// her zaman serbesttir.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ACLConfig struct {
	Groups map[string][]string `json:"groups,omitempty"`
	Rules  []ACLRuleConfig     `json:"rules"`
}

type ACLRuleConfig struct {
	From []string `json:"from"`
	To   []string `json:"to"`
}

type portRange struct{ lo, hi uint16 }

// aclTarget: derlenmiş hedef. IPs nil ise "tüm cihazlar".
type aclTarget struct {
	IPs      []netip.Addr   `json:"ips,omitempty"`
	Nets     []netip.Prefix `json:"nets,omitempty"` // ör. 192.168.1.0/24 (alt ağ yönlendiricileri)
	Any      bool           `json:"any,omitempty"`
	Internet bool           `json:"internet,omitempty"`
	Ports    string         `json:"ports,omitempty"` // "" = tümü
	ports    []portRange
}

type aclRule struct {
	From    []netip.Addr `json:"from,omitempty"`
	AnyFrom bool         `json:"any_from,omitempty"`
	To      []aclTarget  `json:"to"`
}

// ACL: IP düzeyinde derlenmiş kurallar (cihazlara da bu biçimde gönderilir).
type ACL struct {
	Rules  []aclRule      `json:"rules"`
	Subnet netip.Prefix   `json:"subnet"`
	GW     netip.Addr     `json:"gw"`
	Routes []netip.Prefix `json:"routes,omitempty"` // paylaşılan yerel ağlar ("internet" sayılmaz)
}

func (a *ACL) inRoutes(ip netip.Addr) bool {
	for _, p := range a.Routes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (t *aclTarget) netContains(ip netip.Addr) bool {
	for _, p := range t.Nets {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func parsePorts(s string) ([]portRange, error) {
	if s == "" || s == "*" {
		return nil, nil
	}
	var out []portRange
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		lo, hi, isRange := strings.Cut(p, "-")
		a, err := strconv.ParseUint(lo, 10, 16)
		if err != nil || a == 0 {
			return nil, fmt.Errorf("geçersiz port %q", p)
		}
		b := a
		if isRange {
			if b, err = strconv.ParseUint(hi, 10, 16); err != nil || b < a {
				return nil, fmt.Errorf("geçersiz port aralığı %q", p)
			}
		}
		out = append(out, portRange{uint16(a), uint16(b)})
	}
	return out, nil
}

// compileACL: adları IP'lere çevirir. users: ad -> IP.
func compileACL(c *ACLConfig, users map[string]netip.Addr, subnet netip.Prefix, gw netip.Addr) (*ACL, error) {
	if c == nil {
		return nil, nil
	}
	lower := map[string]netip.Addr{}
	for n, ip := range users {
		lower[strings.ToLower(n)] = ip
	}
	resolve := func(name string) ([]netip.Addr, bool, error) {
		name = strings.ToLower(strings.TrimSpace(name))
		switch {
		case name == "*":
			return nil, true, nil
		case name == "sunucu" || name == "server":
			return []netip.Addr{gw}, false, nil
		case strings.HasPrefix(name, "group:"):
			g, ok := c.Groups[strings.TrimPrefix(name, "group:")]
			if !ok {
				for k, v := range c.Groups { // grup adında büyük/küçük harf duyarsız
					if strings.EqualFold(k, strings.TrimPrefix(name, "group:")) {
						g, ok = v, true
					}
				}
			}
			if !ok {
				return nil, false, fmt.Errorf("bilinmeyen grup %q", name)
			}
			var ips []netip.Addr
			for _, m := range g {
				if ip, ok := lower[strings.ToLower(m)]; ok {
					ips = append(ips, ip)
				}
			}
			return ips, false, nil
		default:
			if ip, ok := lower[name]; ok {
				return []netip.Addr{ip}, false, nil
			}
			return nil, false, nil // silinmiş kullanıcı: kuralda yok sayılır
		}
	}
	a := &ACL{Subnet: subnet, GW: gw}
	for i, r := range c.Rules {
		var rule aclRule
		for _, f := range r.From {
			ips, any, err := resolve(f)
			if err != nil {
				return nil, fmt.Errorf("kural %d: %w", i+1, err)
			}
			rule.AnyFrom = rule.AnyFrom || any
			rule.From = append(rule.From, ips...)
		}
		for _, t := range r.To {
			t = strings.TrimSpace(t)
			if strings.EqualFold(t, "internet") {
				rule.To = append(rule.To, aclTarget{Internet: true})
				continue
			}
			ci := strings.LastIndex(t, ":")
			if ci <= 0 {
				return nil, fmt.Errorf("kural %d: hedef %q 'ad:portlar' biçiminde olmalı (ör. nas:22 veya *:*)", i+1, t)
			}
			var nets []netip.Prefix
			var ips []netip.Addr
			var any bool
			if strings.Contains(t[:ci], "/") { // CIDR hedef: 192.168.1.0/24:80
				pfx, err := netip.ParsePrefix(t[:ci])
				if err != nil || !pfx.Addr().Is4() {
					return nil, fmt.Errorf("kural %d: geçersiz ağ %q", i+1, t[:ci])
				}
				nets = []netip.Prefix{pfx.Masked()}
			} else {
				var err error
				if ips, any, err = resolve(t[:ci]); err != nil {
					return nil, fmt.Errorf("kural %d: %w", i+1, err)
				}
			}
			pr, err := parsePorts(t[ci+1:])
			if err != nil {
				return nil, fmt.Errorf("kural %d: %w", i+1, err)
			}
			ps := t[ci+1:]
			if ps == "*" {
				ps = ""
			}
			rule.To = append(rule.To, aclTarget{IPs: ips, Nets: nets, Any: any, Ports: ps, ports: pr})
		}
		a.Rules = append(a.Rules, rule)
	}
	return a, nil
}

// prepare: JSON'dan gelen (cihaz tarafı) ACL'nin port listelerini ayrıştırır.
func (a *ACL) prepare() error {
	for i := range a.Rules {
		for j := range a.Rules[i].To {
			t := &a.Rules[i].To[j]
			pr, err := parsePorts(t.Ports)
			if err != nil {
				return err
			}
			t.ports = pr
		}
	}
	return nil
}

func containsIP(list []netip.Addr, ip netip.Addr) bool {
	for _, a := range list {
		if a == ip {
			return true
		}
	}
	return false
}

func (t *aclTarget) portOK(port uint16) bool {
	if t.ports == nil || port == 0 { // port yok (ICMP) => hedefe herhangi bir izin yeter
		return true
	}
	for _, r := range t.ports {
		if port >= r.lo && port <= r.hi {
			return true
		}
	}
	return false
}

// allowed: kurallara göre src -> dst:port izinli mi (bağlantı takibi hariç).
func (a *ACL) allowed(src, dst netip.Addr, port uint16) bool {
	if a == nil {
		return true
	}
	internet := !a.Subnet.Contains(dst) && !a.inRoutes(dst)
	if dst == a.GW && (port == 53 || port == 0) {
		return true // MagicDNS ve ping her zaman serbest
	}
	for i := range a.Rules {
		r := &a.Rules[i]
		if !r.AnyFrom && !containsIP(r.From, src) {
			continue
		}
		for j := range r.To {
			t := &r.To[j]
			switch {
			case internet:
				if t.Internet {
					return true
				}
			case t.Internet:
			case t.Any && dst != a.GW, containsIP(t.IPs, dst), t.netContains(dst):
				if t.portOK(port) {
					return true
				}
			}
		}
	}
	return false
}

// reachable: iki cihaz arasında herhangi bir yönde bir izin var mı (eş listesi için).
func (a *ACL) reachable(x, y netip.Addr) bool {
	if a == nil {
		return true
	}
	return a.allowed(x, y, 0) || a.allowed(y, x, 0)
}

// ---- paket ayrıştırma ve bağlantı takibi ----

type flowKey struct {
	proto    byte
	src, dst netip.Addr
	sp, dp   uint16
}

// parseFlow: IPv4 paketinden akış bilgisi. ok=false: ayrıştırılamadı.
func parseFlow(p []byte) (k flowKey, ok bool) {
	if len(p) < 20 || p[0]>>4 != 4 {
		return k, false
	}
	ihl := int(p[0]&0x0F) * 4
	if ihl < 20 || len(p) < ihl {
		return k, false
	}
	k.proto = p[9]
	k.src = netip.AddrFrom4([4]byte(p[12:16]))
	k.dst = netip.AddrFrom4([4]byte(p[16:20]))
	fragOff := binary.BigEndian.Uint16(p[6:8]) & 0x1FFF
	if (k.proto == 6 || k.proto == 17) && fragOff == 0 && len(p) >= ihl+4 {
		k.sp = binary.BigEndian.Uint16(p[ihl:])
		k.dp = binary.BigEndian.Uint16(p[ihl+2:])
	}
	if k.proto == 1 && len(p) >= ihl+8 { // ICMP echo: kimlik akış anahtarı olsun
		id := binary.BigEndian.Uint16(p[ihl+4:])
		k.sp, k.dp = id, id
	}
	return k, true
}

func (k flowKey) reverse() flowKey {
	return flowKey{k.proto, k.dst, k.src, k.dp, k.sp}
}

type conntrack struct {
	mu    sync.Mutex
	flows map[flowKey]int64 // bitiş zamanı (unix sn)
	last  int64
}

const conntrackMax = 1 << 16

func (c *conntrack) add(k flowKey, now int64) {
	ttl := int64(120)
	if k.proto == 6 {
		ttl = 600
	}
	c.mu.Lock()
	if c.flows == nil {
		c.flows = map[flowKey]int64{}
	}
	if len(c.flows) >= conntrackMax && now != c.last { // taşma: süresi dolanları at
		for f, exp := range c.flows {
			if exp < now {
				delete(c.flows, f)
			}
		}
		c.last = now
		if len(c.flows) >= conntrackMax {
			c.flows = map[flowKey]int64{} // aşırı yük: sıfırla (en kötü ihtimalle bağlantılar yeniden kurulur)
		}
	}
	c.flows[k] = now + ttl
	c.mu.Unlock()
}

// replyOK: paket, daha önce izinli geçmiş bir akışın cevabı mı?
func (c *conntrack) replyOK(k flowKey, now int64) bool {
	c.mu.Lock()
	exp, ok := c.flows[k.reverse()]
	if ok && exp >= now {
		c.flows[k.reverse()] = now + map[bool]int64{true: 600, false: 120}[k.proto == 6]
	}
	c.mu.Unlock()
	return ok && exp >= now
}

// filter: ACL + bağlantı takibi. Yeni akışlar kurala uymalı; cevaplar serbest.
type filter struct {
	acl atomicACL
	ct  conntrack
}

type atomicACL struct {
	mu sync.RWMutex
	a  *ACL
}

func (x *atomicACL) Load() *ACL {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.a
}

func (x *atomicACL) Store(a *ACL) {
	x.mu.Lock()
	x.a = a
	x.mu.Unlock()
}

func (f *filter) check(pkt []byte, from netip.Addr) bool { return f.checkWith(f.acl.Load(), pkt, from) }

func (f *filter) checkWith(a *ACL, pkt []byte, from netip.Addr) bool {
	if a == nil {
		return true // ACL yok: her şey serbest (en hızlı yol)
	}
	k, ok := parseFlow(pkt)
	if !ok {
		return false
	}
	if k.src != from {
		// Başka kaynaklı paket (ör. çıkış noktasından dönen internet cevabı):
		// yalnızca bizim başlattığımız bir akışın cevabıysa.
		return f.ct.replyOK(k, time.Now().Unix())
	}
	now := time.Now().Unix()
	if f.ct.replyOK(k, now) {
		return true
	}
	if !a.allowed(k.src, k.dst, k.dp) {
		return false
	}
	f.ct.add(k, now)
	return true
}

// recordOut: cihazın kendi gönderdiği paketler (cevapları içeri alınabilsin).
func (f *filter) recordOut(pkt []byte) {
	if f.acl.Load() == nil {
		return
	}
	if k, ok := parseFlow(pkt); ok {
		f.ct.add(k, time.Now().Unix())
	}
}

// validateACL: yönetim panelinden gelen yapılandırmayı denetler.
func validateACL(c *ACLConfig, users []User) error {
	if c == nil {
		return nil
	}
	if len(c.Rules) == 0 {
		return errors.New("en az bir kural gerekli (her şeye izin için ACL'yi kaldırın)")
	}
	known := map[string]bool{}
	for _, u := range users {
		known[strings.ToLower(u.Name)] = true
	}
	for g, ms := range c.Groups {
		if !validName.MatchString(g) {
			return fmt.Errorf("geçersiz grup adı %q", g)
		}
		sort.Strings(ms)
	}
	m := map[string]netip.Addr{}
	for n := range known {
		m[n] = netip.MustParseAddr("10.255.255.254")
	}
	_, err := compileACL(c, m, netip.MustParsePrefix("10.0.0.0/8"), netip.MustParseAddr("10.0.0.1"))
	return err
}
