//go:build windows

package main

// Windows: Wintun sürücüsü (wintun.dll, https://www.wintun.net) ile TUN.
// wintun.dll, gecit.exe ile aynı klasörde olmalıdır.

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	errNoMoreItems    = syscall.Errno(259)
	errHandleEOF      = syscall.Errno(38)
	errBufferOverflow = syscall.Errno(111)
	createNoWindow    = 0x08000000
	infinite          = 0xFFFFFFFF
	wintunRingSize    = 0x800000 // 8 MiB
)

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procCreateEventW = kernel32.NewProc("CreateEventW")
	procSetEvent     = kernel32.NewProc("SetEvent")
	procWaitMultiple = kernel32.NewProc("WaitForMultipleObjects")

	wintunOnce sync.Once
	wintunErr  error
	wt         struct {
		create, close, start, end, readEvent, receive, release, alloc, send *syscall.Proc
	}
)

func loadWintun() error {
	wintunOnce.Do(func() {
		exe, err := os.Executable()
		if err != nil {
			wintunErr = err
			return
		}
		// Tam yol: DLL ele geçirme (hijacking) saldırılarını önler.
		path := filepath.Join(filepath.Dir(exe), "wintun.dll")
		d, err := syscall.LoadDLL(path)
		if err != nil {
			wintunErr = fmt.Errorf("wintun.dll yüklenemedi (%s). https://www.wintun.net adresinden indirip gecit.exe yanına koyun / place wintun.dll next to gecit.exe: %w", path, err)
			return
		}
		get := func(n string) *syscall.Proc {
			p, e := d.FindProc(n)
			if e != nil && wintunErr == nil {
				wintunErr = e
			}
			return p
		}
		wt.create = get("WintunCreateAdapter")
		wt.close = get("WintunCloseAdapter")
		wt.start = get("WintunStartSession")
		wt.end = get("WintunEndSession")
		wt.readEvent = get("WintunGetReadWaitEvent")
		wt.receive = get("WintunReceivePacket")
		wt.release = get("WintunReleaseReceivePacket")
		wt.alloc = get("WintunAllocateSendPacket")
		wt.send = get("WintunSendPacket")
	})
	return wintunErr
}

type winTun struct {
	name    string
	adapter uintptr
	session uintptr
	readEv  uintptr
	quit    uintptr
	mu      sync.RWMutex // Close ile Read/Write çakışmasın
	wmu     sync.Mutex
	closed  atomic.Bool
}

func (t *winTun) Name() string { return t.name }

// uintptr -> *byte dönüşümü (go vet uyarısı olmadan)
func ptrBytes(p uintptr, n int) []byte {
	return unsafe.Slice(*(**byte)(unsafe.Pointer(&p)), n)
}

func (t *winTun) Read(b []byte) (int, error) {
	for {
		if t.closed.Load() {
			return 0, io.EOF
		}
		t.mu.RLock()
		if t.closed.Load() {
			t.mu.RUnlock()
			return 0, io.EOF
		}
		var size uint32
		p, _, err := wt.receive.Call(t.session, uintptr(unsafe.Pointer(&size)))
		if p != 0 {
			n := copy(b, ptrBytes(p, int(size)))
			wt.release.Call(t.session, p)
			t.mu.RUnlock()
			return n, nil
		}
		t.mu.RUnlock()
		switch err {
		case errNoMoreItems:
			h := [2]uintptr{t.readEv, t.quit}
			procWaitMultiple.Call(2, uintptr(unsafe.Pointer(&h[0])), 0, infinite)
		case errHandleEOF:
			return 0, io.EOF
		default:
			return 0, fmt.Errorf("wintun okuma: %v", err)
		}
	}
}

func (t *winTun) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed.Load() {
		return 0, io.EOF
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	p, _, err := wt.alloc.Call(t.session, uintptr(len(b)))
	if p == 0 {
		if err == errBufferOverflow {
			return len(b), nil // halka dolu: paketi düşür
		}
		return 0, fmt.Errorf("wintun yazma: %v", err)
	}
	copy(ptrBytes(p, len(b)), b)
	wt.send.Call(t.session, p)
	return len(b), nil
}

func (t *winTun) Close() error {
	if t.closed.Swap(true) {
		return nil
	}
	procSetEvent.Call(t.quit)
	t.mu.Lock()
	defer t.mu.Unlock()
	wt.end.Call(t.session)
	wt.close.Call(t.adapter)
	syscall.CloseHandle(syscall.Handle(t.quit))
	return nil
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func output(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

func powershell(script string) (string, error) {
	return output("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
}

func maskString(bits int) string {
	m := net.CIDRMask(bits, 32)
	return net.IP(m).String()
}

// Sabit GUID: Windows her bağlantıda yeni bir ağ profili oluşturmasın.
var gecitGUID = [16]byte{0x6b, 0x1e, 0x4f, 0x2c, 0x93, 0x58, 0x4a, 0x47, 0x9e, 0x31, 0x5d, 0x0c, 0x47, 0x45, 0x43, 0x49}

func platOpenTun(name string, addr netip.Prefix, gw netip.Addr, mtu int) (TunDev, error) {
	if err := loadWintun(); err != nil {
		return nil, err
	}
	name = "Gecit" // Windows'ta sabit, okunaklı bağdaştırıcı adı
	cleanupStaleNRPT()
	n16, _ := syscall.UTF16PtrFromString(name)
	tt16, _ := syscall.UTF16PtrFromString("Gecit")
	ad, _, err := wt.create.Call(uintptr(unsafe.Pointer(n16)), uintptr(unsafe.Pointer(tt16)), uintptr(unsafe.Pointer(&gecitGUID[0])))
	if ad == 0 {
		return nil, fmt.Errorf("Wintun bağdaştırıcısı oluşturulamadı (yönetici olarak çalıştırın / run as Administrator): %v", err)
	}
	sess, _, err := wt.start.Call(ad, wintunRingSize)
	if sess == 0 {
		wt.close.Call(ad)
		return nil, fmt.Errorf("Wintun oturumu: %v", err)
	}
	ev, _, _ := wt.readEvent.Call(sess)
	quit, _, err := procCreateEventW.Call(0, 1, 0, 0)
	if quit == 0 {
		wt.end.Call(sess)
		wt.close.Call(ad)
		return nil, fmt.Errorf("CreateEvent: %v", err)
	}
	t := &winTun{name: name, adapter: ad, session: sess, readEv: ev, quit: quit}
	steps := [][]string{
		{"netsh", "interface", "ipv4", "set", "address", "name=" + name, "source=static",
			"address=" + addr.Addr().String(), "mask=" + maskString(addr.Bits()), "gateway=none", "store=active"},
		{"netsh", "interface", "ipv4", "set", "subinterface", name, "mtu=" + strconv.Itoa(mtu), "store=active"},
		{"netsh", "interface", "ipv4", "set", "interface", name, "metric=1"},
	}
	for i, s := range steps {
		var err error
		// Yeni bağdaştırıcı netsh'e birkaç yüz ms sonra görünür: ilk adımı yeniden dene.
		for try := 0; try < 20; try++ {
			if err = run(s[0], s[1:]...); err == nil || i > 0 {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		if err != nil {
			t.Close()
			return nil, err
		}
	}
	return t, nil
}

func platAddRoute(d TunDev, dst netip.Prefix, gw netip.Addr) error {
	return run("netsh", "interface", "ipv4", "add", "route", "prefix="+dst.Masked().String(),
		"interface="+d.Name(), "nexthop=0.0.0.0", "metric=1", "store=active")
}

// defaultRouteWin: fiziksel varsayılan ağ geçidi ve arayüz indeksi.
func defaultRouteWin() (gw string, idx int, err error) {
	out, err := powershell(`Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ` +
		`Where-Object { $_.InterfaceAlias -ne 'Gecit' } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | ` +
		`Select-Object -First 1 | ForEach-Object { "$($_.NextHop) $($_.InterfaceIndex)" }`)
	if err != nil {
		return "", 0, err
	}
	f := strings.Fields(out)
	if len(f) != 2 {
		return "", 0, errors.New("varsayılan rota bulunamadı / no default route")
	}
	idx, err = strconv.Atoi(f[1])
	return f[0], idx, err
}

func platBypass(server netip.Addr) (func(), error) {
	gw, idx, err := defaultRouteWin()
	if err != nil {
		return nil, err
	}
	s := server.String()
	if gw == "0.0.0.0" {
		err = run("netsh", "interface", "ipv4", "add", "route", "prefix="+s+"/32", "interface="+strconv.Itoa(idx), "nexthop=0.0.0.0", "store=active")
		return func() {
			run("netsh", "interface", "ipv4", "delete", "route", "prefix="+s+"/32", "interface="+strconv.Itoa(idx), "store=active")
		}, err
	}
	run("route", "delete", s, "mask", "255.255.255.255") // önceki çökmeden kalan
	if err := run("route", "add", s, "mask", "255.255.255.255", gw, "metric", "1", "IF", strconv.Itoa(idx)); err != nil {
		return nil, err
	}
	return func() { run("route", "delete", s, "mask", "255.255.255.255", gw) }, nil
}

func cleanupStaleNRPT() {
	powershell(`Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'Gecit' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue`)
}

func platDNS(d TunDev, dns netip.Addr, domain string, all bool) (func(), error) {
	ns := "." // tüm sorgular
	if !all {
		ns = "." + domain // yalnızca .gecit
	}
	if all {
		if err := run("netsh", "interface", "ipv4", "set", "dnsservers", "name="+d.Name(), "source=static",
			"address="+dns.String(), "register=none", "validate=no"); err != nil {
			return nil, err
		}
	}
	// NRPT kuralı: ilgili adların yalnızca tünel DNS'ine sorulmasını sağlar (sızıntıyı da önler).
	if _, err := powershell(`Add-DnsClientNrptRule -Namespace '` + ns + `' -NameServers '` + dns.String() + `' -Comment 'Gecit' -ErrorAction Stop`); err != nil {
		if !all {
			return nil, err
		}
		log.Printf("uyarı: NRPT kuralı eklenemedi, DNS sızıntısı olabilir: %v", err)
		return func() {}, nil
	}
	if all && domain != "" {
		powershell(`Add-DnsClientNrptRule -Namespace '.` + domain + `' -NameServers '` + dns.String() + `' -Comment 'Gecit' -ErrorAction SilentlyContinue`)
	}
	run("ipconfig", "/flushdns")
	return func() { cleanupStaleNRPT(); run("ipconfig", "/flushdns") }, nil
}

func platBlockIPv6(d TunDev) (func(), error) {
	var errs []string
	for _, p := range []string{"::/1", "8000::/1"} {
		if err := run("netsh", "interface", "ipv6", "add", "route", "prefix="+p, "interface="+d.Name(), "metric=1", "store=active"); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "; "))
	}
	return func() {}, nil // bağdaştırıcı kapanınca rotalar da gider
}

func platBindPhysical(c *net.UDPConn) error {
	_, idx, err := defaultRouteWin()
	if err != nil {
		return err
	}
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	// IP_UNICAST_IF (31): indeks ağ bayt sırasıyla verilir.
	v := uint32(idx)
	be := v>>24 | (v>>8)&0xff00 | (v<<8)&0xff0000 | v<<24
	var serr error
	rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, 31, int(be))
	})
	return serr
}

// errorBox: konsolsuz çalışırken hatayı pencereyle göster.
func errorBox(title, msg string) {
	t, _ := syscall.UTF16PtrFromString(title)
	m, _ := syscall.UTF16PtrFromString(msg)
	syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x10)
}

func platExitNode(dev TunDev, subnet netip.Prefix) (func(), error) {
	return nil, errors.New("çıkış noktası şimdilik yalnızca Linux'ta / exit node is Linux-only for now")
}

func hiddenCmd(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	return c
}

func platGateway() (netip.Addr, error) {
	gw, _, err := defaultRouteWin()
	if err != nil {
		return netip.Addr{}, err
	}
	return netip.ParseAddr(gw)
}

func platShareLAN(dev TunDev, vpn netip.Prefix, lans []netip.Prefix) (func(), error) {
	return nil, errors.New("yerel ağ paylaşımı şimdilik yalnızca Linux'ta / LAN sharing is Linux-only for now")
}
