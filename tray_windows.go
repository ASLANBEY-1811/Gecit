//go:build windows

package main

// Windows bildirim alanı (saat yanı) simgesi: tıklayınca arayüzü açar,
// sağ tık menüsü (Aç / Bağlan / Kes / Çık) ve bağlantı bildirimleri.

import (
	"log"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

var (
	user32  = syscall.NewLazyDLL("user32.dll")
	shell32 = syscall.NewLazyDLL("shell32.dll")

	pRegisterClassEx       = user32.NewProc("RegisterClassExW")
	pCreateWindowEx        = user32.NewProc("CreateWindowExW")
	pDefWindowProc         = user32.NewProc("DefWindowProcW")
	pGetMessage            = user32.NewProc("GetMessageW")
	pTranslateMessage      = user32.NewProc("TranslateMessage")
	pDispatchMessage       = user32.NewProc("DispatchMessageW")
	pCreatePopupMenu       = user32.NewProc("CreatePopupMenu")
	pAppendMenu            = user32.NewProc("AppendMenuW")
	pTrackPopupMenu        = user32.NewProc("TrackPopupMenu")
	pDestroyMenu           = user32.NewProc("DestroyMenu")
	pGetCursorPos          = user32.NewProc("GetCursorPos")
	pSetForegroundWindow   = user32.NewProc("SetForegroundWindow")
	pPostMessage           = user32.NewProc("PostMessageW")
	pRegisterWindowMessage = user32.NewProc("RegisterWindowMessageW")
	pLoadIcon              = user32.NewProc("LoadIconW")
	pShellNotifyIcon       = shell32.NewProc("Shell_NotifyIconW")
	pExtractIcon           = shell32.NewProc("ExtractIconW")
	pGetModuleHandle       = kernel32.NewProc("GetModuleHandleW")
)

const (
	wmApp          = 0x8000
	wmTray         = wmApp + 1
	wmClose        = 0x0010
	wmLButtonUp    = 0x0202
	wmRButtonUp    = 0x0205
	wmContextMenu  = 0x007B
	nimAdd         = 0
	nimModify      = 1
	nimDelete      = 2
	nifMessage     = 0x1
	nifIcon        = 0x2
	nifTip         = 0x4
	nifInfo        = 0x10
	niifInfo       = 0x1
	mfString       = 0x0
	mfSeparator    = 0x800
	mfGrayed       = 0x1
	tpmReturnCmd   = 0x100
	tpmRightButton = 0x2
	hwndMessage    = ^uintptr(2) // (HWND)-3
	cmdOpen        = 1
	cmdToggle      = 2
	cmdQuit        = 3
)

type notifyIconData struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         [16]byte
	HBalloonIcon     uintptr
}

type wndClassEx struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type winMsg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      [2]int32
	Private uint32
}

type tray struct {
	u        *uiServer
	url      string
	hwnd     uintptr
	icon     uintptr
	nid      notifyIconData
	recreate uintptr
	tr       bool // Türkçe metinler
}

var theTray *tray

func copyUTF16(dst []uint16, s string) {
	u, _ := syscall.UTF16FromString(s)
	if len(u) > len(dst) {
		u = u[:len(dst)-1]
		u = append(u, 0)
	}
	copy(dst, u)
}

func (t *tray) txt(tr, en string) string {
	if t.tr {
		return tr
	}
	return en
}

func trayWndProc(hwnd, msg, wparam, lparam uintptr) uintptr {
	t := theTray
	switch {
	case t != nil && msg == wmTray:
		switch lparam & 0xFFFF {
		case wmLButtonUp:
			openBrowser(t.url)
		case wmRButtonUp, wmContextMenu:
			t.menu()
		}
		return 0
	case t != nil && t.recreate != 0 && msg == t.recreate:
		t.nid.UFlags = nifMessage | nifIcon | nifTip
		pShellNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&t.nid))) // gezgin yeniden başladı
		return 0
	}
	r, _, _ := pDefWindowProc.Call(hwnd, msg, wparam, lparam)
	return r
}

func (t *tray) menu() {
	st := t.u.eng.Status()
	m, _, _ := pCreatePopupMenu.Call()
	add := func(id uintptr, s string, flags uintptr) {
		p, _ := syscall.UTF16PtrFromString(s)
		pAppendMenu.Call(m, flags, id, uintptr(unsafe.Pointer(p)))
	}
	add(cmdOpen, t.txt("Geçit'i aç", "Open Geçit"), mfString)
	switch st.State {
	case "connected", "connecting":
		add(cmdToggle, t.txt("Bağlantıyı kes", "Disconnect"), mfString)
	default:
		flags := uintptr(mfString)
		if loadSettings(t.u.dir).LastProfile == "" {
			flags |= mfGrayed
		}
		add(cmdToggle, t.txt("Bağlan", "Connect"), flags)
	}
	add(0, "", mfSeparator)
	add(cmdQuit, t.txt("Çık", "Quit"), mfString)
	var pt [2]int32
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	pSetForegroundWindow.Call(t.hwnd)
	cmd, _, _ := pTrackPopupMenu.Call(m, tpmReturnCmd|tpmRightButton, uintptr(pt[0]), uintptr(pt[1]), 0, t.hwnd, 0)
	pDestroyMenu.Call(m)
	switch cmd {
	case cmdOpen:
		openBrowser(t.url)
	case cmdToggle:
		go func() {
			if st.State == "connected" || st.State == "connecting" {
				t.u.eng.Disconnect()
				return
			}
			name := loadSettings(t.u.dir).LastProfile
			if c, err := t.u.profiles.Get(name); err == nil {
				t.u.eng.Connect(name, c, func(nc ClientConfig) error { return t.u.profiles.Save(name, nc) })
			}
		}()
	case cmdQuit:
		t.u.quitOnce.Do(func() { close(t.u.quit) })
	}
}

func (t *tray) setTip(s string) {
	copyUTF16(t.nid.SzTip[:], s)
	t.nid.UFlags = nifTip
	pShellNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&t.nid)))
}

func (t *tray) balloon(title, body string) {
	copyUTF16(t.nid.SzInfoTitle[:], title)
	copyUTF16(t.nid.SzInfo[:], body)
	t.nid.UFlags = nifInfo
	t.nid.DwInfoFlags = niifInfo
	pShellNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&t.nid)))
}

// startTray: simgeyi oluşturur; ileti döngüsü kendi iş parçacığında çalışır.
func startTray(u *uiServer, url string) {
	// Windows arayüz dili Türkçe mi? (LANGID birincil dil 0x1F = Türkçe)
	lid, _, _ := kernel32.NewProc("GetUserDefaultUILanguage").Call()
	t := &tray{u: u, url: url, tr: lid&0x3FF == 0x1F}
	ready := make(chan bool, 1)
	go func() {
		runtime.LockOSThread()
		inst, _, _ := pGetModuleHandle.Call(0)
		cls, _ := syscall.UTF16PtrFromString("GecitTray")
		wc := wndClassEx{LpfnWndProc: syscall.NewCallback(trayWndProc), HInstance: inst, LpszClassName: cls}
		wc.CbSize = uint32(unsafe.Sizeof(wc))
		pRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc)))
		hwnd, _, err := pCreateWindowEx.Call(0, uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(cls)), 0, 0, 0, 0, 0, hwndMessage, 0, inst, 0)
		if hwnd == 0 {
			log.Printf("tepsi simgesi oluşturulamadı / tray failed: %v", err)
			ready <- false
			return
		}
		exe, _ := os.Executable()
		ep, _ := syscall.UTF16PtrFromString(exe)
		icon, _, _ := pExtractIcon.Call(inst, uintptr(unsafe.Pointer(ep)), 0)
		if icon <= 1 {
			icon, _, _ = pLoadIcon.Call(0, 32512) // IDI_APPLICATION
		}
		tc, _ := syscall.UTF16PtrFromString("TaskbarCreated")
		t.recreate, _, _ = pRegisterWindowMessage.Call(uintptr(unsafe.Pointer(tc)))
		t.hwnd, t.icon = hwnd, icon
		t.nid = notifyIconData{HWnd: hwnd, UID: 1, UFlags: nifMessage | nifIcon | nifTip, UCallbackMessage: wmTray, HIcon: icon}
		t.nid.CbSize = uint32(unsafe.Sizeof(t.nid))
		copyUTF16(t.nid.SzTip[:], "Geçit")
		pShellNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&t.nid)))
		theTray = t
		ready <- true
		var m winMsg
		for {
			r, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(r) <= 0 {
				break
			}
			pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			pDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
		}
	}()
	if !<-ready {
		return
	}
	// Durum değişince ipucunu güncelle ve bildirim göster.
	go func() {
		prev := ""
		lost := false
		for {
			select {
			case <-u.quit:
				pShellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&t.nid)))
				pPostMessage.Call(t.hwnd, wmClose, 0, 0)
				return
			case <-time.After(time.Second):
			}
			st := u.eng.Status()
			if st.State == prev {
				continue
			}
			switch st.State {
			case "connected":
				t.setTip(t.txt("Geçit: bağlı", "Geçit: connected") + " (" + st.Profile + ")")
				if lost {
					t.balloon("Geçit", t.txt("VPN yeniden bağlandı", "VPN reconnected"))
				}
				lost = false
			case "connecting":
				t.setTip(t.txt("Geçit: bağlanıyor…", "Geçit: connecting…"))
				if prev == "connected" {
					lost = true
					t.balloon("Geçit", t.txt("VPN bağlantısı koptu, yeniden bağlanılıyor…", "VPN connection lost, reconnecting…"))
				}
			case "error":
				t.setTip(t.txt("Geçit: hata", "Geçit: error"))
				t.balloon("Geçit", st.Error)
			default:
				t.setTip(t.txt("Geçit: bağlı değil", "Geçit: not connected"))
				lost = false
			}
			prev = st.State
		}
	}()
}
