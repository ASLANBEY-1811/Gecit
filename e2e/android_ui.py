#!/usr/bin/env python3
"""Android uygulamasını emülatörde gerçek kullanıcı gibi dener (CI).

Gerçek bir Geçit sunucusuna (ana makinede, emülatörden 10.0.2.2) e-posta + parolayla hesap açar,
VPN iznini onaylar, bağlantıyı bekler; her adımda ekran görüntüsü alır. Görüntüler günlüğe
base64 olarak yazılır (=====PNG ad=====) ve dist/ekran klasörüne kaydedilir.
Kullanım: android_ui.py <apk> <sunucu hedefi (adres#parmakizi)> <sunucu günlüğü>
"""
import base64, os, re, subprocess, sys, time, xml.etree.ElementTree as ET

APK, TARGET, SRVLOG = sys.argv[1], sys.argv[2], sys.argv[3]
OUT = "dist/ekran"
os.makedirs(OUT, exist_ok=True)
fails = []


def adb(*a, check=True):
    return subprocess.run(["adb", *a], capture_output=True, text=True, check=check).stdout


def shot(name):
    raw = subprocess.run(["adb", "exec-out", "screencap", "-p"], capture_output=True, check=True).stdout
    p = f"{OUT}/{name}.png"
    open(p, "wb").write(raw)
    print(f"=====PNG {name}=====")
    print(base64.b64encode(open(p, "rb").read()).decode())
    print("=====END=====")


def dump():
    for _ in range(5):
        adb("shell", "rm", "-f", "/sdcard/u.xml", check=False)  # eski okumayı asla kullanma
        adb("shell", "uiautomator", "dump", "/sdcard/u.xml", check=False)
        x = adb("shell", "cat", "/sdcard/u.xml", check=False)
        if x.strip().startswith("<?xml"):
            return ET.fromstring(x)
        time.sleep(1)
    raise RuntimeError("uiautomator dump başarısız")


def center(n):
    a = list(map(int, re.findall(r"\d+", n.get("bounds"))))
    return (a[0] + a[2]) // 2, (a[1] + a[3]) // 2


def find(texts, timeout=20, cls=None):
    end = time.time() + timeout
    while time.time() < end:
        for n in dump().iter("node"):
            t = n.get("text") or ""
            if any(t == s for s in texts) and (cls is None or n.get("class") == cls):
                return n
        time.sleep(1)
    return None


def tap(texts, timeout=20):
    n = find(texts, timeout)
    if n is None:
        print(adb("logcat", "-d", "-b", "crash", check=False)[-6000:])
        raise RuntimeError(f"bulunamadı: {texts}")
    adb("shell", "input", "tap", *map(str, center(n)))
    time.sleep(1)


def edits():
    return [n for n in dump().iter("node") if n.get("class") == "android.widget.EditText"]


def field(desc_prefix, tries=6):
    """Alanı erişilebilirlik etiketiyle bulur; görünmüyorsa ekranı kaydırır."""
    for i in range(tries):
        for n in dump().iter("node"):
            if n.get("class") == "android.widget.EditText" and (n.get("content-desc") or "").startswith(desc_prefix):
                return n
        adb("shell", "input", "swipe", "540", "1600", "540", "700", "300")
        time.sleep(1)
    raise RuntimeError(f"alan bulunamadı: {desc_prefix}")


def type_into(node, s):
    adb("shell", "input", "tap", *map(str, center(node)))
    time.sleep(0.7)
    # Tek tırnak: Android kabuğu '#' gibi karakterleri yorumlamasın
    adb("shell", "input text '" + s.replace(" ", "%s").replace("'", "") + "'")
    time.sleep(1.2)


def check(ok, msg):
    print(("  ✓ " if ok else "  ✗ ") + msg)
    if not ok:
        fails.append(msg)


def logs():
    out = adb("logcat", "-d", "-v", "time", "-b", "main,system,events", check=False)
    keep = [l for l in out.splitlines() if re.search(r"app\.gecit|wm_|am_(finish|pause|resume|kill|proc|crash|anr)|Force finishing|FATAL|START u0", l)
            and "uiautomator" not in l and "GraphicsEnvironment" not in l]
    print("== Android kayıtları (son 60)\n" + "\n".join(keep[-60:]))


try:
    adb("install", "-r", APK)
    adb("logcat", "-c", check=False)
    adb("shell", "cmd", "locale", "set-app-locales", "app.gecit", "--locales", "tr-TR", check=False)
    adb("shell", "pm", "grant", "app.gecit", "android.permission.POST_NOTIFICATIONS", check=False)
    # Sistem VPN izin penceresi otomatik dokunuşları kabul etmeyebilir: izni önceden ver
    adb("shell", "appops", "set", "app.gecit", "ACTIVATE_VPN", "allow", check=False)
    adb("shell", "am", "start", "-W", "-n", "app.gecit/.MainActivity")
    time.sleep(3)

    print("== Giriş ekranı")
    check(find(["Hesap oluştur"]) is not None, "Türkçe giriş ekranı açıldı")
    check(find(["Bağlantıyı değiştir", "Change link"], timeout=2) is None, "eski 'Bağlantıyı değiştir' düğmesi yok")
    shot("1-giris-acik-tema")

    tap(["Hesap oluştur"])  # sekme
    check(len(edits()) >= 2, f"giriş alanları görünüyor ({len(edits())})")
    type_into(field("E-posta"), "ibrahim@ornek.com")
    check((field("E-posta").get("text") or "") == "ibrahim@ornek.com", "e-posta doğru yazıldı")
    adb("shell", "input", "keyevent", "4")  # klavyeyi kapat
    type_into(field("Parola"), "cok-gizli-parola-1")
    adb("shell", "input", "keyevent", "4")
    type_into(field("Sunucu"), TARGET)
    check((field("Sunucu").get("text") or "") == TARGET, "sunucu adresi doğru yazıldı")
    adb("shell", "input", "keyevent", "4")
    time.sleep(1)
    shot("2-hesap-olustur-dolu")

    # Gönder: birincil "Hesap oluştur" düğmesi (sekmeden sonraki eşleşme; görünmüyorsa kaydır)
    for _ in range(4):
        nodes = [n for n in dump().iter("node") if (n.get("text") or "") == "Hesap oluştur" and n.get("class") == "android.widget.Button"]
        if nodes:
            break
        adb("shell", "input", "swipe", "540", "1600", "540", "700", "300")
        time.sleep(1)
    check(len(nodes) == 1, "gönder düğmesi bulundu")
    adb("shell", "input", "tap", *map(str, center(nodes[0])))

    print("== Giriş sonucu")
    time.sleep(2)
    shot("3-giris-sonrasi")
    print("== Bağlantı")
    conn = find(["Korunuyor"], timeout=40)
    if conn is None:
        print("  ekrandaki hata:", [n.get("text") for n in dump().iter("node") if n.get("text")])
        print("== çökme kaydı\n" + (adb("logcat", "-d", "-b", "crash", check=False)[-6000:] or "(yok)"))
        print(adb("logcat", "-d", "*:E", check=False)[-5000:])
    time.sleep(4)
    shot("4-bagli-acik-tema")
    check(conn is not None, "bağlandı: 'Korunuyor'")
    check(find(["Cihazlarım"], timeout=3) is not None, "'Cihazlarım' bölümü görünüyor")
    txt = " ".join((n.get("text") or "") for n in dump().iter("node"))
    check("Hızlı yol (UDP)" in txt or "TLS" in txt, "bağlantı yolu gösteriliyor")
    srv = open(SRVLOG).read()
    check("uygulamadan giriş" in srv, "sunucu: uygulamadan giriş kaydı")
    check("ibrahim@ornek.com" in srv, "sunucu: hesap açıldı")

    print("== Koyu tema")
    adb("shell", "cmd", "uimode", "night", "yes")
    time.sleep(3)
    adb("shell", "am", "start", "-W", "-n", "app.gecit/.MainActivity")
    time.sleep(3)
    shot("5-bagli-koyu-tema")

    print("== Hesap menüsü ve çıkış")
    tap(["Hesap"])
    shot("6-hesap-menusu")
    check(find(["ibrahim@ornek.com olarak giriş yapıldı"], timeout=3) is not None, "menüde giriş yapılan e-posta")
    tap(["Çıkış yap"])
    time.sleep(1.5)
    shot("6b-cikis-onayi")
    btn = [n for n in dump().iter("node") if (n.get("text") or "") in ("Çıkış yap", "ÇIKIŞ YAP") and n.get("class") == "android.widget.Button"]
    print("  onay düğmeleri:", [(n.get("text"), n.get("bounds")) for n in btn])
    if btn:
        adb("shell", "input", "tap", *map(str, center(btn[0])))
    time.sleep(2)
    shot("6c-cikis-sonrasi")
    check(find(["Giriş yap"], timeout=10) is not None, "çıkış sonrası giriş ekranı")
    shot("7-cikis-sonrasi-koyu")

    print("== Aynı hesapla tekrar giriş (yeni cihaz açılmamalı)")
    if True:
        type_into(field("Parola"), "cok-gizli-parola-1")
        adb("shell", "input", "keyevent", "4")
        time.sleep(1)
        nodes = [n for n in dump().iter("node") if (n.get("text") or "") == "Giriş yap" and n.get("class") == "android.widget.Button"]
        if not nodes:
            adb("shell", "input", "swipe", "540", "1600", "540", "700", "300"); time.sleep(1)
            nodes = [n for n in dump().iter("node") if (n.get("text") or "") == "Giriş yap" and n.get("class") == "android.widget.Button"]
        adb("shell", "input", "tap", *map(str, center(nodes[0])))
        check(find(["Korunuyor"], timeout=40) is not None, "tekrar giriş yapıp bağlandı")
        time.sleep(2)
        srv = open(SRVLOG).read()
        names = set(re.findall(r"uygulamadan giriş / app sign-in: (\S+)", srv))
        check(len(names) == 1, f"aynı cihaz adı kullanıldı (yeni cihaz açılmadı): {names}")
    shot("8-tekrar-giris")

    logs()
    print("== Android çökme kayıtları")
    print(adb("logcat", "-d", "-b", "crash", check=False)[-6000:] or "  (çökme yok)")
    print(adb("logcat", "-d", "-s", "AndroidRuntime:E", "GecitVpn:*", "ActivityManager:W", check=False)[-4000:])
    print(f"\nSONUÇ / RESULT: {len(fails)} başarısız")
    sys.exit(1 if fails else 0)

except Exception:
    logs()
    raise
