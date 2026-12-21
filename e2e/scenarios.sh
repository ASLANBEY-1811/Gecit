#!/bin/bash
# Geçit gerçek kullanım senaryoları (hesaplar, komut satırından giriş, ağ yalıtımı,
# bölgesel aktarıcı, kopma/yeniden bağlanma, cihaz silme, hız) — Linux ağ ad alanlarıyla.
#
#  [Ayşe dizüstü] 192.168.100.2   ─┐
#  [Ayşe telefon] 192.168.100.130 ─┼─ [sunucu] ─── [aktarıcı, başka bölge] 203.0.113.2
#  [Bora PC]      192.168.101.2   ─┘
set -u
export GECIT_DNS=file
BIN=${BIN:-$PWD/gecit}; NT=${NT:-/tmp/nettool}; W=$(mktemp -d)
NS=/run/netns; mkdir -p $NS
pass=0; fail=0
ok(){ echo "  ✓ $1"; pass=$((pass+1)); }
bad(){ echo "  ✗ $1"; fail=$((fail+1)); }
nx(){ local n=$1; shift; nsenter --net=$NS/$n "$@"; }
cleanup(){
  pkill -f "$W/srv.py" 2>/dev/null
  pkill -INT -f "$BIN connect" 2>/dev/null; pkill -f "$BIN (server|relay)" 2>/dev/null
  kill $(jobs -p) 2>/dev/null; sleep 1
  for n in srv a1 a2 b1 rel; do umount $NS/s$n 2>/dev/null; rm -f $NS/s$n; done
  [ -n "${KEEP:-}" ] && echo "günlükler / logs: $W" || rm -rf $W
}
trap cleanup EXIT
for n in srv a1 a2 b1 rel; do touch $NS/s$n; unshare --net=$NS/s$n true; nx s$n $NT up lo; done
nx ssrv $NT veth v1 w1 $NS/sa1; nx ssrv $NT veth v2 w2 $NS/sa2; nx ssrv $NT veth v3 w3 $NS/sb1; nx ssrv $NT veth v4 w4 $NS/srel
nx ssrv $NT addr v1 192.168.100.1/25; nx ssrv $NT addr v2 192.168.100.129/25
nx ssrv $NT addr v3 192.168.101.1/24; nx ssrv $NT addr v4 203.0.113.1/24
for i in v1 v2 v3 v4; do nx ssrv $NT up $i; done
nx sa1 $NT addr w1 192.168.100.2/25;   nx sa1 $NT up w1; nx sa1 $NT route 0.0.0.0/0 192.168.100.1
nx sa2 $NT addr w2 192.168.100.130/25; nx sa2 $NT up w2; nx sa2 $NT route 0.0.0.0/0 192.168.100.129
nx sb1 $NT addr w3 192.168.101.2/24;   nx sb1 $NT up w3; nx sb1 $NT route 0.0.0.0/0 192.168.101.1
nx srel $NT addr w4 203.0.113.2/24;    nx srel $NT up w4; nx srel $NT route 0.0.0.0/0 203.0.113.1
nx ssrv sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
nx ssrv $NT route 0.0.0.0/0 203.0.113.2   # sunucunun "internet" çıkışı
CFG=$W/srv/server.json
J(){ python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
# Tarayıcı yerine curl: konsol API'si (çerezli oturum)
api(){ local jar=$1 path=$2 body=${3:-}; if [ -n "$body" ]; then
  nx ssrv curl -sk -m 10 -b $W/$jar -c $W/$jar -H 'X-Gecit: 1' -H 'Content-Type: application/json' -d "$body" "https://127.0.0.1:443$path"
  else nx ssrv curl -sk -m 10 -b $W/$jar -c $W/$jar "https://127.0.0.1:443$path"; fi; }
start_server(){ nsenter --net=$NS/ssrv $BIN server -config $CFG >> $W/srv.log 2>&1 & SRVPID=$!
  for i in $(seq 1 30); do grep -q "listening" $W/srv.log && break; sleep 0.2; done; }

echo "== 1. Sunucu kurulumu (hesap modu)"
nx ssrv $BIN init -dir $W/srv -sni vpn.test -listen :443 -public 192.168.100.1:443 -subnet 100.64.0.0/16 >/dev/null && ok "init (100.64.0.0/16)" || bad init
nx ssrv $BIN accounts -config $CFG -on -open >/dev/null && ok "hesaplar açıldı" || bad accounts
PIN=$(nx ssrv $BIN pin -config $CFG); [ ${#PIN} -eq 64 ] && ok "parmak izi: ${PIN:0:16}…" || bad "pin '$PIN'"
start_server
grep -q listening $W/srv.log && ok "sunucu çalışıyor" || { bad sunucu; cat $W/srv.log; exit 1; }

echo "== 2. Web konsolu: hesap açma"
nx ssrv curl -sk -m 5 https://127.0.0.1/ | grep -q "Ağınıza giriş yapın" && ok "konsol sayfası açılıyor" || bad "konsol sayfası"
r=$(api ayse.jar /api/v1/signup '{"email":"ayse@ornek.com","password":"ayse-gizli-123"}'); echo "$r" | grep -q '"ok":true' && ok "Ayşe hesap açtı" || bad "Ayşe: $r"
r=$(api bora.jar /api/v1/signup '{"email":"bora@ornek.com","password":"bora-gizli-456"}'); echo "$r" | grep -q '"ok":true' && ok "Bora hesap açtı" || bad "Bora: $r"
r=$(api x.jar /api/v1/signup '{"email":"ayse@ornek.com","password":"baska-parola-1"}'); echo "$r" | grep -q "zaten var" && ok "aynı e-posta ikinci kez reddedildi" || bad "çift hesap: $r"
r=$(api x.jar /api/v1/login '{"email":"ayse@ornek.com","password":"yanlis-parola"}'); echo "$r" | grep -q "yanlış" && ok "yanlış parola reddedildi" || bad "yanlış parola: $r"
r=$(nx ssrv curl -sk -m 5 -b $W/ayse.jar -H 'Content-Type: application/json' -d '{"name":"x"}' https://127.0.0.1/api/v1/devices/add); echo "$r" | grep -q forbidden && ok "CSRF başlığı olmadan istek reddedildi" || bad "CSRF: $r"

echo "== 3. Komut satırından 'gecit login' (3 cihaz, 2 hesap)"
login(){ # ns ad jar ev
  local ns=$1 name=$2 jar=$3 home=$W/$1
  nsenter --net=$NS/$ns env GECIT_HOME=$home HOME=$home $BIN login -name "$name" "192.168.100.1#$PIN" > $W/$ns.login 2>&1 &
  local lp=$! code=""
  for i in $(seq 1 30); do code=$(grep -o "[B-Z]\{4\}-[B-Z]\{4\}" $W/$ns.login | head -1); [ -n "$code" ] && break; sleep 0.2; done
  [ -n "$code" ] || { bad "$name: kod gelmedi"; cat $W/$ns.login; return; }
  r=$(api $jar /api/v1/device/approve "{\"code\":\"$code\",\"approve\":true}")
  wait $lp && grep -q "Giriş yapıldı" $W/$ns.login && ok "$name: kod $code tarayıcıda onaylandı, profil kaydedildi" || { bad "$name giriş"; cat $W/$ns.login; }
  # Testte istemciler yalnızca mesh kullansın (tam tünel ayrıca run.sh'de denenir)
  for f in $home/profiles/*.json; do python3 - "$f" <<'P'
import json,sys; p=sys.argv[1]; c=json.load(open(p)); c["full_tunnel"]=False; c["set_dns"]=False; json.dump(c,open(p,"w"))
P
  done
}
login sa1 "Ayşe'nin Dizüstü" ayse.jar
login sa2 "Ayşe Telefon" ayse.jar
login sb1 "Bora PC" bora.jar
r=$(api x.jar /api/v1/device/approve '{"code":"BCDF-GHJK","approve":true}'); echo "$r" | grep -q "giriş gerekli" && ok "oturumsuz onay reddedildi" || bad "oturumsuz onay: $r"

echo "== 4. Bağlantı ve ağ içi erişim"
conn(){ nsenter --net=$NS/$1 env GECIT_HOME=$W/$1 $BIN connect -profile "$2" > $W/$1.log 2>&1 & }
conn sa1 aysenin-dizustu; conn sa2 ayse-telefon; conn sb1 bora-pc
for i in $(seq 1 50); do grep -q "ile doğrudan" $W/sa1.log && grep -q "connected ✓" $W/sb1.log && break; sleep 0.3; done
for n in sa1 sa2 sb1; do grep -q "connected ✓" $W/$n.log && ok "$n bağlandı ($(grep -o '100\.64\.[0-9.]*' $W/$n.log | head -1))" || { bad "$n bağlanamadı"; tail -3 $W/$n.log; }; done
IA1=$(api ayse.jar /api/v1/me | J "[x['ip'] for x in d['devices'] if x['name']=='aysenin-dizustu'][0]")
IA2=$(api ayse.jar /api/v1/me | J "[x['ip'] for x in d['devices'] if x['name']=='ayse-telefon'][0]")
IB1=$(api bora.jar /api/v1/me | J "d['devices'][0]['ip']")
r=$(api ayse.jar /api/v1/me | J "sum(x['online'] for x in d['devices'])"); [ "$r" = "2" ] && ok "Ayşe'nin konsolunda 2 cihaz çevrimiçi" || bad "konsol çevrimiçi: $r"
r=$(api bora.jar /api/v1/me | J "[x['name'] for x in d['devices']]"); [ "$r" = "['bora-pc']" ] && ok "Bora yalnızca kendi cihazını görüyor" || bad "Bora görüyor: $r"
grep -q "ayse-telefon ile doğrudan" $W/sa1.log && ok "Ayşe'nin iki cihazı doğrudan P2P" || bad "P2P yok: $(tail -2 $W/sa1.log)"
cat > $W/srv.py <<'P'
import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((sys.argv[1],int(sys.argv[2]))); s.listen(8)
while True:
    c,a=s.accept(); d=c.recv(64)
    if d.startswith(b'BIG'):
        n=int(d[3:]); buf=b'x'*65536; left=n
        while left>0: c.sendall(buf[:min(left,65536)]); left-=min(left,65536)
    else: c.sendall(b'merhaba:'+a[0].encode())
    c.close()
P
cat > $W/cli.py <<'P'
import socket,sys,time
try:
    s=socket.create_connection((sys.argv[1],int(sys.argv[2])),4)
    if len(sys.argv)>3:
        n=int(sys.argv[3]); s.sendall(b'BIG%d'%n); t=time.time(); got=0
        while True:
            b=s.recv(1<<20)
            if not b: break
            got+=len(b)
        dt=time.time()-t; print("%d %.0f"%(got, got*8/dt/1e6))
    else: s.sendall(b'hi'); print(s.recv(100).decode())
except Exception as e: print("HATA", type(e).__name__)
P
(nx sa2 python3 $W/srv.py $IA2 9000 &) ; (nx sa1 python3 $W/srv.py $IA1 9000 &); sleep 0.6
r=$(nx sa1 python3 $W/cli.py $IA2 9000); [ "$r" = "merhaba:$IA1" ] && ok "dizüstü → telefon TCP ($IA2)" || bad "ağ içi TCP: $r"
r=$(nx sa2 python3 $W/cli.py $IA1 9000); [ "$r" = "merhaba:$IA2" ] && ok "telefon → dizüstü TCP" || bad "ters yön: $r"

echo "== 5. Hesaplar arası yalıtım"
r=$(nx sb1 python3 $W/cli.py $IA1 9000); [ "${r#HATA}" != "$r" ] && ok "Bora → Ayşe'nin dizüstüsü engellendi ($r)" || bad "YALITIM DELİNDİ: $r"
(nx sb1 python3 $W/srv.py $IB1 9000 &); sleep 0.4
r=$(nx sa1 python3 $W/cli.py $IB1 9000); [ "${r#HATA}" != "$r" ] && ok "Ayşe → Bora'nın PC'si engellendi" || bad "YALITIM DELİNDİ: $r"
grep -q "bora-pc" $W/sa1.log && bad "Ayşe'nin cihazı Bora'nın cihazını eş olarak gördü" || ok "eş listesinde başka hesabın cihazı yok"
cat > $W/dns.py <<'P'
import socket,struct,sys
q=b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'
for l in sys.argv[1].split('.'): q+=bytes([len(l)])+l.encode()
q+=b'\x00\x00\x01\x00\x01'
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); s.sendto(q,('100.64.0.1',53)); r,_=s.recvfrom(512)
print(socket.inet_ntoa(r[-4:]) if r[3]&15==0 and struct.unpack('>H',r[6:8])[0] else 'NXDOMAIN')
P
r=$(nx sa1 python3 $W/dns.py ayse-telefon.gecit); [ "$r" = "$IA2" ] && ok "MagicDNS: ayse-telefon.gecit → $r" || bad "MagicDNS: $r"
r=$(nx sb1 python3 $W/dns.py aysenin-dizustu.gecit); [ "$r" = "NXDOMAIN" ] && ok "MagicDNS: Bora, Ayşe'nin cihaz adını çözemiyor" || bad "DNS sızıntısı: $r"
r=$(nx sb1 python3 $W/dns.py bora-pc.gecit); [ "$r" = "$IB1" ] && ok "MagicDNS: Bora kendi cihazını çözüyor" || bad "Bora DNS: $r"

echo "== 6. Hız (doğrudan P2P, 200 MB)"
r=$(nx sa1 python3 $W/cli.py $IA2 9000 200000000); set -- $r
[ "${1:-0}" = "200000000" ] && ok "200 MB eksiksiz aktarıldı: ${2} Mbit/s" || bad "aktarım: $r"

echo "== 7. Bölgesel aktarıcı (doğrudan yol engelli)"
nsenter --net=$NS/srel $BIN relay -listen 203.0.113.2:3478 -name Frankfurt -key $W/relay.key > $W/relay.log 2>&1 &
sleep 0.5
nx ssrv $BIN addrelay -config $CFG -name Frankfurt -addr 203.0.113.2:3478 -secret $(cat $W/relay.key) >/dev/null && ok "aktarıcı ana sunucuya eklendi" || bad addrelay
kill -HUP $SRVPID
pkill -INT -f "connect -profile ayse"; sleep 1.5   # yalnızca Ayşe'nin cihazları yeniden başlar
# İki Ayşe cihazı arasındaki doğrudan UDP'yi kes (simetrik NAT gibi); sunucuya ve aktarıcıya izin var
nx ssrv iptables -I FORWARD -p udp -s 192.168.100.0/24 -d 192.168.100.0/24 -j DROP
nx ssrv iptables -I FORWARD -p udp -d 203.0.113.2 -j ACCEPT
conn sa1 aysenin-dizustu; conn sa2 ayse-telefon
for i in $(seq 1 60); do grep -q "aktarıcı üzerinden" $W/sa1.log && break; sleep 0.3; done
grep -q "aktarıcı / relay: Frankfurt" $W/sa1.log && ok "cihaz aktarıcıya kayıt oldu: $(grep -o 'Frankfurt ([0-9]* ms)' $W/sa1.log | head -1)" || bad "aktarıcıya kayıt yok"
grep -q "ayse-telefon ile aktarıcı üzerinden" $W/sa1.log && ok "dizüstü ↔ telefon aktarıcı üzerinden bağlandı" || { bad "aktarıcı bağlantısı yok"; tail -4 $W/sa1.log; }
c0=$(nx ssrv iptables -L FORWARD -v -n -x | awk '/203.0.113.2/{print $1; exit}')
r=$(nx sa1 python3 $W/cli.py $IA2 9000); [ "$r" = "merhaba:$IA1" ] && ok "aktarıcı üzerinden TCP çalışıyor" || bad "aktarıcı TCP: $r"
r=$(nx sa1 python3 $W/cli.py $IA2 9000 20000000); set -- $r
[ "${1:-0}" = "20000000" ] && ok "aktarıcı üzerinden 20 MB eksiksiz: ${2} Mbit/s" || bad "aktarıcı aktarım: $r"
c1=$(nx ssrv iptables -L FORWARD -v -n -x | awk '/203.0.113.2/{print $1; exit}')
[ $((c1 - c0)) -gt 1000 ] && ok "trafik gerçekten aktarıcıdan geçti ($((c1 - c0)) paket)" || bad "aktarıcı sayacı: $c0 → $c1"
echo "== 8. Engel kalkınca doğrudan yola geçiş"
nx ssrv iptables -D FORWARD -p udp -s 192.168.100.0/24 -d 192.168.100.0/24 -j DROP
for i in $(seq 1 80); do grep -q "ayse-telefon ile doğrudan" $W/sa1.log && break; sleep 0.25; done
grep -q "ayse-telefon ile doğrudan" $W/sa1.log && ok "doğrudan yola kendiliğinden geçildi ($(awk '/aktarıcı üzerinden/{a=$2} /ile doğrudan/{b=$2} END{print a" → "b}' $W/sa1.log))" || bad "yükseltme olmadı"
c2=$(nx ssrv iptables -L FORWARD -v -n -x | awk '/203.0.113.2/{print $1; exit}')
nx sa1 python3 $W/cli.py $IA2 9000 20000000 >/dev/null
c3=$(nx ssrv iptables -L FORWARD -v -n -x | awk '/203.0.113.2/{print $1; exit}')
[ $((c3 - c2)) -lt 100 ] && ok "artık trafik aktarıcıdan geçmiyor ($((c3 - c2)) paket)" || bad "hâlâ aktarıcıda: $((c3 - c2))"

echo "== 9. Sunucu çökmesi ve yeniden bağlanma"
kill -9 $SRVPID; sleep 1
r=$(nx sa1 python3 $W/cli.py $IA2 9000); [ "$r" = "merhaba:$IA1" ] && ok "sunucu kapalıyken P2P sürüyor" || bad "sunucusuz P2P: $r"
start_server
for i in $(seq 1 60); do [ $(grep -c "connected ✓" $W/sb1.log) -ge 2 ] && break; sleep 0.5; done
[ $(grep -c "connected ✓" $W/sb1.log) -ge 2 ] && ok "Bora sunucu dönünce kendiliğinden yeniden bağlandı" || bad "yeniden bağlanma: $(tail -2 $W/sb1.log)"
r=$(api ayse.jar /api/v1/me | J "d['email']"); [ "$r" = "ayse@ornek.com" ] && ok "oturum çerezi sunucu yeniden başlayınca da geçerli" || bad "oturum: $r"

echo "== 10. Cihaz silme"
r=$(api ayse.jar /api/v1/devices/delete '{"name":"ayse-telefon"}'); echo "$r" | grep -q '"ok":true' && ok "telefon konsoldan silindi" || bad "silme: $r"
r=$(api bora.jar /api/v1/devices/delete '{"name":"aysenin-dizustu"}'); echo "$r" | grep -q "bulunamadı" && ok "Bora, Ayşe'nin cihazını silemedi" || bad "başkasının cihazı: $r"
sleep 3
r=$(nx sa1 python3 $W/cli.py $IA2 9000); [ "${r#HATA}" != "$r" ] && ok "silinen cihaza artık ulaşılamıyor" || bad "silinen cihaz hâlâ erişilebilir: $r"
pkill -INT -f "env GECIT_HOME=$W/sa2" 2>/dev/null; pkill -INT -f "connect -profile ayse-telefon"; sleep 1
conn sa2 ayse-telefon; sleep 4
grep -qi "reddetti\|rejected" $W/sa2.log && ok "silinen cihaz yeniden bağlanamıyor (sunucu reddetti)" || bad "silinen cihaz: $(tail -2 $W/sa2.log)"

echo
echo "SONUÇ / RESULT: $pass başarılı, $fail başarısız"
[ $fail -eq 0 ]
