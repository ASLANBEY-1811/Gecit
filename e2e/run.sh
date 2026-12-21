#!/bin/bash
# Geçit uçtan uca test: gerçek TUN, rotalar, NAT, mesh — Linux ağ ad alanlarıyla.
#
#  [istemci A] 192.168.100.2 ─┐
#                             ├─ [sunucu] 192.168.100.1 | 198.51.100.1 ── [internet] 198.51.100.2 (HTTP)
#  [istemci B] 192.168.100.3 ─┘   (köprü yok; A ve B ayrı veth)
#
# İnternet ad alanının 192.168.100.0/24'e rotası yok: istemciler internete
# YALNIZCA tünel + NAT üzerinden çıkabilir.
set -u
# Tüm istemciler dosya tabanlı DNS kullansın: sanal ağdan resolvectl çağrılırsa
# (arayüz numaraları ad alanına göre farklı) test makinesinin gerçek DNS'i bozulur.
export GECIT_DNS=file
BIN=${BIN:-./gecit}; NT=${NT:-/tmp/nettool}; W=$(mktemp -d)
NS=/run/netns; mkdir -p $NS
pass=0; fail=0
ok(){ echo "  ✓ $1"; pass=$((pass+1)); }
bad(){ echo "  ✗ $1"; fail=$((fail+1)); }
nx(){ local n=$1; shift; nsenter --net=$NS/$n "$@"; }
cleanup(){
  kill $(jobs -p) 2>/dev/null; sleep 1
  for n in srv cla clb net; do umount $NS/g$n 2>/dev/null; rm -f $NS/g$n; done
  [ -n "${KEEP:-}" ] && echo "günlükler / logs: $W" || rm -rf $W
}
trap cleanup EXIT
for n in srv cla clb net; do touch $NS/g$n; unshare --net=$NS/g$n true; nx g$n $NT up lo; done

nx gsrv $NT veth sa ca $NS/gcla; nx gsrv $NT veth sb cb $NS/gclb; nx gsrv $NT veth si ni $NS/gnet
nx gsrv $NT addr sa 192.168.100.1/25; nx gsrv $NT addr sb 192.168.100.129/25; nx gsrv $NT addr si 198.51.100.1/24
for i in sa sb si; do nx gsrv $NT up $i; done
nx gcla $NT addr ca 192.168.100.2/25;   nx gcla $NT up ca; nx gcla $NT route 0.0.0.0/0 192.168.100.1
nx gclb $NT addr cb 192.168.100.130/25; nx gclb $NT up cb; nx gclb $NT route 0.0.0.0/0 192.168.100.129
nx gnet $NT addr ni 198.51.100.2/24;    nx gnet $NT up ni
# "internet": sunucunun dış adresine varsayılan rota (sunucunun kendi trafiği için)
nx gsrv $NT route 0.0.0.0/0 198.51.100.2

mkdir -p $W/www && echo "internet-merhaba" > $W/www/index.html
(cd $W/www && exec nsenter --net=$NS/gnet python3 -m http.server 80 --bind 198.51.100.2 >/dev/null 2>&1) &
# istemciler arası doğrudan UDP için A <-> B'ye sunucu üzerinden yönlendirme yerine NAT'sız erişim:
# A ve B, sunucu ad alanı üzerinden 192.168.100.0/24 içinde birbirini görür (sunucu ileri yönlendirir).

echo "== kurulum / setup"
nx gsrv $BIN init -dir $W/srv -sni vpn.test -listen :443 -public 192.168.100.1:443 >/dev/null || bad init
nx gsrv $BIN adduser -config $W/srv/server.json -name alfa >/dev/null
nx gsrv $BIN adduser -config $W/srv/server.json -name beta >/dev/null
sed -i 's/192.168.100.1:443/192.168.100.129:443/' $W/srv/beta.json
nsenter --net=$NS/gsrv $BIN server -config $W/srv/server.json > $W/srv.log 2>&1 &
sleep 1.5
grep -q "listening" $W/srv.log && ok "sunucu başladı / server up" || { bad "sunucu"; cat $W/srv.log; exit 1; }

echo "== tünel öncesi / before tunnel"
nx gcla curl -s -m 3 http://198.51.100.2/ >/dev/null && bad "VPN'siz internete erişildi (test düzeneği hatalı)" || ok "VPN olmadan internet yok (beklenen)"

echo "== tam tünel / full tunnel (alfa)"
# DNS testini ana sistemi bozmadan yapmak için alfa kendi mount ad alanında, sahte resolv.conf ile çalışır
printf 'nameserver 9.9.9.9\n' > $W/resolv.conf
nsenter --net=$NS/gcla unshare --mount sh -c "mount --bind $W/resolv.conf /etc/resolv.conf && exec env GECIT_DNS=file GECIT_HOME=$W/a $BIN connect -config $W/srv/alfa.json" > $W/a.log 2>&1 &
APID=$!
for i in $(seq 1 30); do grep -q "connected ✓" $W/a.log && break; sleep 0.3; done
grep -q "connected ✓" $W/a.log && ok "alfa bağlandı" || { bad "alfa bağlanamadı"; cat $W/a.log; }
r=$(nx gcla curl -s -m 5 http://198.51.100.2/)
[ "$r" = "internet-merhaba" ] && ok "tünel+NAT üzerinden internet (HTTP)" || bad "tünelden internet yok: '$r'"
nx gcla $NT show | grep -q "gecit0" && ok "gecit0 arayüzü var" || bad "arayüz yok"
nx gcla cat /proc/net/route | awk '$1=="gecit0" && $2=="00000000" && $8=="00000080"' | grep -q . && ok "0.0.0.0/1 rotası" || bad "0/1 rotası yok"
nx gcla cat /proc/net/route | awk '$2=="0164A8C0" && $8=="FFFFFFFF"' | grep -q . && ok "sunucuya istisna rotası (bypass)" || bad "bypass yok"
grep -q "nameserver 10.8.0.1" $W/resolv.conf && ok "DNS tünel DNS'ine (MagicDNS) ayarlandı" || bad "DNS ayarlanmadı: $(cat $W/resolv.conf)"
# büyük dosya
head -c 3000000 /dev/urandom > $W/www/big.bin
s=$(nx gcla curl -s -m 20 http://198.51.100.2/big.bin | sha256sum | cut -c1-16); e=$(sha256sum < $W/www/big.bin | cut -c1-16)
[ "$s" = "$e" ] && ok "3 MB indirme bütünlüğü" || bad "büyük dosya bozuk"

echo "== yalnızca mesh / mesh only (beta)"
python3 - "$W/srv/beta.json" <<'P'
import json,sys; p=sys.argv[1]; c=json.load(open(p)); c["full_tunnel"]=False; c["mesh"]=True; c["set_dns"]=False; json.dump(c,open(p,"w"))
P
python3 - "$W/srv/alfa.json" <<'P'
import json,sys; p=sys.argv[1]; c=json.load(open(p)); c["mesh"]=True; json.dump(c,open(p,"w"))
P
kill -INT $APID; wait $APID 2>/dev/null
grep -q "nameserver 9.9.9.9" $W/resolv.conf && ok "çıkışta DNS geri yüklendi" || bad "DNS geri yüklenmedi"
nx gcla cat /proc/net/route | grep -q gecit0 && bad "çıkışta rotalar kalmış" || ok "bağlantı kesilince rotalar temizlendi"
nx gcla cat /proc/net/route | awk '$2=="0164A8C0" && $8=="FFFFFFFF"' | grep -q . && bad "bypass rotası kalmış" || ok "bypass rotası temizlendi"

nsenter --net=$NS/gcla unshare --mount sh -c "mount --bind $W/resolv.conf /etc/resolv.conf && exec env GECIT_DNS=file GECIT_HOME=$W/a $BIN connect -config $W/srv/alfa.json" > $W/a.log 2>&1 &
nsenter --net=$NS/gclb env GECIT_HOME=$W/b $BIN connect -config $W/srv/beta.json > $W/b.log 2>&1 &
for i in $(seq 1 40); do grep -q "beta ile doğrudan" $W/a.log && grep -q "alfa ile doğrudan" $W/b.log && break; sleep 0.3; done
grep -q "mesh_key" $W/srv/alfa.json && ok "mesh anahtarı üretilip kaydedildi" || bad "mesh anahtarı kaydedilmedi"
grep -q "beta ile doğrudan" $W/a.log && ok "alfa<->beta doğrudan P2P bağlantı" || { bad "P2P kurulamadı"; tail -5 $W/a.log $W/b.log; }
nx gclb curl -s -m 3 http://198.51.100.2/ >/dev/null && bad "mesh-only istemci internete tünelden çıktı" || ok "beta (bölünmüş tünel) internete tünelden çıkmıyor"
(nx gclb python3 -c "
import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('10.8.0.3',9000));s.listen(1)
c,a=s.accept();c.sendall(b'beta-cevap:'+a[0].encode());c.close()" &) ; sleep 0.5
r=$(nx gcla python3 -c "
import socket;s=socket.create_connection(('10.8.0.3',9000),3);print(s.recv(100).decode())")
[ "$r" = "beta-cevap:10.8.0.2" ] && ok "alfa -> beta TCP (mesh IP'leri üzerinden)" || bad "mesh TCP: '$r'"
echo "  sunucu günlüğü: $(grep -c 'joined' $W/srv.log) mesh katılımı"

echo "== MagicDNS (cihaz adları)"
cat > $W/dnsq.py <<'P'
import socket,struct,sys
name=sys.argv[1]; q=b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'
for l in name.split('.'): q+=bytes([len(l)])+l.encode()
q+=b'\x00\x00\x01\x00\x01'
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); s.sendto(q,('10.8.0.1',53)); r,_=s.recvfrom(512)
rc=r[3]&15; an=struct.unpack('>H',r[6:8])[0]
print(socket.inet_ntoa(r[-4:]) if rc==0 and an else ('NXDOMAIN' if rc==3 else 'rc%d'%rc))
P
r=$(nx gcla python3 $W/dnsq.py beta.gecit); [ "$r" = "10.8.0.3" ] && ok "beta.gecit -> 10.8.0.3" || bad "MagicDNS beta: '$r'"
r=$(nx gclb python3 $W/dnsq.py sunucu.gecit); [ "$r" = "10.8.0.1" ] && ok "sunucu.gecit -> 10.8.0.1 (bölünmüş tünelden)" || bad "MagicDNS sunucu: '$r'"
r=$(nx gcla python3 $W/dnsq.py yok.gecit); [ "$r" = "NXDOMAIN" ] && ok "bilinmeyen ad NXDOMAIN" || bad "NXDOMAIN: '$r'"
grep -q "search gecit" $W/resolv.conf && ok "kısa ad araması (search gecit) ayarlandı" || bad "search yok: $(cat $W/resolv.conf)"

echo "== P2P engelli: sunucu üzerinden aktarma / relay fallback"
pkill -INT -f "gecit connect"; sleep 1.5
nsenter --net=$NS/gsrv iptables -I FORWARD -p udp -s 192.168.100.0/24 -d 192.168.100.0/24 -j DROP
nsenter --net=$NS/gcla unshare --mount sh -c "mount --bind $W/resolv.conf /etc/resolv.conf && exec env GECIT_DNS=file GECIT_HOME=$W/a $BIN connect -config $W/srv/alfa.json" > $W/a2.log 2>&1 &
nsenter --net=$NS/gclb env GECIT_HOME=$W/b $BIN connect -config $W/srv/beta.json > $W/b2.log 2>&1 &
for i in $(seq 1 30); do grep -q "connected ✓" $W/a2.log && grep -q "connected ✓" $W/b2.log && break; sleep 0.3; done
sleep 4
(nx gclb python3 -c "
import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('10.8.0.3',9001));s.listen(1)
c,a=s.accept();c.sendall(b'relay-ok');c.close()" &) ; sleep 0.5
r=$(nx gcla python3 -c "
import socket;s=socket.create_connection(('10.8.0.3',9001),5);print(s.recv(100).decode())")
[ "$r" = "relay-ok" ] && ok "P2P yokken trafik sunucu üzerinden akıyor" || bad "aktarma çalışmadı: '$r'"
grep -q "beta ile doğrudan" $W/a2.log && bad "P2P engelliyken eşler arası doğrudan bağlantı raporlandı" || ok "P2P engelliyken eşler arası doğrudan bağlantı yok (beklenen)"
nsenter --net=$NS/gsrv iptables -D FORWARD -p udp -s 192.168.100.0/24 -d 192.168.100.0/24 -j DROP

echo "== exit node: internete beta üzerinden çıkış"
pkill -INT -f "gecit connect"; sleep 1.5
nx gnet $NT route 192.168.100.128/25 198.51.100.1   # beta'nın kendi internet erişimi
cat > $W/ipecho.py <<'P'
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b=self.client_address[0].encode(); self.send_response(200); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self,*a): pass
http.server.HTTPServer(('198.51.100.2',8080),H).serve_forever()
P
(exec nsenter --net=$NS/gnet python3 $W/ipecho.py) &
python3 - "$W/srv/beta.json" "$W/srv/alfa.json" <<'P'
import json,sys
b=json.load(open(sys.argv[1])); b.update(full_tunnel=False, mesh=True, offer_exit=True, set_dns=False); json.dump(b,open(sys.argv[1],"w"))
a=json.load(open(sys.argv[2])); a.update(full_tunnel=True, mesh=True, exit_node="beta"); json.dump(a,open(sys.argv[2],"w"))
P
nsenter --net=$NS/gclb env GECIT_HOME=$W/b $BIN connect -config $W/srv/beta.json > $W/b3.log 2>&1 &
sleep 1
nsenter --net=$NS/gcla unshare --mount sh -c "mount --bind $W/resolv.conf /etc/resolv.conf && exec env GECIT_DNS=file GECIT_HOME=$W/a $BIN connect -config $W/srv/alfa.json" > $W/a3.log 2>&1 &
for i in $(seq 1 40); do grep -q "beta ile doğrudan" $W/a3.log && break; sleep 0.3; done
sleep 1
grep -q "exit node" $W/b3.log && ok "beta çıkış noktası oldu" || bad "beta çıkış noktası değil: $(grep -i exit $W/b3.log)"
r=$(nx gcla curl -s -m 5 http://198.51.100.2:8080/)
[ "$r" = "192.168.100.130" ] && ok "alfa internete beta üzerinden çıkıyor (görünen IP $r)" || bad "exit node: görünen IP '$r' (beklenen 192.168.100.130)"
r=$(nx gclb curl -s -m 3 http://198.51.100.2:8080/)
[ "$r" = "192.168.100.130" ] && ok "beta kendi internetini kullanmaya devam ediyor" || bad "beta interneti: '$r'"
# Güvenlik: alfa, beta üzerinden özel ağlara (ör. sunucunun 192.168.100.1'i) çıkamamalı
python3 - "$W/srv/alfa.json" <<'P'
import json,sys
a=json.load(open(sys.argv[1])); a.update(exit_node=""); json.dump(a,open(sys.argv[1],"w"))
P

echo "== VPN UDP hızlı yol ve engelli ağda TLS'e dönüş"
pkill -INT -f "gecit connect"; sleep 1.5
python3 - "$W/srv/alfa.json" <<'P'
import json,sys
a=json.load(open(sys.argv[1])); a.update(full_tunnel=True, mesh=False, exit_node=""); json.dump(a,open(sys.argv[1],"w"))
P
nsenter --net=$NS/gcla unshare --mount sh -c "mount --bind $W/resolv.conf /etc/resolv.conf && exec env GECIT_DNS=file GECIT_HOME=$W/a $BIN connect -config $W/srv/alfa.json" > $W/a4.log 2>&1 &
for i in $(seq 1 30); do grep -q "sunucu ile doğrudan" $W/a4.log && break; sleep 0.3; done
grep -q "sunucu ile doğrudan" $W/a4.log && ok "VPN UDP hızlı yolu kuruldu (mesh kapalıyken de)" || bad "UDP hızlı yol yok"
r=$(nx gcla curl -s -m 5 http://198.51.100.2/); [ "$r" = "internet-merhaba" ] && ok "internet UDP hızlı yoldan çalışıyor" || bad "UDP internet: '$r'"
pkill -INT -f "gecit connect"; sleep 1.5
nx gsrv iptables -I INPUT -p udp --dport 443 -j DROP     # sıkı engelli ağ: UDP kapalı
nsenter --net=$NS/gcla unshare --mount sh -c "mount --bind $W/resolv.conf /etc/resolv.conf && exec env GECIT_DNS=file GECIT_HOME=$W/a $BIN connect -config $W/srv/alfa.json" > $W/a5.log 2>&1 &
for i in $(seq 1 30); do grep -q "connected ✓" $W/a5.log && break; sleep 0.3; done
sleep 4
r=$(nx gcla curl -s -m 5 http://198.51.100.2/); [ "$r" = "internet-merhaba" ] && ok "UDP engelliyken TLS (HTTPS) yoluyla çalışıyor" || bad "TLS'e dönüş: '$r'"
grep -q "sunucu ile doğrudan" $W/a5.log && bad "UDP engelliyken UDP kuruldu?" || ok "UDP engelliyken UDP kullanılmadı (beklenen)"
nx gsrv iptables -D INPUT -p udp --dport 443 -j DROP
pkill -INT -f "gecit connect"; sleep 1.5

echo "== erişim kuralları (ACL)"
python3 - "$W/srv/server.json" "$W/srv/alfa.json" "$W/srv/beta.json" <<'P'
import json,sys
c=json.load(open(sys.argv[1])); c["acl"]={"rules":[{"from":["alfa"],"to":["beta:9200","internet"]},{"from":["beta"],"to":["internet"]}]}; json.dump(c,open(sys.argv[1],"w"))
a=json.load(open(sys.argv[2])); a.update(full_tunnel=True, mesh=True, exit_node=""); json.dump(a,open(sys.argv[2],"w"))
b=json.load(open(sys.argv[3])); b.update(full_tunnel=False, mesh=True, offer_exit=False); json.dump(b,open(sys.argv[3],"w"))
P
pkill -HUP -f "gecit server"; sleep 1
grep -q "reloaded" $W/srv.log && ok "kurallar çalışan sunucuya yüklendi (SIGHUP)" || bad "yeniden yükleme yok"
nsenter --net=$NS/gclb env GECIT_HOME=$W/b $BIN connect -config $W/srv/beta.json > $W/b6.log 2>&1 &
nsenter --net=$NS/gcla unshare --mount sh -c "mount --bind $W/resolv.conf /etc/resolv.conf && exec env GECIT_DNS=file GECIT_HOME=$W/a $BIN connect -config $W/srv/alfa.json" > $W/a6.log 2>&1 &
for i in $(seq 1 40); do grep -q "beta ile doğrudan" $W/a6.log && break; sleep 0.3; done
cat > $W/srv2.py <<'P'
import socket,sys,threading
def serve(p):
    s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind((sys.argv[1],p));s.listen(5)
    while True:
        c,_=s.accept();c.sendall(b'ok%d'%p);c.close()
for p in (9200,9201): threading.Thread(target=serve,args=(p,),daemon=True).start()
threading.Event().wait(60)
P
(nx gclb python3 $W/srv2.py 10.8.0.3 &) ; (nx gcla python3 $W/srv2.py 10.8.0.2 &) ; sleep 0.7
tc(){ nx $1 python3 -c "
import socket
try:
    s=socket.create_connection(('$2',$3),3);print(s.recv(10).decode())
except Exception as e: print('ENGEL')"; }
r=$(tc gcla 10.8.0.3 9200); [ "$r" = "ok9200" ] && ok "alfa -> beta:9200 izinli (P2P)" || bad "izinli port: '$r'"
r=$(tc gcla 10.8.0.3 9201); [ "$r" = "ENGEL" ] && ok "alfa -> beta:9201 engellendi" || bad "yasak port açık: '$r'"
r=$(tc gclb 10.8.0.2 9200); [ "$r" = "ENGEL" ] && ok "beta -> alfa yeni bağlantı engellendi" || bad "ters yön açık: '$r'"
r=$(nx gclb curl -s -m 3 http://sunucu.gecit/ 2>/dev/null; nx gclb python3 $W/dnsq.py beta.gecit); [ "$r" = "10.8.0.3" ] && ok "DNS kurallardan bağımsız çalışıyor" || bad "DNS: '$r'"
python3 - "$W/srv/server.json" <<'P'
import json,sys
c=json.load(open(sys.argv[1])); c.pop("acl",None); json.dump(c,open(sys.argv[1],"w"))
P
pkill -HUP -f "gecit server"; sleep 1.5
r=$(tc gcla 10.8.0.3 9201); [ "$r" = "ok9201" ] && ok "kurallar kaldırılınca erişim serbest" || bad "ACL kaldırma: '$r'"
pkill -INT -f "gecit connect"; sleep 1.5

echo "== alt ağ yönlendirici: beta ev ağını (172.16.5.0/24) paylaşıyor"
touch $NS/glan; unshare --net=$NS/glan true; nx glan $NT up lo
nx gclb $NT veth bl ll $NS/glan; nx gclb $NT addr bl 172.16.5.1/24; nx gclb $NT up bl
nx glan $NT addr ll 172.16.5.10/24; nx glan $NT up ll
mkdir -p $W/lanwww && echo "lan-merhaba" > $W/lanwww/index.html
(cd $W/lanwww && exec nsenter --net=$NS/glan python3 -m http.server 80 --bind 172.16.5.10 >/dev/null 2>&1) &
python3 - "$W/srv/beta.json" "$W/srv/alfa.json" <<'P'
import json,sys
b=json.load(open(sys.argv[1])); b.update(full_tunnel=False, mesh=True, offer_exit=False, share_lan=["172.16.5.0/24"]); json.dump(b,open(sys.argv[1],"w"))
a=json.load(open(sys.argv[2])); a.update(full_tunnel=True, mesh=True, exit_node=""); json.dump(a,open(sys.argv[2],"w"))
P
nsenter --net=$NS/gclb env GECIT_HOME=$W/b $BIN connect -config $W/srv/beta.json > $W/b7.log 2>&1 &
sleep 1
nsenter --net=$NS/gcla unshare --mount sh -c "mount --bind $W/resolv.conf /etc/resolv.conf && exec env GECIT_DNS=file GECIT_HOME=$W/a $BIN connect -config $W/srv/alfa.json" > $W/a7.log 2>&1 &
for i in $(seq 1 40); do grep -q "beta ile doğrudan" $W/a7.log && grep -q "paylaşılan ağ" $W/a7.log && break; sleep 0.3; done
grep -q "sharing LAN" $W/b7.log && ok "beta ev ağını paylaşıyor" || bad "paylaşım yok: $(grep -i lan $W/b7.log)"
grep -q "paylaşılan ağ / shared LAN: 172.16.5.0/24" $W/a7.log && ok "alfa ev ağı rotasını kurdu" || bad "rota yok"
r=$(nx gcla curl -s -m 5 http://172.16.5.10/); [ "$r" = "lan-merhaba" ] && ok "alfa -> beta'nın ev ağındaki cihaz (P2P)" || bad "ev ağına erişim: '$r'"
pkill -INT -f "gecit connect"; sleep 1.5
nx gsrv iptables -I FORWARD -p udp -s 192.168.100.0/24 -d 192.168.100.0/24 -j DROP
nsenter --net=$NS/gclb env GECIT_HOME=$W/b $BIN connect -config $W/srv/beta.json > $W/b8.log 2>&1 &
sleep 1
nsenter --net=$NS/gcla unshare --mount sh -c "mount --bind $W/resolv.conf /etc/resolv.conf && exec env GECIT_DNS=file GECIT_HOME=$W/a $BIN connect -config $W/srv/alfa.json" > $W/a8.log 2>&1 &
for i in $(seq 1 30); do grep -q "paylaşılan ağ" $W/a8.log && break; sleep 0.3; done
sleep 2
r=$(nx gcla curl -s -m 6 http://172.16.5.10/); [ "$r" = "lan-merhaba" ] && ok "P2P yokken ev ağına sunucu üzerinden erişim" || bad "sunucu üzerinden ev ağı: '$r'"
nx gsrv iptables -D FORWARD -p udp -s 192.168.100.0/24 -d 192.168.100.0/24 -j DROP
python3 - "$W/srv/server.json" <<'P'
import json,sys
c=json.load(open(sys.argv[1])); c["acl"]={"rules":[{"from":["alfa"],"to":["internet"]},{"from":["beta"],"to":["internet"]}]}; json.dump(c,open(sys.argv[1],"w"))
P
pkill -HUP -f "gecit server"; sleep 1.5
r=$(nx gcla curl -s -m 4 http://172.16.5.10/); [ -z "$r" ] && ok "ACL: internet izni ev ağına erişim sayılmıyor" || bad "ACL ev ağını engellemedi: '$r'"
python3 - "$W/srv/server.json" <<'P'
import json,sys
c=json.load(open(sys.argv[1])); c["acl"]["rules"][0]["to"].append("172.16.5.0/24:80"); json.dump(c,open(sys.argv[1],"w"))
P
pkill -HUP -f "gecit server"; sleep 1.5
r=$(nx gcla curl -s -m 5 http://172.16.5.10/); [ "$r" = "lan-merhaba" ] && ok "ACL: 172.16.5.0/24:80 kuralıyla ev ağına izin" || bad "ACL ağ kuralı: '$r'"
python3 - "$W/srv/server.json" <<'P'
import json,sys
c=json.load(open(sys.argv[1])); c.pop("acl",None); json.dump(c,open(sys.argv[1],"w"))
P
pkill -HUP -f "gecit server"; sleep 1
pkill -INT -f "gecit connect"; sleep 1.5
umount $NS/glan; rm -f $NS/glan

echo "== güvenlik / security"
# Yanlış token
python3 - "$W/srv/alfa.json" "$W/bad.json" <<'P'
import json,sys; c=json.load(open(sys.argv[1])); c["token"]="x"*43; json.dump(c,open(sys.argv[2],"w"))
P
python3 - "$W/bad.json" <<'P'
import json,sys; p=sys.argv[1]; c=json.load(open(p)); c["set_dns"]=False; json.dump(c,open(p,"w"))
P
GECIT_HOME=$W/x timeout 10 nsenter --net=$NS/gcla $BIN connect -config $W/bad.json > $W/x.log 2>&1
grep -q "reddetti" $W/x.log && ok "geçersiz token reddedildi" || bad "geçersiz token: $(tail -1 $W/x.log)"
r=$(nx gcla curl -sk -m 3 https://192.168.100.1/)
echo "$r" | grep -q "Welcome to nginx" && ok "tarayıcıya sıradan nginx sayfası görünüyor" || bad "sahte site: $r"

echo "== sunucu kapanışı / server shutdown"
nsenter --net=$NS/gsrv iptables -t nat -S | grep -q MASQUERADE && ok "NAT kuralı etkin" || bad "NAT kuralı yok"
pkill -INT -f "gecit server" ; sleep 1.5
nsenter --net=$NS/gsrv iptables -t nat -S | grep -q MASQUERADE && bad "NAT kuralı kalmış" || ok "sunucu çıkışta iptables'ı temizledi"
echo
echo "SONUÇ / RESULT: $pass başarılı, $fail başarısız"
[ $fail -eq 0 ]
