package main

// Geçit Mesh şifreleme katmanı (cihazdan cihaza UDP)
//
// Noise IK desenine benzer, kuantum sonrası hibrit bir el sıkışma; yalnızca
// standart ilkel öğeler: X25519 (crypto/ecdh), ML-KEM-768 (crypto/mlkem, FIPS 203),
// HKDF-SHA256 (crypto/hkdf), AES-256-GCM (crypto/aes).
// Oturum anahtarları hem X25519 hem ML-KEM sırrına bağlıdır: biri kırılsa bile
// (ör. ileride kuantum bilgisayarla) kaydedilmiş trafik çözülemez.
//
// Başlatıcı (i), yanıtlayıcının (r) statik açık anahtarını koordinasyon
// sunucusundan bilir.
//
//   Mesaj 1 (i -> r): [1][idx_i:4][e_i:32][enc(s_i):48][ek_mlkem:1184][enc(ts):28]
//     ck,k1 = KDF(ck0, DH(e_i, s_r))   -> s_i şifrelenir (kimlik gizliliği)
//     ck,k2 = KDF(ck,  DH(s_i, s_r))   -> zaman damgası şifrelenir (i doğrulanır,
//                                         eski mesajların tekrarı reddedilir)
//   Mesaj 2 (r -> i): [2][idx_r:4][idx_i:4][e_r:32][ct_mlkem:1088][enc(""):16]
//     ck    = KDF(ck, DH(e_r, e_i))    -> ileri gizlilik
//     ck    = KDF(ck, ML-KEM sırrı)    -> kuantum sonrası ileri gizlilik
//     ck,k4 = KDF(ck, DH(e_r, s_i))    -> r doğrulanır
//   Taşıma anahtarları = HKDF(ck) -> (i->r, r->i)
//
//   Veri: [4][idx_alıcı:4][sayaç:8][AES-GCM(paket)], AAD = ilk 13 bayt,
//         nonce = 0000 || sayaç; kayan pencere ile tekrar saldırısı koruması.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

const (
	msgInit      = 1
	msgResp      = 2
	msgData      = 4
	msgSrvPing   = 5
	msgSrvPong   = 6
	msgPunch     = 7
	ekLen        = mlkem.EncapsulationKeySize768
	ctLen        = mlkem.CiphertextSize768
	initLen      = 1 + 4 + 32 + 48 + ekLen + 28
	respLen      = 1 + 4 + 4 + 32 + ctLen + 16
	dataHdrLen   = 1 + 4 + 8
	rekeyAfter   = 120 * time.Second
	rejectAfter  = 180 * time.Second
	maxCounter   = 1 << 60
	replayWindow = 2048
)

var (
	meshProtocolName = []byte("gecit-mesh-v2 X25519+MLKEM768 AESGCM SHA256")
	errDecrypt       = errors.New("şifre çözülemedi")
	errReplay        = errors.New("tekrar edilen paket")
	errExpired       = errors.New("oturum süresi doldu")
)

func kdf(ck, ikm []byte) (newCK, key []byte) {
	out, err := hkdf.Key(sha256.New, ikm, ck, "gecit", 64)
	if err != nil {
		panic(err)
	}
	return out[:32], out[32:]
}

func mixHash(h []byte, data ...[]byte) []byte {
	x := sha256.New()
	x.Write(h)
	for _, d := range data {
		x.Write(d)
	}
	return x.Sum(nil)
}

func newGCM(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return g
}

var zeroNonce = make([]byte, 12)

func seal(key, plain, aad []byte) []byte { return newGCM(key).Seal(nil, zeroNonce, plain, aad) }
func open_(key, ct, aad []byte) ([]byte, error) {
	p, err := newGCM(key).Open(nil, zeroNonce, ct, aad)
	if err != nil {
		return nil, errDecrypt
	}
	return p, nil
}

func dh(priv *ecdh.PrivateKey, pub []byte) ([]byte, error) {
	pk, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return priv.ECDH(pk) // tamamen sıfır sonuç (düşük dereceli nokta) hata döner
}

func newKey() *ecdh.PrivateKey {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func randIdx() uint32 {
	var b [4]byte
	rand.Read(b[:])
	return binary.LittleEndian.Uint32(b[:]) | 1 // 0 ayrılmış
}

// pendingInit, başlatıcı tarafında yanıt beklenen el sıkışma durumu.
type pendingInit struct {
	idx  uint32
	eph  *ecdh.PrivateKey
	kem  *mlkem.DecapsulationKey768
	ck   []byte
	h    []byte
	sent time.Time
}

func initialState(respPub []byte) (ck, h []byte) {
	ck = mixHash(nil, meshProtocolName)
	h = mixHash(ck, respPub)
	return
}

func tai64n(t time.Time) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b, uint64(t.Unix())+(1<<62))
	binary.BigEndian.PutUint32(b[8:], uint32(t.Nanosecond()))
	return b
}

// createInit, mesaj 1'i üretir.
func createInit(static *ecdh.PrivateKey, respPub []byte, now time.Time) ([]byte, *pendingInit, error) {
	ck, h := initialState(respPub)
	e := newKey()
	idx := randIdx()
	msg := make([]byte, 0, initLen)
	msg = append(msg, msgInit)
	msg = binary.LittleEndian.AppendUint32(msg, idx)
	msg = append(msg, e.PublicKey().Bytes()...)
	h = mixHash(h, e.PublicKey().Bytes())

	d1, err := dh(e, respPub)
	if err != nil {
		return nil, nil, err
	}
	ck, k1 := kdf(ck, d1)
	encS := seal(k1, static.PublicKey().Bytes(), h)
	h = mixHash(h, encS)
	msg = append(msg, encS...)

	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	ek := kem.EncapsulationKey().Bytes()
	h = mixHash(h, ek) // aşağıdaki AEAD ek'yi de doğrular
	msg = append(msg, ek...)

	d2, err := dh(static, respPub)
	if err != nil {
		return nil, nil, err
	}
	ck, k2 := kdf(ck, d2)
	encT := seal(k2, tai64n(now), h)
	h = mixHash(h, encT)
	msg = append(msg, encT...)
	return msg, &pendingInit{idx: idx, eph: e, kem: kem, ck: ck, h: h, sent: now}, nil
}

type initResult struct {
	senderIdx uint32
	peerPub   []byte
	ts        []byte
	ephPub    []byte
	kemEK     []byte
	ck, h     []byte
}

// consumeInit, yanıtlayıcı tarafında mesaj 1'i doğrular.
func consumeInit(static *ecdh.PrivateKey, msg []byte) (*initResult, error) {
	if len(msg) != initLen || msg[0] != msgInit {
		return nil, errDecrypt
	}
	myPub := static.PublicKey().Bytes()
	ck, h := initialState(myPub)
	r := &initResult{senderIdx: binary.LittleEndian.Uint32(msg[1:5]), ephPub: append([]byte(nil), msg[5:37]...)}
	h = mixHash(h, r.ephPub)
	d1, err := dh(static, r.ephPub)
	if err != nil {
		return nil, err
	}
	ck, k1 := kdf(ck, d1)
	encS := msg[37:85]
	if r.peerPub, err = open_(k1, encS, h); err != nil {
		return nil, err
	}
	h = mixHash(h, encS)
	d2, err := dh(static, r.peerPub)
	if err != nil {
		return nil, err
	}
	r.kemEK = msg[85 : 85+ekLen]
	h = mixHash(h, r.kemEK)
	ck, k2 := kdf(ck, d2)
	encT := msg[85+ekLen : initLen]
	if r.ts, err = open_(k2, encT, h); err != nil {
		return nil, err
	}
	r.h = mixHash(h, encT)
	r.ck = ck
	return r, nil
}

// createResp, mesaj 2'yi üretir ve oturumu kurar (yanıtlayıcı).
func createResp(ir *initResult) ([]byte, *keypair, error) {
	e := newKey()
	idx := randIdx()
	h := mixHash(ir.h, e.PublicKey().Bytes())
	d3, err := dh(e, ir.ephPub)
	if err != nil {
		return nil, nil, err
	}
	ck, _ := kdf(ir.ck, d3)
	ekey, err := mlkem.NewEncapsulationKey768(ir.kemEK)
	if err != nil {
		return nil, nil, err
	}
	ss, ct := ekey.Encapsulate()
	h = mixHash(h, ct)
	ck, _ = kdf(ck, ss)
	d4, err := dh(e, ir.peerPub)
	if err != nil {
		return nil, nil, err
	}
	ck, k4 := kdf(ck, d4)
	enc := seal(k4, nil, h)
	msg := make([]byte, 0, respLen)
	msg = append(msg, msgResp)
	msg = binary.LittleEndian.AppendUint32(msg, idx)
	msg = binary.LittleEndian.AppendUint32(msg, ir.senderIdx)
	msg = append(msg, e.PublicKey().Bytes()...)
	msg = append(msg, ct...)
	msg = append(msg, enc...)
	send, recv := transportKeys(ck)
	return msg, newKeypair(recv, send, idx, ir.senderIdx, false), nil // r: i->r alır, r->i gönderir
}

// consumeResp, başlatıcı tarafında mesaj 2'yi doğrular ve oturumu kurar.
func consumeResp(static *ecdh.PrivateKey, p *pendingInit, msg []byte) (*keypair, error) {
	if len(msg) != respLen || msg[0] != msgResp {
		return nil, errDecrypt
	}
	if binary.LittleEndian.Uint32(msg[5:9]) != p.idx {
		return nil, errDecrypt
	}
	ePub := msg[9:41]
	h := mixHash(p.h, ePub)
	d3, err := dh(p.eph, ePub)
	if err != nil {
		return nil, err
	}
	ck, _ := kdf(p.ck, d3)
	ct := msg[41 : 41+ctLen]
	h = mixHash(h, ct)
	ss, err := p.kem.Decapsulate(ct)
	if err != nil {
		return nil, err
	}
	ck, _ = kdf(ck, ss)
	d4, err := dh(static, ePub)
	if err != nil {
		return nil, err
	}
	ck, k4 := kdf(ck, d4)
	if _, err := open_(k4, msg[41+ctLen:respLen], h); err != nil {
		return nil, err
	}
	send, recv := transportKeys(ck)
	return newKeypair(send, recv, p.idx, binary.LittleEndian.Uint32(msg[1:5]), true), nil
}

func transportKeys(ck []byte) (iToR, rToI []byte) {
	out, err := hkdf.Key(sha256.New, nil, ck, "gecit transport", 64)
	if err != nil {
		panic(err)
	}
	return out[:32], out[32:]
}

// keypair: bir yöndeki gönderme ve alma anahtarları.
type keypair struct {
	send, recv  cipher.AEAD
	localIdx    uint32 // karşı taraf bu indeksle bize gönderir
	remoteIdx   uint32 // biz bu indeksle gönderiririz
	initiator   bool
	created     time.Time
	sendCounter atomic.Uint64
	mu          sync.Mutex
	window      replayFilter
}

func newKeypair(sendKey, recvKey []byte, local, remote uint32, initiator bool) *keypair {
	return &keypair{send: newGCM(sendKey), recv: newGCM(recvKey), localIdx: local, remoteIdx: remote,
		initiator: initiator, created: time.Now()}
}

func (k *keypair) expired(now time.Time) bool { return now.Sub(k.created) > rejectAfter }

// encrypt, veri paketini şifreler (payload boşsa keepalive).
func (k *keypair) encrypt(payload []byte) ([]byte, error) {
	if k.expired(time.Now()) {
		return nil, errExpired
	}
	return k.encryptTo(make([]byte, 0, dataHdrLen+len(payload)+16), payload)
}

// encryptTo, şifreli paketi dst[:0] üzerine yazar (bellek ayırmadan).
// Süre kontrolü çağırana aittir.
func (k *keypair) encryptTo(dst, payload []byte) ([]byte, error) {
	ctr := k.sendCounter.Add(1) - 1
	if ctr >= maxCounter {
		return nil, errExpired
	}
	out := dst[:dataHdrLen]
	out[0] = msgData
	binary.LittleEndian.PutUint32(out[1:5], k.remoteIdx)
	binary.LittleEndian.PutUint64(out[5:13], ctr)
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], ctr)
	return k.send.Seal(out, nonce[:], payload, out[:dataHdrLen]), nil
}

func (k *keypair) decrypt(pkt []byte) ([]byte, error) {
	return k.decryptInPlace(append([]byte(nil), pkt...), time.Now())
}

// decryptInPlace, paketi kendi tamponunda çözer; dönen dilim pkt'nin içindedir.
func (k *keypair) decryptInPlace(pkt []byte, now time.Time) ([]byte, error) {
	if len(pkt) < dataHdrLen+16 {
		return nil, errDecrypt
	}
	if k.expired(now) {
		return nil, errExpired
	}
	ctr := binary.LittleEndian.Uint64(pkt[5:13])
	if ctr >= maxCounter {
		return nil, errReplay
	}
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], ctr)
	p, err := k.recv.Open(pkt[dataHdrLen:dataHdrLen], nonce[:], pkt[dataHdrLen:], pkt[:dataHdrLen])
	if err != nil {
		return nil, errDecrypt
	}
	// Pencere kontrolü yalnızca doğrulanmış paketten sonra (sahte paketler pencereyi kaydıramaz).
	k.mu.Lock()
	ok := k.window.check(ctr)
	k.mu.Unlock()
	if !ok {
		return nil, errReplay
	}
	return p, nil
}

// replayFilter: RFC 6479 tarzı kayan pencere.
type replayFilter struct {
	last   uint64
	bitmap [replayWindow / 64]uint64
	init   bool
}

func (r *replayFilter) check(ctr uint64) bool {
	const blocks = replayWindow / 64
	if !r.init {
		r.init = true
		r.last = ctr
		r.bitmap[(ctr/64)%blocks] |= 1 << (ctr % 64)
		return true
	}
	if ctr+replayWindow-64 <= r.last && r.last >= replayWindow-64 {
		return false // çok eski
	}
	if ctr > r.last {
		cur, nxt := r.last/64, ctr/64
		diff := nxt - cur
		if diff > blocks {
			diff = blocks
		}
		for i := uint64(1); i <= diff; i++ {
			r.bitmap[(cur+i)%blocks] = 0
		}
		r.last = ctr
	}
	idx, bit := (ctr/64)%blocks, uint64(1)<<(ctr%64)
	if r.bitmap[idx]&bit != 0 {
		return false
	}
	r.bitmap[idx] |= bit
	return true
}
