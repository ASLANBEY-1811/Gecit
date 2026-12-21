package main

// Bağımlılıksız QR kod üreticisi (ISO/IEC 18004, Model 2, bayt kipi).
// Telefonlar kamerayla okutup gecit:// bağlantısını açabilsin diye.

import (
	"errors"
	"fmt"
	"strings"
)

type qrECC int

const (
	qrL qrECC = iota
	qrM
)

var qrECCPerBlock = [2][41]int{
	{-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
	{-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28},
}

var qrNumBlocks = [2][41]int{
	{-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25},
	{-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49},
}

// QR: üretilmiş kod; Get(x, y) koyu modül mü.
type QR struct {
	Size    int
	modules [][]bool
	isFunc  [][]bool
	version int
	ecc     qrECC
}

func (q *QR) Get(x, y int) bool { return q.modules[y][x] }

func qrRawModules(ver int) int {
	r := (16*ver+128)*ver + 64
	if ver >= 2 {
		n := ver/7 + 2
		r -= (25*n-10)*n - 55
		if ver >= 7 {
			r -= 36
		}
	}
	return r
}

func qrDataCodewords(ver int, e qrECC) int {
	return qrRawModules(ver)/8 - qrECCPerBlock[e][ver]*qrNumBlocks[e][ver]
}

// EncodeQR, metni bayt kipinde kodlar; sığan en küçük sürümü seçer.
func EncodeQR(text string, e qrECC) (*QR, error) {
	data := []byte(text)
	ver := 0
	for v := 1; v <= 40; v++ {
		ccBits := 8
		if v >= 10 {
			ccBits = 16
		}
		if 4+ccBits+len(data)*8 <= qrDataCodewords(v, e)*8 {
			ver = v
			break
		}
	}
	if ver == 0 {
		return nil, errors.New("metin QR için çok uzun")
	}
	// Bit akışı
	var bits []bool
	put := func(v, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, (v>>i)&1 == 1)
		}
	}
	put(0b0100, 4)
	if ver >= 10 {
		put(len(data), 16)
	} else {
		put(len(data), 8)
	}
	for _, b := range data {
		put(int(b), 8)
	}
	capBits := qrDataCodewords(ver, e) * 8
	put(0, min(4, capBits-len(bits)))
	put(0, (8-len(bits)%8)%8)
	for pad := 0xEC; len(bits) < capBits; pad ^= 0xEC ^ 0x11 {
		put(pad, 8)
	}
	cw := make([]byte, len(bits)/8)
	for i, b := range bits {
		if b {
			cw[i>>3] |= 1 << (7 - uint(i&7))
		}
	}
	q := &QR{Size: ver*4 + 17, version: ver, ecc: e}
	q.modules = make([][]bool, q.Size)
	q.isFunc = make([][]bool, q.Size)
	for i := range q.modules {
		q.modules[i] = make([]bool, q.Size)
		q.isFunc[i] = make([]bool, q.Size)
	}
	q.drawFunctionPatterns()
	q.drawCodewords(q.addECCAndInterleave(cw))
	// En düşük cezalı maskeyi seç
	best, bestPen := 0, -1
	for m := 0; m < 8; m++ {
		q.applyMask(m)
		q.drawFormat(m)
		if p := q.penalty(); bestPen < 0 || p < bestPen {
			best, bestPen = m, p
		}
		q.applyMask(m) // geri al (XOR)
	}
	q.applyMask(best)
	q.drawFormat(best)
	q.isFunc = nil
	return q, nil
}

func (q *QR) set(x, y int, dark bool) {
	q.modules[y][x] = dark
	q.isFunc[y][x] = true
}

func (q *QR) drawFunctionPatterns() {
	for i := 0; i < q.Size; i++ {
		q.set(6, i, i%2 == 0)
		q.set(i, 6, i%2 == 0)
	}
	q.drawFinder(3, 3)
	q.drawFinder(q.Size-4, 3)
	q.drawFinder(3, q.Size-4)
	pos := q.alignmentPositions()
	n := len(pos)
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			if (i == 0 && j == 0) || (i == 0 && j == n-1) || (i == n-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					q.set(pos[i]+dx, pos[j]+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	q.drawFormat(0) // yer ayır
	q.drawVersion()
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func (q *QR) drawFinder(cx, cy int) {
	for dy := -4; dy <= 4; dy++ {
		for dx := -4; dx <= 4; dx++ {
			x, y := cx+dx, cy+dy
			if x >= 0 && x < q.Size && y >= 0 && y < q.Size {
				d := max(abs(dx), abs(dy))
				q.set(x, y, d != 2 && d != 4)
			}
		}
	}
}

func (q *QR) alignmentPositions() []int {
	if q.version == 1 {
		return nil
	}
	n := q.version/7 + 2
	step := 26
	if q.version != 32 {
		step = (q.version*4 + n*2 + 1) / (n*2 - 2) * 2
	}
	res := make([]int, n)
	res[0] = 6
	for i, p := n-1, q.Size-7; i >= 1; i, p = i-1, p-step {
		res[i] = p
	}
	return res
}

func (q *QR) drawFormat(mask int) {
	eb := 1 // L
	if q.ecc == qrM {
		eb = 0
	}
	data := eb<<3 | mask
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := (data<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return (bits>>i)&1 == 1 }
	for i := 0; i <= 5; i++ {
		q.set(8, i, bit(i))
	}
	q.set(8, 7, bit(6))
	q.set(8, 8, bit(7))
	q.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		q.set(14-i, 8, bit(i))
	}
	for i := 0; i < 8; i++ {
		q.set(q.Size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		q.set(8, q.Size-15+i, bit(i))
	}
	q.set(8, q.Size-8, true) // her zaman koyu modül
}

func (q *QR) drawVersion() {
	if q.version < 7 {
		return
	}
	rem := q.version
	for i := 0; i < 12; i++ {
		rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
	}
	bits := q.version<<12 | rem
	for i := 0; i < 18; i++ {
		b := (bits>>i)&1 == 1
		a, c := q.Size-11+i%3, i/3
		q.set(a, c, b)
		q.set(c, a, b)
	}
}

// ---- Reed-Solomon (GF(256), polinom 0x11D) ----

func gfMul(x, y byte) byte {
	var z int
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x11D)
		z ^= int((y>>uint(i))&1) * int(x)
	}
	return byte(z)
}

func rsDivisor(deg int) []byte {
	r := make([]byte, deg)
	r[deg-1] = 1
	root := byte(1)
	for i := 0; i < deg; i++ {
		for j := range r {
			r[j] = gfMul(r[j], root)
			if j+1 < len(r) {
				r[j] ^= r[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return r
}

func rsRemainder(data, div []byte) []byte {
	r := make([]byte, len(div))
	for _, b := range data {
		f := b ^ r[0]
		copy(r, r[1:])
		r[len(r)-1] = 0
		for i := range r {
			r[i] ^= gfMul(div[i], f)
		}
	}
	return r
}

func (q *QR) addECCAndInterleave(data []byte) []byte {
	nb := qrNumBlocks[q.ecc][q.version]
	eccLen := qrECCPerBlock[q.ecc][q.version]
	raw := qrRawModules(q.version) / 8
	short := nb - raw%nb
	shortLen := raw / nb
	div := rsDivisor(eccLen)
	var blocks [][]byte
	k := 0
	for i := 0; i < nb; i++ {
		dl := shortLen - eccLen
		if i >= short {
			dl++
		}
		d := data[k : k+dl]
		k += dl
		b := append([]byte(nil), d...)
		if i < short {
			b = append(b, 0) // hizalama için yer tutucu
		}
		b = append(b, rsRemainder(d, div)...)
		blocks = append(blocks, b)
	}
	var out []byte
	for i := range blocks[0] {
		for j, b := range blocks {
			if i != shortLen-eccLen || j >= short {
				out = append(out, b[i])
			}
		}
	}
	return out
}

func (q *QR) drawCodewords(data []byte) {
	i := 0
	for right := q.Size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < q.Size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				up := (right+1)&2 == 0
				y := vert
				if up {
					y = q.Size - 1 - vert
				}
				if !q.isFunc[y][x] && i < len(data)*8 {
					q.modules[y][x] = (data[i>>3]>>(7-uint(i&7)))&1 == 1
					i++
				}
			}
		}
	}
}

func (q *QR) applyMask(m int) {
	for y := 0; y < q.Size; y++ {
		for x := 0; x < q.Size; x++ {
			if q.isFunc[y][x] {
				continue
			}
			var inv bool
			switch m {
			case 0:
				inv = (x+y)%2 == 0
			case 1:
				inv = y%2 == 0
			case 2:
				inv = x%3 == 0
			case 3:
				inv = (x+y)%3 == 0
			case 4:
				inv = (x/3+y/2)%2 == 0
			case 5:
				inv = x*y%2+x*y%3 == 0
			case 6:
				inv = (x*y%2+x*y%3)%2 == 0
			case 7:
				inv = ((x+y)%2+x*y%3)%2 == 0
			}
			if inv {
				q.modules[y][x] = !q.modules[y][x]
			}
		}
	}
}

// penalty: standarttaki dört kural (ardışık, 2x2, bulucu benzeri, denge).
func (q *QR) penalty() int {
	n := q.Size
	res := 0
	finder := []bool{true, false, true, true, true, false, true}
	scan := func(get func(i int) bool) {
		// Kural 1: 5+ aynı renk
		run := 1
		for i := 1; i <= n; i++ {
			if i < n && get(i) == get(i-1) {
				run++
				continue
			}
			if run >= 5 {
				res += run - 2
			}
			run = 1
		}
		// Kural 3: 1:1:3:1:1 deseni, bir yanında 4 açık modül (sınır dışı açık sayılır)
		at := func(i int) bool { return i >= 0 && i < n && get(i) }
		for i := -4; i < n; i++ {
			match := true
			for k, f := range finder {
				if at(i+k) != f {
					match = false
					break
				}
			}
			if !match {
				continue
			}
			before, after := true, true
			for k := 1; k <= 4; k++ {
				if at(i - k) {
					before = false
				}
				if at(i + 6 + k) {
					after = false
				}
			}
			if before || after {
				res += 40
			}
		}
	}
	for y := 0; y < n; y++ {
		scan(func(i int) bool { return q.modules[y][i] })
	}
	for x := 0; x < n; x++ {
		scan(func(i int) bool { return q.modules[i][x] })
	}
	dark := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			c := q.modules[y][x]
			if c {
				dark++
			}
			if x < n-1 && y < n-1 && c == q.modules[y][x+1] && c == q.modules[y+1][x] && c == q.modules[y+1][x+1] {
				res += 3
			}
		}
	}
	total := n * n
	k := (abs(dark*20-total*10)+total-1)/total - 1
	return res + k*10
}

// SVG, kodu ölçeklenebilir SVG olarak üretir (4 modül sessiz alan).
func (q *QR) SVG(dark, light string) string {
	var b strings.Builder
	s := q.Size + 8
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges"><rect width="%d" height="%d" fill="%s"/><path fill="%s" d="`, s, s, s, s, light, dark)
	for y := 0; y < q.Size; y++ {
		for x := 0; x < q.Size; x++ {
			if q.modules[y][x] {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+4, y+4)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}

// Terminal çizer: her karakter iki modül satırını gösterir (▀, ön plan üst, arka plan alt).
// Renkler ANSI ile açıkça siyah/beyaz verilir; koyu ve açık terminal temalarında okunur.
func (q *QR) Terminal() string {
	const quiet = 2
	n := q.Size + 2*quiet
	dark := func(x, y int) bool {
		x, y = x-quiet, y-quiet
		return x >= 0 && y >= 0 && x < q.Size && y < q.Size && q.modules[y][x]
	}
	var b strings.Builder
	for y := 0; y < n; y += 2 {
		for x := 0; x < n; x++ {
			fg, bg := 97, 107 // beyaz
			if dark(x, y) {
				fg = 30
			}
			if y+1 >= n || !dark(x, y+1) {
				bg = 107
			} else {
				bg = 40
			}
			fmt.Fprintf(&b, "\x1b[%d;%dm▀", fg, bg)
		}
		b.WriteString("\x1b[0m\n")
	}
	return b.String()
}
