package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func benchKeypairs(b *testing.B) (*keypair, *keypair) {
	si, sr := newKey(), newKey()
	m1, pend, _ := createInit(si, sr.PublicKey().Bytes(), time.Now())
	ir, _ := consumeInit(sr, m1)
	m2, kr, _ := createResp(ir)
	ki, err := consumeResp(si, pend, m2)
	if err != nil {
		b.Fatal(err)
	}
	return ki, kr
}

func BenchmarkMeshSealOpen(b *testing.B) {
	ki, kr := benchKeypairs(b)
	pkt := make([]byte, 1400)
	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ct, _ := ki.encrypt(pkt)
		if _, err := kr.decrypt(ct); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFrameWriteRead(b *testing.B) {
	pr, pw := io.Pipe()
	w := bufio.NewWriterSize(pw, 64*1024)
	r := bufio.NewReaderSize(pr, 64*1024)
	pkt := make([]byte, 1400)
	go func() {
		for i := 0; i < b.N; i++ {
			writeFrame(w, pkt)
			if i%32 == 31 {
				w.Flush()
			}
		}
		w.Flush()
		pw.Close()
	}()
	buf := make([]byte, maxPacket)
	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := readFrame(r, buf); err != nil {
			b.Fatal(err)
		}
	}
}

type countDev struct {
	n     atomic.Int64
	bytes atomic.Int64
	block chan struct{}
}

func (c *countDev) Read(p []byte) (int, error) { <-c.block; return 0, io.EOF }
func (c *countDev) Write(p []byte) (int, error) {
	c.n.Add(1)
	c.bytes.Add(int64(len(p)))
	return len(p), nil
}
func (c *countDev) Close() error { return nil }

// BenchmarkMeshUDP: gerçek UDP (loopback) üzerinden doğrudan mesh hızı.
func BenchmarkMeshUDP(b *testing.B) {
	env := startServer(&testing.T{})
	ca, _ := env.store.AddUser("alfa")
	cb, _ := env.store.AddUser("beta")
	srv := netip.MustParseAddrPort(env.addr).Addr()
	devB := &countDev{block: make(chan struct{})}
	mk := func(cc ClientConfig, ip string, dev Device) *Mesh {
		m, err := newMesh(newKey(), dev, netip.MustParseAddr(ip), srv, 0)
		if err != nil {
			b.Fatal(err)
		}
		cfg := cc
		go m.runControl(func(ctx context.Context) (net.Conn, error) { return dialTLS(ctx, env.addr, &cfg) }, cc.Token, cc.SNI)
		return m
	}
	ma := mk(ca, "10.8.0.2", &countDev{block: make(chan struct{})})
	mb := mk(cb, "10.8.0.3", devB)
	defer ma.Close()
	defer mb.Close()
	for i := 0; i < 100; i++ {
		_, _, pa := ma.Status()
		_, _, pb := mb.Status()
		if len(pa) == 1 && pa[0].Direct && len(pb) == 1 && pb[0].Direct {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	pkt := ipPacket("10.8.0.2", "10.8.0.3", string(make([]byte, 1360)))
	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	b.ResetTimer()
	start := time.Now()
	for i := 0; i < b.N; i++ {
		if !ma.TrySend(pkt) {
			b.Fatal("direct yok")
		}
	}
	for j := 0; j < 100 && devB.n.Load() < int64(b.N); j++ {
		time.Sleep(10 * time.Millisecond)
	}
	el := time.Since(start).Seconds()
	b.StopTimer()
	b.ReportMetric(float64(devB.n.Load())/float64(b.N)*100, "%delivered")
	b.ReportMetric(float64(devB.bytes.Load())*8/el/1e6, "Mbit/s")
}

// srcDev: Read her çağrıda hazır paketi döner (sınırsız kaynak).
type srcDev struct {
	pkt  []byte
	stop atomic.Bool
}

func (s *srcDev) Read(p []byte) (int, error) {
	if s.stop.Load() {
		return 0, io.EOF
	}
	return copy(p, s.pkt), nil
}
func (s *srcDev) Write(p []byte) (int, error) { return len(p), nil }
func (s *srcDev) Close() error                { s.stop.Store(true); return nil }

// BenchmarkTunnelTLS: istemci TUN -> TLS -> sunucu TUN hızı (1 sn).
func BenchmarkTunnelTLS(b *testing.B) {
	env := startServer(&testing.T{})
	cnt := &countDev{block: make(chan struct{})}
	env.srv.dev = cnt
	cc, _ := env.store.AddUser("hiz")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, br, _, err := dialTunnel(ctx, env.addr, &cc)
	if err != nil {
		b.Fatal(err)
	}
	src := &srcDev{pkt: ipPacket("10.8.0.2", "8.8.8.8", string(make([]byte, 1360)))}
	out := make(chan []byte, queueLen)
	var rx, tx atomic.Uint64
	var mesh atomic.Pointer[Mesh]
	b.ReportAllocs()
	b.ResetTimer()
	go tunReader(src, out, mesh.Load, &tx)
	go pump(ctx, c, br, src, out, &rx, nil)
	time.Sleep(time.Second)
	src.Close()
	b.StopTimer()
	b.ReportMetric(float64(cnt.bytes.Load())*8/1e6, "Mbit/s")
}
