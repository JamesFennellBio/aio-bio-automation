package proxy

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	"qslims/internal/pki"
	"qslims/internal/transport"
)

func TestPerIPCapAndHandshakeDeadline(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	pki.Init(dir, "T", []string{"localhost"}, pki.Ed25519)
	cert, _ := pki.ServerCert(dir)
	p := New(Config{TLS: transport.ServerTLS(cert), MaxPerIP: 2, HandshakeTimeout: 300 * time.Millisecond})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go p.Serve(ln)
	defer p.Close()
	// two idle conns that never speak TLS hold both slots
	var held []net.Conn
	for range 2 {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	time.Sleep(50 * time.Millisecond)
	c3, _ := net.Dial("tcp", ln.Addr().String())
	c3.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c3.Read(make([]byte, 1)); err == nil {
		t.Fatal("third conn from one IP was served")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("third conn not closed by the cap")
	}
	// the slow-loris pair is cut at the handshake deadline, freeing the slots
	for _, c := range held {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("idle conn got data")
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("idle conn outlived the handshake deadline")
		}
	}
	// the handshake goroutines may still be returning right after the sockets close
	deadline := time.Now().Add(2 * time.Second)
	p.Stats.Lock()
	for p.Stats.NotPQ < 2 && time.Now().Before(deadline) {
		p.Stats.Unlock()
		time.Sleep(10 * time.Millisecond)
		p.Stats.Lock()
	}
	if p.Stats.Refused != 1 || p.Stats.NotPQ != 2 {
		p.Stats.Unlock()
		t.Fatalf("refused %d, handshake-failed %d", p.Stats.Refused, p.Stats.NotPQ)
	}
	p.Stats.Unlock()
}
