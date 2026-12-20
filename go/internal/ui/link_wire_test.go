package ui

import (
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"qslims/internal/crypto/sig"
	"qslims/internal/mock"
	"qslims/internal/pki"
	"qslims/internal/proxy"
	"qslims/internal/server"
	"qslims/internal/transport"
)

// the LINK view against a REAL server + proxy on localhost
func TestLinkWire(t *testing.T) {
	srvDir, data := t.TempDir(), t.TempDir()
	if err := server.Init(srvDir, "Wire Lab", []string{"localhost"}, true); err != nil {
		t.Fatal(err)
	}
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	srv, err := server.Open(server.Config{Dir: srvDir, UDPPort: uint16(pc.LocalAddr().(*net.UDPAddr).Port),
		Heartbeat: 50 * time.Millisecond, Timeout: 2 * time.Second, ChaffPct: 30})
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeUDP(pc)
	go srv.Monitor()
	cert, _ := pki.ServerCert(filepath.Join(srvDir, "pki"))
	px := proxy.New(proxy.Config{TLS: transport.ServerTLS(cert), Node: srv.HandleNode})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go px.Serve(ln)
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			srv.Close()
			px.Close()
		}
	}
	defer stop()

	// the node's key + bundle, where the opnode looks by default: DATA/link/
	seed := make([]byte, sig.SeedSize)
	rand.Read(seed)
	me, _ := sig.FromSeed(seed, true)
	os.MkdirAll(filepath.Join(data, "link"), 0o700)
	os.WriteFile(filepath.Join(data, "link", "node.key"), append([]byte{1}, seed...), 0o600)
	srv.Enroll("opnode-1", me.Public(), false)
	b, _ := srv.Bundle("Wire Lab", "opnode-1", ln.Addr().String(), "localhost", "127.0.0.1")
	b.Save(filepath.Join(data, "link", "opnode-1.join.json"))

	m := newTestModelAt(t, false, data, nil)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 45})
	m.Tab = TLink
	if !strings.Contains(ansi.Strip(m.View()), "NOT JOINED") {
		t.Fatal("LINK view should say not joined before StartLink")
	}
	bp, kp := mock.FindLink(data)
	if err := m.Sim.StartLink(bp, kp); err != nil {
		t.Fatal(err)
	}
	defer m.Sim.StopLink()
	for end := time.Now().Add(12 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		v := m.Sim.Net()
		if v.State == "up" && len(v.Nodes) == 1 && v.Nodes[0].State == "online" && v.HaveRTT && v.RootLen > 0 && v.HaveCkpt && v.Ckpt.Agreed {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("link never came up: %+v", v)
		}
	}
	m.Update(tickMsg{}) // drains link events into the ledger
	for _, md := range []Mode{Boomer, Normal, Vim} {
		m.Mode = md
		out := ansi.Strip(m.View())
		for _, want := range []string{"● UP", "X25519MLKEM768", "ML-DSA-65 ✓", "opnode-1", "● online", "PQ ✓", "≋ chaff 30%", "server-sequenced MMR", "co-signed 1/1 ✓"} {
			if !strings.Contains(out, want) {
				t.Fatalf("%s: LINK view missing %q:\n%s", md, want, out)
			}
		}
		for i, r := range strings.Split(m.View(), "\n") {
			if w := ansi.StringWidth(r); w != 140 {
				t.Fatalf("%s: row %d is %d wide", md, i, w)
			}
		}
	}
	joined := false
	for _, e := range m.Sim.Events {
		if strings.Contains(e.Text, "joined") && strings.Contains(e.Text, "X25519MLKEM768") {
			joined = true
		}
	}
	if !joined {
		t.Fatal("the join was not written to the ledger")
	}

	// server goes away → the view says DOWN, and that goes into the ledger once
	stop()
	for end := time.Now().Add(8 * time.Second); m.Sim.Net().State != "down"; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("link never noticed the server died")
		}
	}
	m.Update(tickMsg{})
	if out := ansi.Strip(m.View()); !strings.Contains(out, "✖ DOWN") || !strings.Contains(out, "retry in") {
		t.Fatalf("down state not shown:\n%s", out)
	}
	down := 0
	for _, e := range m.Sim.Events {
		if strings.Contains(e.Text, "link down") {
			down++
		}
	}
	if down != 1 {
		t.Fatalf("%d 'link down' ledger entries, want exactly 1", down)
	}
}
