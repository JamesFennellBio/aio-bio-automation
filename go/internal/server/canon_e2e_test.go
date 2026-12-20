package server_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qslims/internal/canon"
	"qslims/internal/crypto/sig"
	"qslims/internal/link"
	"qslims/internal/pki"
	"qslims/internal/proxy"
	"qslims/internal/server"
	"qslims/internal/transport"
)

func leaves(n int) []transport.LeafEntry {
	out := make([]transport.LeafEntry, n)
	for i := range out {
		out[i].Seq = uint64(i)
		rand.Read(out[i].Open[:])
		rand.Read(out[i].Cipher[:])
	}
	return out
}

func TestCanonCoSign(t *testing.T) {
	dir := t.TempDir()
	if err := server.Init(dir, "Canon Lab", []string{"localhost", "127.0.0.1"}, true); err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ev := &events{}
	srv, err := server.Open(server.Config{Dir: dir, UDPPort: uint16(pc.LocalAddr().(*net.UDPAddr).Port),
		Heartbeat: 25 * time.Millisecond, Timeout: 400 * time.Millisecond, ChaffPct: 20, RequirePQ: true, Event: ev.add})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go srv.ServeUDP(pc)
	go srv.Monitor()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	cert, err := pki.ServerCert(filepath.Join(dir, "pki"))
	if err != nil {
		t.Fatal(err)
	}
	px := proxy.New(proxy.Config{TLS: transport.ServerTLS(cert), Node: srv.HandleNode, Upstream: u})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go px.Serve(ln)
	defer px.Close()

	k1, k2 := nodeKey(t), nodeKey(t)
	if err := srv.Enroll("opnode-1", k1.Public(), false); err != nil {
		t.Fatal(err)
	}
	if err := srv.Enroll("opnode-2", k2.Public(), false); err != nil {
		t.Fatal(err)
	}
	bundle := func(name string) transport.Bundle {
		b, err := srv.Bundle("Canon Lab", name, ln.Addr().String(), "localhost", "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l1, err := link.Dial(ctx, bundle("opnode-1"), k1)
	if err != nil {
		t.Fatal("dial 1:", err)
	}
	l2, err := link.Dial(ctx, bundle("opnode-2"), k2)
	if err != nil {
		t.Fatal("dial 2:", err)
	}
	defer l2.Close()
	go l1.Run(ctx)
	go l2.Run(ctx)
	waitFor(t, "both online", func() bool {
		return state(srv, "opnode-1").State == "online" && state(srv, "opnode-2").State == "online"
	})

	// submit leaves: both nodes' entries are sequenced by the server into ONE MMR
	e1, e2 := leaves(2), leaves(2)
	if err := l1.SubmitLeaves(e1); err != nil {
		t.Fatal("submit 1:", err)
	}
	if err := l2.SubmitLeaves(e2); err != nil {
		t.Fatal("submit 2:", err)
	}
	waitFor(t, "canon leaves", func() bool { return srv.Checkpoint().Leaves == 8 })
	cp := srv.Checkpoint()
	if cp.Quorum != 2 || cp.Agreed || len(cp.Cosigners) != 0 {
		t.Fatalf("fresh checkpoint: %+v", cp)
	}
	// expected root: the same leaves in server sequence order (node1 pair, node2 pair)
	cdir := t.TempDir()
	cs, _ := canon.Open(cdir)
	defer cs.Close()
	for i := range e1 {
		cs.Submit("opnode-1", []canon.Entry{{Seq: e1[i].Seq, Open: e1[i].Open, Cipher: e1[i].Cipher}})
	}
	for i := range e2 {
		cs.Submit("opnode-2", []canon.Entry{{Seq: e2[i].Seq, Open: e2[i].Open, Cipher: e2[i].Cipher}})
	}
	croot := cs.Root()
	if got, want := cp.Root, hex.EncodeToString(croot[:]); got != want {
		t.Fatalf("canonical root %s, want %s", got, want)
	}
	// the server's checkpoint signature verifies against the pinned server identity
	b := bundle("opnode-1")
	sk, _ := b.Key()
	root, _ := hex.DecodeString(cp.Root)
	ssig, _ := hex.DecodeString(cp.ServerSig)
	if err := sig.Verify(sk, transport.PurposeCkptServer, transport.CheckpointMsg(cp.Leaves, root), ssig, true); err != nil {
		t.Fatal("server checkpoint signature:", err)
	}

	// node 1 fetches + co-signs: 1/2, not agreed yet
	got, err := l1.Checkpoint()
	if err != nil {
		t.Fatal("fetch checkpoint:", err)
	}
	cp1, err := l1.CoSign(got)
	if err != nil {
		t.Fatal("co-sign 1:", err)
	}
	if cp1.Agreed || len(cp1.Cosigners) != 1 || cp1.Cosigners[0] != "opnode-1" {
		t.Fatalf("after 1 cosign: %+v", cp1)
	}
	// node 2 co-signs: 2/2, agreed + ledger event
	cp2, err := l2.CoSign(got)
	if err != nil {
		t.Fatal("co-sign 2:", err)
	}
	if !cp2.Agreed || len(cp2.Cosigners) != 2 {
		t.Fatalf("after 2 cosigns: %+v", cp2)
	}
	if !ev.has("mmr.agreed") || !ev.has("co-signed by 2/2") {
		t.Fatal("agreement event not logged")
	}
	// idempotent co-sign: no duplicate signer
	again, err := l1.CoSign(cp2)
	if err != nil || len(again.Cosigners) != 2 || !again.Agreed {
		t.Fatal("idempotent cosign:", again, err)
	}
	// status reflects submitted counts + cosign flag
	s1 := state(srv, "opnode-1")
	if s1.CanonNext != 2 || !s1.CkptSigned {
		t.Fatalf("node 1 status: %+v", s1)
	}
	// idempotent resubmit of identical leaf pairs
	if err := l1.SubmitLeaves(e1); err != nil {
		t.Fatal("idempotent resubmit:", err)
	}
	if srv.Checkpoint().Leaves != 8 {
		t.Fatal("idempotent resubmit grew the canonical MMR")
	}

	// new leaf → new checkpoint: old cosignatures do not carry over
	e3 := leaves(1)
	e3[0].Seq = 2
	if err := l1.SubmitLeaves(e3); err != nil {
		t.Fatal("submit 3:", err)
	}
	waitFor(t, "canon leaves 10", func() bool { return srv.Checkpoint().Leaves == 10 })
	cp3 := srv.Checkpoint()
	if cp3.Agreed || len(cp3.Cosigners) != 0 || cp3.Root == cp2.Root {
		t.Fatalf("new checkpoint carried old cosigns: %+v", cp3)
	}
	if _, err := l1.CoSign(cp2); err == nil {
		t.Fatal("stale checkpoint cosign accepted")
	}
	// link likely closed after stale error; reconnect node 1 for equivocation test
	l1.Drop()
	l1, err = link.Dial(ctx, bundle("opnode-1"), k1)
	if err != nil {
		t.Fatal("redial 1:", err)
	}
	go l1.Run(ctx)
	waitFor(t, "node 1 back", func() bool { return state(srv, "opnode-1").State == "online" })

	// equivocation: same local seq, different hashes → refused + node.fault
	evil := []transport.LeafEntry{{Seq: 0, Open: e1[0].Open, Cipher: e1[0].Cipher}}
	evil[0].Cipher[0] ^= 0xff
	if err := l1.SubmitLeaves(evil); err == nil || !strings.Contains(err.Error(), "equivocated") {
		t.Fatalf("equivocation not refused: %v", err)
	}
	if !ev.has("equivocation") {
		t.Fatal("equivocation not logged as node.fault")
	}
	if srv.Checkpoint().Leaves != 10 {
		t.Fatal("equivocation changed canonical MMR")
	}
}
