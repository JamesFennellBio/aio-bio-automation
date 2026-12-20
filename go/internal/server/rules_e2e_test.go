package server_test

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qslims/internal/link"
	"qslims/internal/pki"
	"qslims/internal/proxy"
	"qslims/internal/rules"
	"qslims/internal/server"
	"qslims/internal/transport"
)

func TestRuleDistribution(t *testing.T) {
	dir := t.TempDir()
	if err := server.Init(dir, "Rules Lab", []string{"localhost", "127.0.0.1"}, true); err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ev := &events{}
	srv, err := server.Open(server.Config{Dir: dir, UDPPort: uint16(pc.LocalAddr().(*net.UDPAddr).Port),
		Heartbeat: 25 * time.Millisecond, Timeout: 400 * time.Millisecond, ChaffPct: 10, RequirePQ: true, Event: ev.add})
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeUDP(pc)
	go srv.Monitor()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	u, _ := url.Parse(up.URL)
	cert, err := pki.ServerCert(filepath.Join(dir, "pki"))
	if err != nil {
		t.Fatal(err)
	}
	px := proxy.New(proxy.Config{TLS: transport.ServerTLS(cert), Node: srv.HandleNode, Upstream: u})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go px.Serve(ln)
	stop := func() { srv.Close(); px.Close(); up.Close() }
	defer stop()

	k1, k2 := nodeKey(t), nodeKey(t)
	if err := srv.Enroll("opnode-1", k1.Public(), false); err != nil {
		t.Fatal(err)
	}
	if err := srv.Enroll("opnode-2", k2.Public(), false); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bundle := func(name string) transport.Bundle {
		b, err := srv.Bundle("Rules Lab", name, ln.Addr().String(), "localhost", "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	l1, err := link.Dial(ctx, bundle("opnode-1"), k1)
	if err != nil {
		t.Fatal(err)
	}
	l2, err := link.Dial(ctx, bundle("opnode-2"), k2)
	if err != nil {
		t.Fatal(err)
	}
	go l1.Run(ctx)
	go l2.Run(ctx)
	waitFor(t, "online", func() bool {
		return state(srv, "opnode-1").State == "online" && state(srv, "opnode-2").State == "online"
	})

	rs := []rules.Rule{}
	for _, l := range rules.Defaults {
		id, src, _ := strings.Cut(l, ":")
		r, err := rules.Parse(id, src)
		if err != nil {
			t.Fatal(err)
		}
		rs = append(rs, r)
	}
	tbl, err := rules.Compile(rs)
	if err != nil {
		t.Fatal(err)
	}
	raw := tbl.Bytes()
	// nothing yet
	if got, err := l2.PullRules(); err != nil || got != nil {
		t.Fatalf("initial pull: %v %v", got, err)
	}
	// node 1 pushes signed table → server stores + acknowledges hash
	h, err := l1.PushRules(raw)
	if err != nil {
		t.Fatal("push rules:", err)
	}
	if h != tbl.Hash() {
		t.Fatalf("ack hash %s, want %s", h, tbl.Hash())
	}
	stored, sh, from, _ := srv.RuleTable()
	if !bytes.Equal(stored, raw) || sh != tbl.Hash() || from != "opnode-1" {
		t.Fatal("server stored rule table mismatch", sh, from)
	}
	if !ev.has("rule.push") || !ev.has("from opnode-1") {
		t.Fatal("rule push event not logged")
	}
	// node 2 pulls the same table (the server distributes it)
	got, err := l2.PullRules()
	if err != nil {
		t.Fatal("pull rules:", err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatal("node 2 pulled a different table")
	}
	dec, err := rules.Decode(got)
	if err != nil || len(dec.Rules) != len(tbl.Rules) {
		t.Fatal("pulled table does not decode:", err)
	}
	// idempotent repush: no new ledger event
	ev.mu.Lock()
	before := len(ev.l)
	ev.mu.Unlock()
	if _, err := l2.PushRules(raw); err != nil {
		t.Fatal("idempotent repush:", err)
	}
	ev.mu.Lock()
	after := len(ev.l)
	ev.mu.Unlock()
	if after != before {
		t.Fatal("idempotent repush logged another event")
	}
	// second, different table replaces the first
	r2, _ := rules.Parse("R99", "IF DO < 10 THEN valve.o2 += 50")
	t2, _ := rules.Compile([]rules.Rule{r2})
	raw2 := t2.Bytes()
	if _, err := l2.PushRules(raw2); err != nil {
		t.Fatal("push table 2:", err)
	}
	if got, _ := l1.PullRules(); !bytes.Equal(got, raw2) {
		t.Fatal("node 1 did not get the updated table")
	}
	if _, sh, from, _ := srv.RuleTable(); sh != t2.Hash() || from != "opnode-2" {
		t.Fatal("server did not update table", sh, from)
	}
	// malformed table refused (and that node's session dropped)
	if _, err := l1.PushRules([]byte("not a rule table")); err == nil {
		t.Fatal("malformed rule table accepted")
	}
	l1.Drop()
	stop()

	// persistence: server reopened keeps the last table
	srvDir := dir
	pc2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv2, err := server.Open(server.Config{Dir: srvDir, UDPPort: uint16(pc2.LocalAddr().(*net.UDPAddr).Port)})
	if err != nil {
		t.Fatal("reopen with saved rules:", err)
	}
	defer srv2.Close()
	if raw3, h3, _, _ := srv2.RuleTable(); !bytes.Equal(raw3, raw2) || h3 != t2.Hash() {
		t.Fatal("rule table not persisted")
	}
}
