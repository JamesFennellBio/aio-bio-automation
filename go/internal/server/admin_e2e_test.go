package server_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qslims/internal/link"
	"qslims/internal/pki"
	"qslims/internal/proxy"
	"qslims/internal/server"
	"qslims/internal/transport"
)

func TestAdminAndEonEpoch(t *testing.T) {
	dir := t.TempDir()
	if err := server.Init(dir, "Admin Lab", []string{"localhost", "127.0.0.1"}, true); err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ev := &events{}
	srv, err := server.Open(server.Config{Dir: dir, UDPPort: uint16(pc.LocalAddr().(*net.UDPAddr).Port),
		Heartbeat: 25 * time.Millisecond, Timeout: 400 * time.Millisecond, ChaffPct: 10,
		RequirePQ: true, Eon: 17, Admin: "admin-node", Event: ev.add})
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

	ka, k2, k3 := nodeKey(t), nodeKey(t), nodeKey(t)
	if err := srv.Enroll("admin-node", ka.Public(), false); err != nil {
		t.Fatal(err)
	}
	if err := srv.Enroll("opnode-2", k2.Public(), false); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bundle := func(name string) transport.Bundle {
		b, err := srv.Bundle("Admin Lab", name, ln.Addr().String(), "localhost", "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	la, err := link.Dial(ctx, bundle("admin-node"), ka)
	if err != nil {
		t.Fatal("dial admin:", err)
	}
	defer la.Close()
	l2, err := link.Dial(ctx, bundle("opnode-2"), k2)
	if err != nil {
		t.Fatal("dial 2:", err)
	}
	go la.Run(ctx)
	go l2.Run(ctx)
	waitFor(t, "online", func() bool {
		return state(srv, "admin-node").State == "online" && state(srv, "opnode-2").State == "online"
	})
	// real eon# from Config, session epoch# starts at 1 and increments per session
	if la.Eon != 17 || la.Epoch != 1 || l2.Eon != 17 || l2.Epoch != 2 {
		t.Fatalf("session meta: admin eon#%d epoch#%d · opnode-2 eon#%d epoch#%d", la.Eon, la.Epoch, l2.Eon, l2.Epoch)
	}

	// a signed op from a non-admin enrolled node is refused + logged (no unauth revoke)
	if _, err := l2.Admin(transport.AdminRevoke, "admin-node"); err == nil || !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("non-admin admin op accepted: %v", err)
	}
	if !ev.has("admin.denied") {
		t.Fatal("admin denial not logged")
	}
	waitFor(t, "denied node dropped", func() bool { return state(srv, "opnode-2").State == "FAULT" })
	l2.Drop()

	// admin lists nodes, reloads nodes.json, revokes a node
	st, err := la.AdminStatus()
	if err != nil || len(st) != 2 {
		t.Fatalf("admin nodes: %v %+v", err, st)
	}
	// external enroll for node 3, then signed admin reload picks it up
	nf := filepath.Join(dir, "nodes.json")
	b, err := os.ReadFile(nf)
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]any
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	list = append(list, map[string]any{"name": "opnode-3", "key": hex.EncodeToString(k3.Public().Bytes()), "added": time.Now().UTC()})
	nb, _ := json.Marshal(list)
	if err := os.WriteFile(nf, nb, 0o600); err != nil {
		t.Fatal(err)
	}
	rl, err := la.AdminReload()
	if err != nil || len(rl.Added) != 1 || !strings.Contains(rl.Added[0], "opnode-3") {
		t.Fatalf("admin reload: %v %+v", err, rl)
	}
	if !ev.has("admin.reload") {
		t.Fatal("admin reload not logged")
	}
	if err := la.AdminRevoke("opnode-3"); err != nil {
		t.Fatal("admin revoke:", err)
	}
	if st, _ := la.AdminStatus(); len(st) != 2 { // admin-node + opnode-2 still enrolled
		t.Fatalf("after revoke nodes: %+v", st)
	}
	if !ev.has("admin.revoke") || !ev.has("revoked opnode-3") {
		t.Fatal("admin revoke not logged")
	}
	if _, err := la.Admin("bogus", ""); err == nil {
		t.Fatal("unknown admin op accepted")
	}

	// a stale eon# packet is rejected by the server
	l2b, err := link.Dial(ctx, bundle("opnode-2"), k2)
	if err != nil {
		t.Fatal("redial 2:", err)
	}
	go l2b.Run(ctx)
	waitFor(t, "node 2 back", func() bool { return state(srv, "opnode-2").State == "online" })
	l2b.Eon = 99
	if _, err := l2b.Status(); err == nil {
		t.Fatal("stale eon# packet accepted")
	}
	if !ev.has("stale wire eon#/epoch#") {
		t.Fatal("stale eon rejection not logged")
	}
	l2b.Drop()
}
