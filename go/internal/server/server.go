// Package server: the Q-SLIMS server core. it sits behind the proxy, which
// hands it every "qslims/1" connection that already passed PQ TLS.
//
//	DIR/pki/         CA + TLS leaf (internal/pki)
//	DIR/server.key   32-byte identity seed (Ed25519 [+ML-DSA-65]), 0600
//	DIR/nodes.json   enrolled nodes: name → identity public key
//
// it tracks every node's sealed-UDP heartbeat (FAULT after Timeout of
// silence), counts real vs chaff datagrams, and collects signed ledger-root
// reports so divergence between nodes is visible.
package server

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"qslims/internal/canon"
	"qslims/internal/crypto/qhash"
	"qslims/internal/crypto/sig"
	"qslims/internal/pki"
	"qslims/internal/rules"
	"qslims/internal/transport"
)

type Config struct {
	Dir       string
	UDPPort   uint16 // what Welcome tells nodes (the port ServeUDP listens on)
	Heartbeat time.Duration
	Timeout   time.Duration
	ChaffPct  uint8
	Quorum    int                     // opnode co-signatures needed for a checkpoint; 0 = all online nodes
	RequirePQ bool                    // refuse transcript signatures without ML-DSA
	Eon       uint32                  // eon# stamped on post-handshake wire packets (DIR/eon manifest; 0 = dev/none)
	Admin     string                  // enrolled node name allowed signed admin ops ("" = none)
	Event     func(kind, text string) // → ledger (cmd wires it)
	Log       func(format string, args ...any)
}

type node struct {
	name  string
	key   sig.PublicKey
	added time.Time
	st    transport.NodeStatus
	sess  *sess // nil when not connected
}

type sess struct {
	id    [8]byte
	ch    *transport.Channel
	node  *node
	addr  *net.UDPAddr
	conn  *tls.Conn
	eon   uint32
	epoch uint64
	fault bool
}

type ckptKey struct {
	leaves uint64
	root   qhash.Sum
}

type ckptState struct {
	leaves  uint64
	root    qhash.Sum
	sig     []byte
	at      time.Time
	cosigns map[string][]byte // node name → signature
}

type Server struct {
	c         Config
	signer    *sig.Signer
	pq        bool
	mu        sync.Mutex
	nodes     map[string]*node
	byID      map[[8]byte]*sess
	epoch     uint64
	canon     *canon.Store
	ckpt      *ckptState
	cosigns   map[ckptKey]map[string][]byte
	agreed    map[ckptKey]bool
	ruleBytes []byte
	ruleHash  string
	ruleFrom  string
	ruleAt    time.Time
	pc        net.PacketConn
	stop      chan struct{}
	once      sync.Once
}

type enrolled struct {
	Name  string    `json:"name"`
	Key   string    `json:"key"`
	Added time.Time `json:"added"`
}

const (
	keyFile   = "server.key"
	nodesFile = "nodes.json"
)

// Init creates a server directory: PKI, identity, empty enrollment list.
func Init(dir, lab string, hosts []string, pq bool) error {
	algo := pki.Ed25519
	if pq {
		algo = pki.MLDSA65
	}
	if err := pki.Init(filepath.Join(dir, "pki"), lab, hosts, algo); err != nil {
		return err
	}
	seed := make([]byte, sig.SeedSize)
	rand.Read(seed)
	f, err := os.OpenFile(filepath.Join(dir, keyFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append([]byte{boolByte(pq)}, seed...)); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return writeJSON(filepath.Join(dir, nodesFile), []enrolled{})
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}

func writeJSON(path string, v any) error {
	j, _ := json.MarshalIndent(v, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(j, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func Open(c Config) (*Server, error) {
	if c.Heartbeat == 0 {
		c.Heartbeat = time.Second
	}
	if c.Timeout == 0 {
		c.Timeout = 10 * c.Heartbeat
	}
	if c.Log == nil {
		c.Log = func(string, ...any) {}
	}
	if c.Event == nil {
		c.Event = func(string, string) {}
	}
	if c.ChaffPct > 90 {
		return nil, errors.New("server: chaff share above 90% is just a flood")
	}
	raw, err := os.ReadFile(filepath.Join(c.Dir, keyFile))
	if err != nil {
		return nil, err
	}
	if len(raw) != 1+sig.SeedSize {
		return nil, errors.New("server: bad server.key")
	}
	pq := raw[0] == 1
	signer, err := sig.FromSeed(raw[1:], pq)
	clear(raw)
	if err != nil {
		return nil, err
	}
	cs, err := canon.Open(filepath.Join(c.Dir, "canon"))
	if err != nil {
		return nil, err
	}
	s := &Server{c: c, signer: signer, pq: pq, nodes: map[string]*node{}, byID: map[[8]byte]*sess{},
		canon: cs, cosigns: map[ckptKey]map[string][]byte{}, agreed: map[ckptKey]bool{}, stop: make(chan struct{})}
	if err := s.loadNodes(); err != nil {
		cs.Close()
		return nil, err
	}
	if err := s.loadCosigns(); err != nil {
		cs.Close()
		return nil, err
	}
	if err := s.loadRules(); err != nil {
		cs.Close()
		return nil, err
	}
	return s, nil
}

const ruleFile = "rules.qrul"

func (s *Server) loadRules() error {
	b, err := os.ReadFile(filepath.Join(s.c.Dir, ruleFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	t, err := rules.Decode(b)
	if err != nil {
		return fmt.Errorf("server: %s: %w", ruleFile, err)
	}
	s.ruleBytes, s.ruleHash, s.ruleFrom, s.ruleAt = b, t.Hash(), "disk", time.Now().UTC()
	return nil
}

func (s *Server) storeRule(nodeName string, raw []byte) (string, error) {
	if len(raw) == 0 || len(raw) > transport.MaxRuleTable {
		return "", transport.ErrFrame
	}
	t, err := rules.Decode(raw)
	if err != nil {
		return "", err
	}
	h := t.Hash()
	s.mu.Lock()
	if s.ruleHash == h && bytesEq(s.ruleBytes, raw) {
		s.mu.Unlock()
		return h, nil
	}
	path := filepath.Join(s.c.Dir, ruleFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		s.mu.Unlock()
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		s.mu.Unlock()
		return "", err
	}
	s.ruleBytes, s.ruleHash, s.ruleFrom, s.ruleAt = append([]byte(nil), raw...), h, nodeName, time.Now().UTC()
	s.mu.Unlock()
	s.c.Event("rule.push", fmt.Sprintf("rule table %s… · %d rules · %d B · from %s", h[:16], len(t.Rules), len(raw), nodeName))
	return h, nil
}

// RuleTable: the current server-distributed QRUL table (nil if none yet).
func (s *Server) RuleTable() (raw []byte, hash, from string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.ruleBytes...), s.ruleHash, s.ruleFrom, s.ruleAt
}

type cosignRec struct {
	Leaves uint64 `json:"leaves"`
	Root   string `json:"root"`
	Node   string `json:"node"`
	Sig    string `json:"sig"`
}

const cosignFile = "cosigns.jsonl"

func (s *Server) loadCosigns() error {
	b, err := os.ReadFile(filepath.Join(s.c.Dir, "canon", cosignFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	lines := strings.Split(string(b), "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r cosignRec
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			if i == len(lines)-1 { // torn final line from a crash: drop it
				break
			}
			return fmt.Errorf("server: cosigns.jsonl:%d: %w", i+1, err)
		}
		root, err1 := hex.DecodeString(r.Root)
		sg, err2 := hex.DecodeString(r.Sig)
		if err1 != nil || err2 != nil || len(root) != 32 || r.Node == "" {
			return fmt.Errorf("server: cosigns.jsonl:%d: corrupt", i+1)
		}
		var rk qhash.Sum
		copy(rk[:], root)
		k := ckptKey{r.Leaves, rk}
		if s.cosigns[k] == nil {
			s.cosigns[k] = map[string][]byte{}
		}
		s.cosigns[k][r.Node] = sg
	}
	return nil
}

func (s *Server) appendCosign(leaves uint64, root qhash.Sum, name string, sg []byte) error {
	f, err := os.OpenFile(filepath.Join(s.c.Dir, "canon", cosignFile), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	j, _ := json.Marshal(cosignRec{Leaves: leaves, Root: hex.EncodeToString(root[:]), Node: name, Sig: hex.EncodeToString(sg)})
	if _, err := f.Write(append(j, '\n')); err != nil {
		f.Close()
		return err
	}
	err = f.Sync()
	return errors.Join(err, f.Close())
}

func (s *Server) loadNodes() error {
	var list []enrolled
	j, err := os.ReadFile(filepath.Join(s.c.Dir, nodesFile))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(j, &list); err != nil {
		return fmt.Errorf("server: nodes.json: %w", err)
	}
	for _, e := range list {
		b, err := hex.DecodeString(e.Key)
		if err != nil {
			return fmt.Errorf("server: node %q: %w", e.Name, err)
		}
		k, err := sig.ParsePublicKey(b)
		if err != nil {
			return fmt.Errorf("server: node %q: %w", e.Name, err)
		}
		s.nodes[e.Name] = &node{name: e.Name, key: k, added: e.Added,
			st: transport.NodeStatus{Name: e.Name, State: "never"}}
	}
	return nil
}

// Reload re-reads nodes.json (after `enroll`/`revoke` from the CLI while the
// server runs: SIGHUP). removed or re-keyed nodes lose their live session.
func (s *Server) Reload() (added, removed []string, err error) {
	fresh := &Server{c: s.c, nodes: map[string]*node{}}
	if err := fresh.loadNodes(); err != nil {
		return nil, nil, err
	}
	var drop []*tls.Conn
	s.mu.Lock()
	for name, n := range s.nodes {
		f, ok := fresh.nodes[name]
		if ok && bytesEq(f.key.Bytes(), n.key.Bytes()) {
			continue
		}
		if n.sess != nil {
			delete(s.byID, n.sess.id)
			drop = append(drop, n.sess.conn)
		}
		delete(s.nodes, name)
		removed = append(removed, name+" ("+fp(n.key)+")")
	}
	for name, f := range fresh.nodes {
		if _, ok := s.nodes[name]; !ok {
			s.nodes[name] = f
			added = append(added, name+" ("+fp(f.key)+")")
		}
	}
	s.mu.Unlock()
	for _, c := range drop {
		c.Close()
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed, nil
}

func bytesEq(a, b []byte) bool { return string(a) == string(b) }

func (s *Server) saveNodes() error {
	list := []enrolled{}
	for _, n := range s.nodes {
		list = append(list, enrolled{Name: n.name, Key: hex.EncodeToString(n.key.Bytes()), Added: n.added})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return writeJSON(filepath.Join(s.c.Dir, nodesFile), list)
}

func (s *Server) Public() sig.PublicKey { return s.signer.Public() }
func (s *Server) PQ() bool              { return s.pq }

// Enroll adds (or with replace, re-keys) a node.
func (s *Server) Enroll(name string, key sig.PublicKey, replace bool) error {
	if name == "" || len(name) > 64 {
		return errors.New("server: bad node name")
	}
	if s.c.RequirePQ && key.ML == nil {
		return errors.New("server: policy requires ML-DSA, and this node key has none")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.nodes[name]; ok && !replace {
		return fmt.Errorf("server: %q is already enrolled", name)
	}
	s.nodes[name] = &node{name: name, key: key, added: time.Now().UTC(),
		st: transport.NodeStatus{Name: name, State: "never"}}
	if err := s.saveNodes(); err != nil {
		return err
	}
	s.c.Event("node.enroll", fmt.Sprintf("enrolled %s (key %s)", name, fp(key)))
	return nil
}

// Revoke removes a node and drops its live session.
func (s *Server) Revoke(name string) error {
	s.mu.Lock()
	n, ok := s.nodes[name]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("server: %q is not enrolled", name)
	}
	delete(s.nodes, name)
	err := s.saveNodes()
	var c *tls.Conn
	if n.sess != nil {
		c = n.sess.conn
	}
	s.mu.Unlock()
	if c != nil {
		c.Close()
	}
	s.c.Event("node.revoke", "revoked "+name)
	return err
}

func fp(k sig.PublicKey) string {
	h := pki.Fingerprint(k.Bytes())
	return h[:16]
}

// Bundle: the join file for an enrolled node.
func (s *Server) Bundle(lab, name, addr, serverName, udpHost string) (transport.Bundle, error) {
	s.mu.Lock()
	_, ok := s.nodes[name]
	s.mu.Unlock()
	if !ok {
		return transport.Bundle{}, fmt.Errorf("server: %q is not enrolled", name)
	}
	ca, err := pki.CAPEM(filepath.Join(s.c.Dir, "pki"))
	if err != nil {
		return transport.Bundle{}, err
	}
	_, cafp, err := pki.Pool(ca)
	if err != nil {
		return transport.Bundle{}, err
	}
	return transport.Bundle{Version: 1, Lab: lab, Node: name, Server: addr, ServerName: serverName,
		UDP: udpHost, CA: ca, CAFP: cafp, ServerKey: hex.EncodeToString(s.signer.Public().Bytes()),
		RequirePQ: s.c.RequirePQ}, nil
}

func (s *Server) params() transport.Params {
	return transport.Params{UDPPort: s.c.UDPPort, Heartbeat: s.c.Heartbeat, Timeout: s.c.Timeout, ChaffPct: s.c.ChaffPct}
}

// HandleNode: the proxy's callback for "qslims/1". runs until the node leaves.
func (s *Server) HandleNode(c *tls.Conn, info transport.TLSInfo) {
	c.SetDeadline(time.Now().Add(15 * time.Second))
	ex, err := transport.Exporter(c.ConnectionState())
	if err != nil {
		return
	}
	lookup := func(name string) (sig.PublicKey, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if n, ok := s.nodes[name]; ok {
			return n.key, nil
		}
		return sig.PublicKey{}, transport.ErrNotEnrolled
	}
	s.mu.Lock()
	s.epoch++
	epoch := s.epoch
	s.mu.Unlock()
	ses, err := transport.Server(c, ex, s.signer, lookup, s.c.RequirePQ, s.params().Encode(), s.c.Eon, epoch)
	if err != nil {
		s.c.Log("server: %s: %v", c.RemoteAddr(), err)
		s.c.Event("node.refused", fmt.Sprintf("%s: %v", c.RemoteAddr(), err))
		return
	}
	ch, err := ses.UDP(false)
	if err != nil {
		return
	}
	se := &sess{id: ses.ID, ch: ch, conn: c, eon: ses.Eon, epoch: ses.Epoch}
	s.mu.Lock()
	n, ok := s.nodes[ses.Peer]
	if !ok { // revoked mid-handshake
		s.mu.Unlock()
		return
	}
	if old := n.sess; old != nil { // one session per node: the new one wins
		delete(s.byID, old.id)
		old.conn.Close()
	}
	se.node = n
	n.sess = se
	s.byID[se.id] = se
	n.st.State, n.st.Why = "online", ""
	n.st.Addr = c.RemoteAddr().String()
	n.st.TLS = info.String()
	n.st.PQSig = ses.PQSig
	n.st.LastBeat = time.Now()
	s.mu.Unlock()
	s.c.Event("node.join", fmt.Sprintf("%s joined from %s · %s · ML-DSA %v", ses.Peer, c.RemoteAddr(), info, ses.PQSig))

	bye := s.loop(c, n, se)

	s.mu.Lock()
	if n.sess == se {
		n.sess = nil
		delete(s.byID, se.id)
		if bye {
			n.st.State, n.st.Why = "offline", "said goodbye"
		} else {
			n.st.State, n.st.Why = "FAULT", "link lost"
		}
	}
	s.mu.Unlock()
	if bye {
		s.c.Event("node.leave", ses.Peer+" left")
	} else {
		s.c.Event("node.fault", ses.Peer+": control link lost")
	}
}

func srvFrame(c *tls.Conn, se *sess, t transport.MsgType, body []byte) error {
	return transport.WritePacket(c, transport.Packet{Sender: transport.SenderServer, Type: t, Body: body,
		Epoch: se.epoch, Eon: se.eon})
}

// loop serves requests on the control channel. true = clean goodbye.
func (s *Server) loop(c *tls.Conn, n *node, se *sess) bool {
	for {
		c.SetDeadline(time.Now().Add(s.c.Timeout + 30*time.Second))
		p, err := transport.ReadPacket(c)
		if err != nil {
			return false
		}
		if p.Sender != transport.SenderNode {
			srvFrame(c, se, transport.MError, []byte("unexpected sender type"))
			return false
		}
		if p.Eon != se.eon || p.Epoch != se.epoch {
			s.c.Event("node.fault", n.name+": stale wire eon#/epoch#")
			srvFrame(c, se, transport.MError, []byte("unexpected eon/epoch"))
			return false
		}
		t, b := p.Type, p.Body
		c.SetDeadline(time.Now().Add(15 * time.Second))
		switch t {
		case transport.MBye:
			return true
		case transport.MStatusReq:
			j, _ := json.Marshal(s.Status())
			if srvFrame(c, se, transport.MStatus, j) != nil {
				return false
			}
		case transport.MRootReport:
			d := transport.Dec{B: b}
			ln, root, sg := d.U64(), d.Bytes(), d.Bytes()
			if d.Done() != nil || len(root) != 32 {
				srvFrame(c, se, transport.MError, []byte("bad root report"))
				return false
			}
			if err := sig.Verify(n.key, transport.PurposeRoot, transport.RootMsg(ln, root), sg, s.c.RequirePQ); err != nil {
				srvFrame(c, se, transport.MError, []byte("root signature invalid"))
				s.c.Event("node.fault", n.name+": forged root report")
				return false
			}
			s.mu.Lock()
			n.st.RootLen, n.st.Root = ln, hex.EncodeToString(root)
			s.mu.Unlock()
			if srvFrame(c, se, transport.MStatus, nil) != nil {
				return false
			}
		case transport.MLeafSubmit:
			d := transport.Dec{B: b}
			msg, sg := d.Bytes(), d.Bytes()
			if d.Done() != nil {
				srvFrame(c, se, transport.MError, []byte("bad leaf submission"))
				return false
			}
			if err := sig.Verify(n.key, transport.PurposeLeaves, msg, sg, s.c.RequirePQ); err != nil {
				srvFrame(c, se, transport.MError, []byte("leaf submission signature invalid"))
				s.c.Event("node.fault", n.name+": forged leaf submission")
				return false
			}
			es, err := transport.DecodeLeafEntries(msg)
			if err != nil {
				srvFrame(c, se, transport.MError, []byte("bad leaf batch"))
				return false
			}
			ce := make([]canon.Entry, len(es))
			for i, x := range es {
				ce[i] = canon.Entry{Seq: x.Seq, Open: x.Open, Cipher: x.Cipher}
			}
			next, err := s.canon.Submit(n.name, ce)
			if err != nil {
				if errors.Is(err, canon.ErrEquivocation) {
					s.c.Event("node.fault", n.name+": equivocation — "+err.Error())
				}
				srvFrame(c, se, transport.MError, []byte(err.Error()))
				return false
			}
			s.mu.Lock()
			n.st.CanonNext = next
			s.mu.Unlock()
			if srvFrame(c, se, transport.MStatus, nil) != nil {
				return false
			}
		case transport.MCkptReq:
			j, _ := json.Marshal(s.Checkpoint())
			if srvFrame(c, se, transport.MStatus, j) != nil {
				return false
			}
		case transport.MCoSign:
			d := transport.Dec{B: b}
			ln, root, sg := d.U64(), d.Bytes(), d.Bytes()
			if d.Done() != nil || len(root) != 32 {
				srvFrame(c, se, transport.MError, []byte("bad cosign"))
				return false
			}
			cp, err := s.addCosign(n, ln, root, sg)
			if err != nil {
				if errors.Is(err, sig.ErrInvalid) || errors.Is(err, sig.ErrFormat) || errors.Is(err, sig.ErrNeedPQ) {
					s.c.Event("node.fault", n.name+": forged checkpoint cosign")
				}
				srvFrame(c, se, transport.MError, []byte(err.Error()))
				return false
			}
			j, _ := json.Marshal(cp)
			if srvFrame(c, se, transport.MStatus, j) != nil {
				return false
			}
		case transport.MRulePush:
			d := transport.Dec{B: b}
			tbl, sg := d.Bytes(), d.Bytes()
			if d.Done() != nil || len(tbl) == 0 || len(tbl) > transport.MaxRuleTable {
				srvFrame(c, se, transport.MError, []byte("bad rule table push"))
				return false
			}
			if err := sig.Verify(n.key, transport.PurposeRules, tbl, sg, s.c.RequirePQ); err != nil {
				srvFrame(c, se, transport.MError, []byte("rule table signature invalid"))
				s.c.Event("node.fault", n.name+": forged rule table")
				return false
			}
			h, err := s.storeRule(n.name, tbl)
			if err != nil {
				srvFrame(c, se, transport.MError, []byte(err.Error()))
				return false
			}
			if srvFrame(c, se, transport.MStatus, []byte(h)) != nil {
				return false
			}
		case transport.MRuleReq:
			raw, _, _, _ := s.RuleTable()
			if srvFrame(c, se, transport.MStatus, raw) != nil {
				return false
			}
		case transport.MAdminReq:
			if !s.handleAdmin(c, se, n, b) {
				return false
			}
		default:
			srvFrame(c, se, transport.MError, []byte("unexpected message"))
			return false
		}
	}
}

// handleAdmin: signed admin request from an enrolled node. only the node named
// by Config.Admin may proceed; every response is signed by the server key and
// bound to this session + request nonce.
func (s *Server) handleAdmin(c *tls.Conn, se *sess, n *node, b []byte) bool {
	sid, nonce, op, arg, sg, err := transport.DecodeAdminReq(b)
	if err != nil || sid != se.id {
		srvFrame(c, se, transport.MError, []byte("bad admin request"))
		return false
	}
	msg := transport.AdminReqMsg(sid, nonce, op, arg)
	if err := sig.Verify(n.key, transport.PurposeAdmin, msg, sg, s.c.RequirePQ); err != nil {
		s.c.Event("node.fault", n.name+": forged admin request")
		srvFrame(c, se, transport.MError, []byte("admin signature invalid"))
		return false
	}
	if s.c.Admin == "" || n.name != s.c.Admin {
		s.c.Event("admin.denied", n.name+" attempted admin op "+op)
		srvFrame(c, se, transport.MError, []byte("admin: not authorized"))
		return false
	}
	var out []byte
	var opErr error
	switch op {
	case transport.AdminNodes:
		out, opErr = json.Marshal(s.Status())
		if opErr == nil {
			s.c.Event("admin.nodes", n.name+" queried node status")
		}
	case transport.AdminRevoke:
		if opErr = s.Revoke(arg); opErr == nil {
			out, _ = json.Marshal(map[string]string{"revoked": arg})
			s.c.Event("admin.revoke", n.name+" revoked "+arg)
		}
	case transport.AdminReload:
		var added, removed []string
		added, removed, opErr = s.Reload()
		if opErr == nil {
			out, _ = json.Marshal(transport.AdminReloadResult{Added: added, Removed: removed})
			s.c.Event("admin.reload", fmt.Sprintf("%s reloaded nodes.json · added %v · removed %v", n.name, added, removed))
		}
	default:
		opErr = fmt.Errorf("unknown admin op %q", op)
	}
	ok := opErr == nil
	errMsg := ""
	if opErr != nil {
		errMsg, out = opErr.Error(), nil
	}
	rsg, err := s.signer.Sign(transport.PurposeAdminResp, transport.AdminRespMsg(sid, nonce, ok, errMsg, out))
	if err != nil {
		srvFrame(c, se, transport.MError, []byte("admin response signing failed"))
		return false
	}
	resp := transport.EncodeAdminResp(sid, nonce, ok, errMsg, out, rsg)
	return srvFrame(c, se, transport.MAdmin, resp) == nil
}

// ServeUDP reads sealed datagrams until Close.
func (s *Server) ServeUDP(pc net.PacketConn) error {
	s.mu.Lock()
	s.pc = pc
	s.mu.Unlock()
	buf := make([]byte, transport.DatagramSize+1)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-s.stop:
				return nil
			default:
				return err
			}
		}
		id, ok := transport.Peek(buf[:n])
		if !ok {
			continue // wrong size: not ours, not worth a log line
		}
		s.mu.Lock()
		se := s.byID[id]
		s.mu.Unlock()
		if se == nil {
			continue
		}
		typ, payload, err := se.ch.Open(buf[:n])
		s.mu.Lock()
		st := &se.node.st
		if err != nil {
			st.Bad++
			s.mu.Unlock()
			continue
		}
		ua, _ := from.(*net.UDPAddr)
		se.addr = ua // roaming: the latest authenticated source wins
		recovered := false
		switch typ {
		case transport.PChaff:
			st.Chaff++
		case transport.PHeartbeat:
			st.Real++
			st.LastBeat = time.Now()
			if se.fault {
				se.fault, recovered = false, true
				st.State, st.Why = "online", ""
			}
		default:
			st.Real++
		}
		name := se.node.name
		s.mu.Unlock()
		if recovered {
			s.c.Event("node.recover", name+": heartbeat back")
		}
		if typ == transport.PHeartbeat && len(payload) >= 16 {
			s.reply(se, ua, payload[:16])
		}
	}
}

// reply: ack (echoing the node's timestamp so it can measure RTT), plus
// chaff in the same proportion the nodes use, at random small delays.
func (s *Server) reply(se *sess, to *net.UDPAddr, echo []byte) {
	if dg, err := se.ch.Seal(transport.PHeartbeatAck, echo); err == nil {
		s.pc.WriteTo(dg, to)
	}
	for range chaffCount(s.c.ChaffPct) {
		d := time.Duration(mrand.Int64N(int64(s.c.Heartbeat)))
		time.AfterFunc(d, func() {
			if dg, err := se.ch.Chaff(); err == nil {
				s.pc.WriteTo(dg, to)
			}
		})
	}
}

// chaffCount: how many chaff datagrams go with one real one, randomized so
// the long-run share is exactly pct%.
func chaffCount(pct uint8) int {
	x := transport.ChaffPer(pct)
	k := int(math.Floor(x))
	if mrand.Float64() < x-float64(k) {
		k++
	}
	return k
}

// Monitor marks nodes FAULT when their heartbeat goes quiet.
func (s *Server) Monitor() {
	t := time.NewTicker(s.c.Heartbeat / 2)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case now := <-t.C:
			var faults []string
			s.mu.Lock()
			for _, n := range s.nodes {
				se := n.sess
				if se == nil || se.fault {
					continue
				}
				if gap := now.Sub(n.st.LastBeat); gap > s.c.Timeout {
					se.fault = true
					n.st.State = "FAULT"
					n.st.Why = fmt.Sprintf("heartbeat lost %s", gap.Truncate(time.Second))
					faults = append(faults, n.name+": "+n.st.Why)
				}
			}
			s.mu.Unlock()
			for _, f := range faults {
				s.c.Event("node.fault", f)
			}
		}
	}
}

// currentCheckpointLocked builds (or returns the cached) server-signed
// checkpoint for the current canonical MMR. s.mu must be held.
func (s *Server) currentCheckpointLocked() *ckptState {
	leaves, root := s.canon.Leaves(), s.canon.Root()
	if s.ckpt != nil && s.ckpt.leaves == leaves && s.ckpt.root == root {
		return s.ckpt
	}
	msg := transport.CheckpointMsg(leaves, root[:])
	sg, err := s.signer.Sign(transport.PurposeCkptServer, msg)
	if err != nil {
		s.c.Log("server: signing checkpoint: %v", err)
		return nil
	}
	cs := &ckptState{leaves: leaves, root: root, sig: sg, at: time.Now().UTC(), cosigns: map[string][]byte{}}
	if m := s.cosigns[ckptKey{leaves, root}]; m != nil {
		for k, v := range m {
			cs.cosigns[k] = v
		}
	}
	s.ckpt = cs
	return cs
}

func (s *Server) quorumLocked() int {
	if s.c.Quorum > 0 {
		return s.c.Quorum
	}
	n := 0
	for _, nd := range s.nodes {
		if nd.sess != nil && !nd.sess.fault {
			n++
		}
	}
	if n < 1 {
		return 1
	}
	return n
}

func (s *Server) fillCheckpointLocked(cs *ckptState) transport.Checkpoint {
	q := s.quorumLocked()
	cp := transport.Checkpoint{Leaves: cs.leaves, Root: hex.EncodeToString(cs.root[:]),
		ServerSig: hex.EncodeToString(cs.sig), Quorum: q, At: cs.at}
	for name := range cs.cosigns {
		if _, ok := s.nodes[name]; ok {
			cp.Cosigners = append(cp.Cosigners, name)
		}
	}
	sort.Strings(cp.Cosigners)
	cp.Agreed = cs.leaves > 0 && q > 0 && len(cp.Cosigners) >= q
	return cp
}

// Checkpoint: the server's current canonical MMR checkpoint and co-signatures.
func (s *Server) Checkpoint() transport.Checkpoint {
	s.mu.Lock()
	defer s.mu.Unlock()
	cs := s.currentCheckpointLocked()
	if cs == nil {
		return transport.Checkpoint{}
	}
	return s.fillCheckpointLocked(cs)
}

func (s *Server) addCosign(n *node, leaves uint64, root, sg []byte) (transport.Checkpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cs := s.currentCheckpointLocked()
	if cs == nil {
		return transport.Checkpoint{}, errors.New("no checkpoint available")
	}
	if cs.leaves != leaves || !bytesEq(cs.root[:], root) {
		return transport.Checkpoint{}, errors.New("stale checkpoint: fetch a fresh one")
	}
	msg := transport.CheckpointMsg(leaves, root)
	if err := sig.Verify(n.key, transport.PurposeCkptNode, msg, sg, s.c.RequirePQ); err != nil {
		return transport.Checkpoint{}, fmt.Errorf("cosign signature invalid: %w", err)
	}
	if _, already := cs.cosigns[n.name]; !already {
		cp := append([]byte(nil), sg...)
		cs.cosigns[n.name] = cp
		k := ckptKey{leaves, cs.root}
		if s.cosigns[k] == nil {
			s.cosigns[k] = map[string][]byte{}
		}
		s.cosigns[k][n.name] = cp
		if err := s.appendCosign(leaves, cs.root, n.name, cp); err != nil {
			s.c.Log("server: persisting cosign: %v", err)
		}
		cpb := s.fillCheckpointLocked(cs)
		if cpb.Agreed && !s.agreed[k] {
			s.agreed[k] = true
			short := hex.EncodeToString(cs.root[:])
			s.c.Event("mmr.agreed", fmt.Sprintf("canonical MMR %d leaves root %s… co-signed by %d/%d nodes %v",
				cs.leaves, short[:16], len(cpb.Cosigners), cpb.Quorum, cpb.Cosigners))
		}
		return cpb, nil
	}
	return s.fillCheckpointLocked(cs), nil
}

// Status: every enrolled node, with root agreement among nodes that reported
// the same ledger length.
func (s *Server) Status() []transport.NodeStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	cs := s.currentCheckpointLocked()
	out := make([]transport.NodeStatus, 0, len(s.nodes))
	roots := map[uint64]map[string]int{}
	for _, n := range s.nodes {
		if n.st.Root != "" {
			if roots[n.st.RootLen] == nil {
				roots[n.st.RootLen] = map[string]int{}
			}
			roots[n.st.RootLen][n.st.Root]++
		}
	}
	for _, n := range s.nodes {
		st := n.st
		st.RootAgree = st.Root != "" && len(roots[st.RootLen]) == 1
		if cs != nil && cs.leaves > 0 {
			_, st.CkptSigned = cs.cosigns[n.name]
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Server) Close() {
	s.once.Do(func() {
		close(s.stop)
		s.mu.Lock()
		if s.pc != nil {
			s.pc.Close()
		}
		for _, n := range s.nodes {
			if n.sess != nil {
				n.sess.conn.Close()
			}
		}
		if s.canon != nil {
			s.canon.Close()
		}
		s.mu.Unlock()
	})
}
