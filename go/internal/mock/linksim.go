package mock

// the opnode's link to the server: REAL (internal/link), not simulated.
// a goroutine dials, runs heartbeats, polls status and reports the local
// ledger root; it reconnects with backoff. the UI reads Net() snapshots;
// link events reach the ledger through Tick (the UI thread), never directly.

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"qslims/internal/crypto/sig"
	"qslims/internal/link"
	"qslims/internal/transport"
)

// NetView: one consistent snapshot for the UI.
type NetView struct {
	Joined    bool   // a bundle is configured (whether or not it's up)
	State     string // dialing · up · down
	Err       string
	B         transport.Bundle
	TLS       string
	PQSig     bool
	Params    transport.Params
	RTT       time.Duration
	HaveRTT   bool
	Sent      uint64 // heartbeats out
	Chaff     uint64 // chaff out
	Acks      uint64
	ChaffIn   uint64
	Bad       uint64
	Nodes     []transport.NodeStatus
	RootLen   uint64
	RootAt    time.Time
	CanonNext uint64 // local entries sequenced into the canonical MMR
	Ckpt      transport.Checkpoint
	HaveCkpt  bool
	Since     time.Time // when the current state began
	Retry     time.Time // next dial attempt (while down)
	Attempts  int
}

type netState struct {
	mu          sync.Mutex
	v           NetView
	l           *link.Link
	events      chan string
	poke        chan struct{}
	ruleOut     chan []byte
	pendingRule []byte
	cancel      context.CancelFunc
}

// StartLink joins the server described by bundlePath as the node keyPath.
func (s *Sim) StartLink(bundlePath, keyPath string) error {
	b, err := transport.LoadBundle(bundlePath)
	if err != nil {
		return err
	}
	me, err := link.LoadKey(keyPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	n := &netState{events: make(chan string, 64), poke: make(chan struct{}, 1), ruleOut: make(chan []byte, 1), cancel: cancel}
	n.v = NetView{Joined: true, State: "dialing", B: b, Since: time.Now()}
	s.net = n
	go n.run(ctx, me, s)
	return nil
}

// FindLink: the default place for a join bundle + node key, DATA/link/.
func FindLink(data string) (bundle, key string) {
	bs, _ := filepath.Glob(filepath.Join(data, "link", "*.join.json"))
	if len(bs) == 1 {
		return bs[0], filepath.Join(data, "link", "node.key")
	}
	return "", ""
}

func (s *Sim) Net() NetView {
	if s.net == nil {
		return NetView{State: "off"}
	}
	n := s.net
	n.mu.Lock()
	defer n.mu.Unlock()
	v := n.v
	if l := n.l; l != nil {
		v.RTT, v.HaveRTT = l.RTT()
		v.Sent, v.Chaff, v.Acks, v.ChaffIn, v.Bad = l.Sent.Load(), l.Chaff.Load(), l.Acks.Load(), l.ChaffIn.Load(), l.Bad.Load()
	}
	v.Nodes = append([]transport.NodeStatus(nil), v.Nodes...)
	return v
}

// Reconnect: skip the backoff wait (Enter on the LINK view).
func (s *Sim) Reconnect() {
	if s.net != nil {
		select {
		case s.net.poke <- struct{}{}:
		default:
		}
	}
}

func (s *Sim) StopLink() {
	if s.net != nil {
		s.net.cancel()
		s.net.mu.Lock()
		if s.net.l != nil {
			s.net.l.Close()
		}
		s.net.mu.Unlock()
	}
}

// drainLink: called from Tick (UI thread) → ledger.
func (s *Sim) drainLink() {
	if s.net == nil {
		return
	}
	for {
		select {
		case e := <-s.net.events:
			s.AddLeaf("☍", e)
		default:
			goto rules
		}
	}
rules:
	s.net.mu.Lock()
	rb := s.net.pendingRule
	s.net.pendingRule = nil
	s.net.mu.Unlock()
	if len(rb) > 0 {
		s.applyRemoteRules(rb)
	}
}

// queueRule: hand a freshly pushed table to the link goroutine (if joined).
func (s *Sim) queueRule(b []byte) {
	if s.net == nil {
		return
	}
	select {
	case s.net.ruleOut <- append([]byte(nil), b...):
	default:
	}
}

func (n *netState) event(f string, a ...any) {
	select {
	case n.events <- fmt.Sprintf(f, a...):
	default: // the UI is far behind; the state view still shows the truth
	}
}

func (n *netState) set(f func(v *NetView)) {
	n.mu.Lock()
	f(&n.v)
	n.mu.Unlock()
}

func (n *netState) run(ctx context.Context, me *sig.Signer, s *Sim) {
	back := 2 * time.Second
	lastErr := ""
	for ctx.Err() == nil {
		n.set(func(v *NetView) { v.State, v.Attempts = "dialing", v.Attempts+1 })
		dctx, dc := context.WithTimeout(ctx, 10*time.Second)
		l, err := link.Dial(dctx, n.v.B, me)
		dc()
		if err == nil {
			back = 2 * time.Second
			lastErr = ""
			err = n.session(ctx, l, s)
		}
		if ctx.Err() != nil {
			return
		}
		msg := err.Error()
		if msg != lastErr { // one ledger entry per distinct failure, not one per retry
			n.event("link down: %s", msg)
			lastErr = msg
		}
		retry := time.Now().Add(back)
		n.set(func(v *NetView) { v.State, v.Err, v.Since, v.Retry = "down", msg, time.Now(), retry })
		select {
		case <-ctx.Done():
			return
		case <-time.After(back):
		case <-n.poke:
		}
		back = min(back*2, 30*time.Second)
	}
}

// session: one connected period. returns why it ended.
func (n *netState) session(ctx context.Context, l *link.Link, s *Sim) error {
	n.mu.Lock()
	n.l = l
	n.v.State, n.v.Err, n.v.Since = "up", "", time.Now()
	n.v.TLS, n.v.PQSig, n.v.Params = l.TLS.String(), l.PQSig, l.Params
	n.mu.Unlock()
	n.event("joined %s as %s · %s · server ML-DSA %v · chaff %d%%", l.B.Server, l.B.Node, l.TLS, l.PQSig, l.Params.ChaffPct)
	defer func() {
		n.mu.Lock()
		n.l = nil
		n.mu.Unlock()
	}()

	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- l.Run(rctx) }()
	poll := time.NewTicker(2 * time.Second)
	defer poll.Stop()
	var lastRoot, canonNext uint64
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			l.Close()
			return ctx.Err()
		case err := <-runErr:
			l.Drop()
			return fmt.Errorf("udp: %w", err)
		case tbl := <-n.ruleOut:
			if _, err := l.PushRules(tbl); err != nil {
				l.Drop()
				return err
			}
			n.event("rule table pushed to server")
			continue
		case <-poll.C:
		}
		if sl := l.Silence(); sl > l.Params.Timeout {
			l.Drop()
			return fmt.Errorf("no heartbeat ack for %s", sl.Truncate(time.Second))
		}
		ln := s.L.Len()
		if ln != lastRoot || i%15 == 0 { // on change, and every 30 s
			if err := l.ReportRoot(ln, s.L.Root()); err != nil {
				l.Drop()
				return err
			}
			lastRoot = ln
			n.set(func(v *NetView) { v.RootLen, v.RootAt = ln, time.Now() })
		}
		st, err := l.Status()
		if err != nil {
			l.Drop()
			return err
		}
		for _, row := range st {
			if row.Name == l.B.Node {
				canonNext = row.CanonNext
			}
		}
		n.set(func(v *NetView) { v.Nodes = st })
		// submit local ledger leaf pairs the server has not sequenced yet
		for canonNext < ln {
			want := min(uint64(transport.MaxLeafBatch), ln-canonNext)
			pairs, err := s.L.LeafPairs(canonNext, int(want))
			if err != nil {
				l.Drop()
				return err
			}
			es := make([]transport.LeafEntry, len(pairs))
			for j, p := range pairs {
				es[j] = transport.LeafEntry{Seq: canonNext + uint64(j), Open: p[0], Cipher: p[1]}
			}
			if err := l.SubmitLeaves(es); err != nil {
				l.Drop()
				return err
			}
			canonNext += uint64(len(es))
			next := canonNext
			n.set(func(v *NetView) { v.CanonNext = next })
		}
		// verify + co-sign the server's canonical checkpoint
		cp, err := l.Checkpoint()
		if err != nil {
			l.Drop()
			return err
		}
		if cp.Leaves > 0 && !hasName(cp.Cosigners, l.B.Node) {
			cp, err = l.CoSign(cp)
			if err != nil {
				l.Drop()
				return err
			}
		}
		n.set(func(v *NetView) { v.Ckpt, v.HaveCkpt = cp, true })
		// pull any rule table distributed by the server (applied on the UI thread)
		rb, err := l.PullRules()
		if err != nil {
			l.Drop()
			return err
		}
		if len(rb) > 0 {
			n.mu.Lock()
			n.pendingRule = rb
			n.mu.Unlock()
		}
	}
}

func hasName(names []string, who string) bool {
	for _, n := range names {
		if n == who {
			return true
		}
	}
	return false
}
