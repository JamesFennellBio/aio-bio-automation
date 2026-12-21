// Package link: an opnode's connection to the server. control over PQ TLS +
// the app handshake; heartbeats and chaff over sealed UDP.
package link

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"qslims/internal/crypto/sig"
	"qslims/internal/pki"
	"qslims/internal/transport"
)

type Link struct {
	B      transport.Bundle
	TLS    transport.TLSInfo
	Params transport.Params
	PQSig  bool   // the server's transcript signature carried ML-DSA
	Eon    uint32 // session eon# for post-handshake packets
	Epoch  uint64 // session epoch# for post-handshake packets

	me   *sig.Signer
	conn *tls.Conn
	ch   *transport.Channel
	udp  *net.UDPConn
	cmu  sync.Mutex // one request at a time on the control channel

	adminSeq       atomic.Uint64
	seq            atomic.Uint64
	rtt            atomic.Int64 // µs, last ack
	lastAck        atomic.Int64 // unix ns
	Sent, Chaff    atomic.Uint64
	Acks, ChaffIn  atomic.Uint64
	Bad            atomic.Uint64
	pauseHeartbeat atomic.Bool // tests: simulate a node that goes quiet
}

// Dial connects, verifies the pinned CA + pinned server identity, and runs
// the app handshake. me is this node's identity (enrolled on the server).
func Dial(ctx context.Context, b transport.Bundle, me *sig.Signer) (*Link, error) {
	pool, cafp, err := pki.Pool(b.CA)
	if err != nil {
		return nil, err
	}
	if b.CAFP != "" && cafp != b.CAFP {
		return nil, errors.New("link: bundle CA does not match its own fingerprint")
	}
	sk, err := b.Key()
	if err != nil {
		return nil, err
	}
	d := tls.Dialer{Config: transport.ClientTLS(pool, b.ServerName)}
	raw, err := d.DialContext(ctx, "tcp", b.Server)
	if err != nil {
		return nil, err
	}
	c := raw.(*tls.Conn)
	fail := func(err error) (*Link, error) { c.Close(); return nil, err }
	st := c.ConnectionState()
	info, err := transport.Check(st)
	if err != nil {
		return fail(err)
	}
	ex, err := transport.Exporter(st)
	if err != nil {
		return fail(err)
	}
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	} else {
		c.SetDeadline(time.Now().Add(15 * time.Second))
	}
	ses, err := transport.Client(c, ex, me, b.Node, sk, b.RequirePQ)
	if err != nil {
		return fail(err)
	}
	c.SetDeadline(time.Time{})
	p, err := transport.DecodeParams(ses.Params)
	if err != nil {
		return fail(err)
	}
	ch, err := ses.UDP(true)
	if err != nil {
		return fail(err)
	}
	host := b.UDP
	if host == "" {
		host, _, _ = net.SplitHostPort(b.Server)
	}
	ua, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(int(p.UDPPort))))
	if err != nil {
		return fail(err)
	}
	u, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		return fail(err)
	}
	return &Link{B: b, TLS: info, Params: p, PQSig: ses.PQSig, Eon: ses.Eon, Epoch: ses.Epoch, me: me, conn: c, ch: ch, udp: u}, nil
}

// Run sends heartbeats (+ chaff) and reads acks until ctx ends or the link breaks.
func (l *Link) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go l.readUDP(ctx)
	t := time.NewTicker(l.Params.Heartbeat)
	defer t.Stop()
	for {
		if !l.pauseHeartbeat.Load() {
			if err := l.beat(ctx); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func (l *Link) beat(ctx context.Context) error {
	p := binary.BigEndian.AppendUint64(nil, uint64(time.Now().UnixNano()))
	p = binary.BigEndian.AppendUint64(p, l.seq.Add(1))
	dg, err := l.ch.Seal(transport.PHeartbeat, p)
	if err != nil {
		return err
	}
	if _, err := l.udp.Write(dg); err != nil {
		return err
	}
	l.Sent.Add(1)
	x := transport.ChaffPer(l.Params.ChaffPct)
	k := int(math.Floor(x))
	if mrand.Float64() < x-float64(k) {
		k++
	}
	for range k {
		d := time.Duration(mrand.Int64N(int64(l.Params.Heartbeat)))
		time.AfterFunc(d, func() {
			if ctx.Err() != nil {
				return
			}
			if dg, err := l.ch.Chaff(); err == nil {
				if _, err := l.udp.Write(dg); err == nil {
					l.Chaff.Add(1)
				}
			}
		})
	}
	return nil
}

func (l *Link) readUDP(ctx context.Context) {
	go func() { <-ctx.Done(); l.udp.SetReadDeadline(time.Now()) }()
	buf := make([]byte, transport.DatagramSize+1)
	for {
		n, err := l.udp.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue // ICMP unreachable etc.: keep going, the monitor decides
		}
		typ, p, err := l.ch.Open(buf[:n])
		if err != nil {
			l.Bad.Add(1)
			continue
		}
		switch typ {
		case transport.PChaff:
			l.ChaffIn.Add(1)
		case transport.PHeartbeatAck:
			if len(p) >= 8 {
				sent := int64(binary.BigEndian.Uint64(p))
				now := time.Now().UnixNano()
				l.rtt.Store((now - sent) / 1000)
				l.lastAck.Store(now)
				l.Acks.Add(1)
			}
		}
	}
}

// RTT: round trip of the last acknowledged heartbeat; ok=false if none yet.
func (l *Link) RTT() (time.Duration, bool) {
	if l.lastAck.Load() == 0 {
		return 0, false
	}
	return time.Duration(l.rtt.Load()) * time.Microsecond, true
}

// Silence: time since the last authenticated ack from the server.
func (l *Link) Silence() time.Duration {
	t := l.lastAck.Load()
	if t == 0 {
		return 0
	}
	return time.Since(time.Unix(0, t))
}

// call: one control-channel request/response round trip. l.cmu must be held.
func (l *Link) call(t transport.MsgType, body []byte) (transport.Packet, error) {
	l.conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer l.conn.SetDeadline(time.Time{})
	if err := transport.WritePacket(l.conn, transport.Packet{Sender: transport.SenderNode, Type: t, Body: body,
		Epoch: l.Epoch, Eon: l.Eon}); err != nil {
		return transport.Packet{}, err
	}
	p, err := transport.ReadPacket(l.conn)
	if err != nil {
		return p, err
	}
	if p.Sender != transport.SenderServer {
		return p, transport.ErrSender
	}
	if p.Epoch != l.Epoch || p.Eon != l.Eon {
		return p, fmt.Errorf("%w: server eon#/epoch# mismatch", transport.ErrFrame)
	}
	if p.Type == transport.MError {
		return p, fmt.Errorf("link: server: %s", p.Body)
	}
	return p, nil
}

func (l *Link) request(t transport.MsgType, body []byte) ([]byte, error) {
	l.cmu.Lock()
	defer l.cmu.Unlock()
	p, err := l.call(t, body)
	if err != nil {
		return nil, err
	}
	if p.Type != transport.MStatus {
		return nil, transport.ErrFrame
	}
	return p.Body, nil
}

// ReportRoot signs and sends this node's ledger (length, root).
func (l *Link) ReportRoot(n uint64, root [32]byte) error {
	sg, err := l.me.Sign(transport.PurposeRoot, transport.RootMsg(n, root[:]))
	if err != nil {
		return err
	}
	var e transport.Enc
	e.U64(n)
	e.Bytes(root[:])
	e.Bytes(sg)
	_, err = l.request(transport.MRootReport, e.B)
	return err
}

// Status: the server's view of every node.
func (l *Link) Status() ([]transport.NodeStatus, error) {
	b, err := l.request(transport.MStatusReq, nil)
	if err != nil {
		return nil, err
	}
	var st []transport.NodeStatus
	return st, json.Unmarshal(b, &st)
}

// SubmitLeaves signs and sends a batch of local ledger leaf hashes to the
// server so it can sequence them into the shared canonical MMR.
func (l *Link) SubmitLeaves(es []transport.LeafEntry) error {
	if len(es) == 0 {
		return nil
	}
	if len(es) > transport.MaxLeafBatch {
		return fmt.Errorf("link: leaf batch too large (%d > %d)", len(es), transport.MaxLeafBatch)
	}
	msg := transport.EncodeLeafEntries(es)
	sg, err := l.me.Sign(transport.PurposeLeaves, msg)
	if err != nil {
		return err
	}
	var e transport.Enc
	e.Bytes(msg)
	e.Bytes(sg)
	_, err = l.request(transport.MLeafSubmit, e.B)
	return err
}

// Checkpoint fetches the server's current canonical-MMR checkpoint.
func (l *Link) Checkpoint() (transport.Checkpoint, error) {
	var cp transport.Checkpoint
	b, err := l.request(transport.MCkptReq, nil)
	if err != nil {
		return cp, err
	}
	return cp, json.Unmarshal(b, &cp)
}

// PushRules signs and sends a QRUL rule table to the server for distribution
// to every opnode/ESP. Returns the table hash acknowledged by the server.
func (l *Link) PushRules(table []byte) (string, error) {
	if len(table) == 0 || len(table) > transport.MaxRuleTable {
		return "", transport.ErrFrame
	}
	sg, err := l.me.Sign(transport.PurposeRules, table)
	if err != nil {
		return "", err
	}
	var e transport.Enc
	e.Bytes(table)
	e.Bytes(sg)
	b, err := l.request(transport.MRulePush, e.B)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Admin issues a signed admin operation (nodes / revoke / reload). Only an
// enrolled node named by the server's Config.Admin may succeed; the signed
// response is verified against the pinned server identity.
func (l *Link) Admin(op, arg string) ([]byte, error) {
	if op == "" || len(op) > 64 || len(arg) > 1024 {
		return nil, transport.ErrFrame
	}
	l.cmu.Lock()
	defer l.cmu.Unlock()
	sid := l.ch.ID
	nonce := l.adminSeq.Add(1)
	sg, err := l.me.Sign(transport.PurposeAdmin, transport.AdminReqMsg(sid, nonce, op, arg))
	if err != nil {
		return nil, err
	}
	p, err := l.call(transport.MAdminReq, transport.EncodeAdminReq(sid, nonce, op, arg, sg))
	if err != nil {
		return nil, err
	}
	if p.Type != transport.MAdmin {
		return nil, transport.ErrFrame
	}
	rsid, rnonce, ok, errMsg, body, rsg, err := transport.DecodeAdminResp(p.Body)
	if err != nil || rsid != sid || rnonce != nonce {
		return nil, transport.ErrFrame
	}
	sk, err := l.B.Key()
	if err != nil {
		return nil, err
	}
	if err := sig.Verify(sk, transport.PurposeAdminResp, transport.AdminRespMsg(rsid, rnonce, ok, errMsg, body), rsg, l.B.RequirePQ); err != nil {
		return nil, fmt.Errorf("link: admin response signature: %w", err)
	}
	if !ok {
		return nil, fmt.Errorf("link: admin: %s", errMsg)
	}
	return body, nil
}

// AdminStatus: the server's node status via the signed admin channel.
func (l *Link) AdminStatus() ([]transport.NodeStatus, error) {
	b, err := l.Admin(transport.AdminNodes, "")
	if err != nil {
		return nil, err
	}
	var st []transport.NodeStatus
	return st, json.Unmarshal(b, &st)
}

// AdminRevoke: revoke an enrolled node via the signed admin channel.
func (l *Link) AdminRevoke(name string) error {
	_, err := l.Admin(transport.AdminRevoke, name)
	return err
}

// AdminReload: reload nodes.json on the running server via the admin channel.
func (l *Link) AdminReload() (transport.AdminReloadResult, error) {
	var r transport.AdminReloadResult
	b, err := l.Admin(transport.AdminReload, "")
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(b, &r)
}

// PullRules fetches the server's current QRUL rule table (nil if none yet).
func (l *Link) PullRules() ([]byte, error) {
	b, err := l.request(transport.MRuleReq, nil)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, nil
	}
	return append([]byte(nil), b...), nil
}

// CoSign verifies the server's checkpoint signature against the pinned server
// identity, signs (leaves, root) with this node's key, and submits it.
func (l *Link) CoSign(cp transport.Checkpoint) (transport.Checkpoint, error) {
	root, err := hex.DecodeString(cp.Root)
	if err != nil || len(root) != 32 {
		return cp, transport.ErrFrame
	}
	ssig, err := hex.DecodeString(cp.ServerSig)
	if err != nil || len(ssig) == 0 {
		return cp, errors.New("link: checkpoint has no server signature")
	}
	sk, err := l.B.Key()
	if err != nil {
		return cp, err
	}
	msg := transport.CheckpointMsg(cp.Leaves, root)
	if err := sig.Verify(sk, transport.PurposeCkptServer, msg, ssig, l.B.RequirePQ); err != nil {
		return cp, fmt.Errorf("link: server checkpoint signature: %w", err)
	}
	sg, err := l.me.Sign(transport.PurposeCkptNode, msg)
	if err != nil {
		return cp, err
	}
	var e transport.Enc
	e.U64(cp.Leaves)
	e.Bytes(root)
	e.Bytes(sg)
	var out transport.Checkpoint
	b, err := l.request(transport.MCoSign, e.B)
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(b, &out)
}

// Close says goodbye (so the server logs "left", not a fault) and hangs up.
func (l *Link) Close() error {
	l.cmu.Lock()
	l.conn.SetDeadline(time.Now().Add(2 * time.Second))
	transport.WritePacket(l.conn, transport.Packet{Sender: transport.SenderNode, Type: transport.MBye,
		Epoch: l.Epoch, Eon: l.Eon})
	l.cmu.Unlock()
	l.udp.Close()
	return l.conn.Close()
}

// Drop: hang up WITHOUT goodbye (tests / crash simulation).
func (l *Link) Drop() { l.udp.Close(); l.conn.Close() }

// Quiet: stop sending heartbeats while staying connected (tests).
func (l *Link) Quiet(on bool) { l.pauseHeartbeat.Store(on) }

// LoadKey reads a node identity file: pq flag byte ‖ 32-byte seed (0600).
func LoadKey(path string) (*sig.Signer, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("link: %s is readable by others (%v): chmod 600 it", path, st.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	if len(raw) != 1+sig.SeedSize || raw[0] > 1 {
		return nil, fmt.Errorf("link: %s is not a node key", path)
	}
	return sig.FromSeed(raw[1:], raw[0] == 1)
}
