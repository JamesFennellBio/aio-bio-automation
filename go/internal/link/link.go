// Package link: an opnode's connection to the server. control over PQ TLS +
// the app handshake; heartbeats and chaff over sealed UDP.
package link

import (
	"context"
	"crypto/tls"
	"encoding/binary"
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
	PQSig  bool // the server's transcript signature carried ML-DSA

	me   *sig.Signer
	conn *tls.Conn
	ch   *transport.Channel
	udp  *net.UDPConn
	cmu  sync.Mutex // one request at a time on the control channel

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
	return &Link{B: b, TLS: info, Params: p, PQSig: ses.PQSig, me: me, conn: c, ch: ch, udp: u}, nil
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

func (l *Link) request(t transport.MsgType, body []byte) ([]byte, error) {
	l.cmu.Lock()
	defer l.cmu.Unlock()
	l.conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer l.conn.SetDeadline(time.Time{})
	if err := transport.WriteFrame(l.conn, t, body); err != nil {
		return nil, err
	}
	rt, b, err := transport.ReadFrame(l.conn)
	if err != nil {
		return nil, err
	}
	if rt == transport.MError {
		return nil, fmt.Errorf("link: server: %s", b)
	}
	if rt != transport.MStatus {
		return nil, transport.ErrFrame
	}
	return b, nil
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

// Close says goodbye (so the server logs "left", not a fault) and hangs up.
func (l *Link) Close() error {
	l.cmu.Lock()
	l.conn.SetDeadline(time.Now().Add(2 * time.Second))
	transport.WriteFrame(l.conn, transport.MBye, nil)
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
