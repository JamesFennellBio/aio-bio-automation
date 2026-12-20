package transport

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"qslims/internal/crypto/sig"
)

// Params: what the server tells a node in Welcome (MAC-authenticated).
type Params struct {
	UDPPort   uint16
	Heartbeat time.Duration
	Timeout   time.Duration
	ChaffPct  uint8 // share of ALL datagrams that are chaff, 0..90
}

func (p Params) Encode() []byte {
	var e Enc
	e.U16(p.UDPPort)
	e.U64(uint64(p.Heartbeat))
	e.U64(uint64(p.Timeout))
	e.U8(p.ChaffPct)
	return e.B
}

func DecodeParams(b []byte) (Params, error) {
	d := Dec{B: b}
	p := Params{UDPPort: d.U16(), Heartbeat: time.Duration(d.U64()), Timeout: time.Duration(d.U64()), ChaffPct: d.U8()}
	if err := d.Done(); err != nil {
		return p, err
	}
	if p.Heartbeat < 10*time.Millisecond || p.ChaffPct > 90 || p.UDPPort == 0 {
		return p, fmt.Errorf("transport: unreasonable params %+v", p)
	}
	return p, nil
}

// ChaffPer: expected chaff datagrams per real one for a chaff share of pct%.
func ChaffPer(pct uint8) float64 {
	if pct >= 100 {
		return 0
	}
	return float64(pct) / float64(100-pct)
}

// Bundle: everything a node needs to join, and nothing secret. the node's own
// signing key never leaves the node (or comes in a separate file in dev).
type Bundle struct {
	Version    int    `json:"version"`
	Lab        string `json:"lab"`
	Node       string `json:"node"`
	Server     string `json:"server"`      // host:port of the proxy
	ServerName string `json:"server_name"` // TLS name in the leaf
	UDP        string `json:"udp"`         // host (port comes in Welcome)
	CA         string `json:"ca_pem"`      // the ONLY CA the node trusts
	CAFP       string `json:"ca_sha256"`
	ServerKey  string `json:"server_key"` // pinned identity: hex(Ed25519 ‖ ML-DSA-65)
	RequirePQ  bool   `json:"require_pq_signatures"`
}

func (b Bundle) Key() (sig.PublicKey, error) {
	raw, err := hex.DecodeString(b.ServerKey)
	if err != nil {
		return sig.PublicKey{}, err
	}
	return sig.ParsePublicKey(raw)
}

func (b Bundle) Save(path string) error {
	j, _ := json.MarshalIndent(b, "", "  ")
	return os.WriteFile(path, append(j, '\n'), 0o644)
}

func LoadBundle(path string) (Bundle, error) {
	var b Bundle
	j, err := os.ReadFile(path)
	if err != nil {
		return b, err
	}
	if err := json.Unmarshal(j, &b); err != nil {
		return b, err
	}
	if b.Version != 1 || b.Server == "" || b.CA == "" || b.ServerKey == "" || b.Node == "" {
		return b, errors.New("transport: incomplete join bundle")
	}
	return b, nil
}

// NodeStatus: one row of the server's view, sent in MStatus (JSON).
type NodeStatus struct {
	Name       string    `json:"name"`
	State      string    `json:"state"` // online · FAULT · offline · never
	Why        string    `json:"why,omitempty"`
	Addr       string    `json:"addr,omitempty"`
	TLS        string    `json:"tls,omitempty"`
	PQSig      bool      `json:"pq_sig"`
	LastBeat   time.Time `json:"last_beat"`
	RTT        int64     `json:"rtt_us"`
	Real       uint64    `json:"real"`
	Chaff      uint64    `json:"chaff"`
	Bad        uint64    `json:"bad"`
	RootLen    uint64    `json:"root_len"`
	Root       string    `json:"root,omitempty"`
	RootAgree  bool      `json:"root_agree"`
	CanonNext  uint64    `json:"canon_next,omitempty"`  // next local seq the canonical MMR expects
	CkptSigned bool      `json:"ckpt_signed,omitempty"` // this node co-signed the current checkpoint
}

// root reports: the node signs (len, root) of its ledger with its identity key.
const PurposeRoot = "qslims v1 root report"

func RootMsg(n uint64, root []byte) []byte {
	var e Enc
	e.U64(n)
	e.Bytes(root)
	return e.B
}

// Canonical MMR checkpoint + co-signing.
const (
	PurposeCkptServer = "qslims v1 mmr server checkpoint"
	PurposeCkptNode   = "qslims v1 mmr opnode cosign"
	PurposeLeaves     = "qslims v1 mmr leaf submit"
	PurposeRules      = "qslims v1 rule table"
	MaxLeafBatch      = 512
	MaxRuleTable      = 1 << 20 // a QRUL table over 1 MiB is a bug, not a rulebook
)

// Checkpoint: the server's current canonical MMR state, signed by the server
// and co-signed by opnodes until quorum.
type Checkpoint struct {
	Leaves    uint64    `json:"leaves"`
	Root      string    `json:"root"`       // hex
	ServerSig string    `json:"server_sig"` // hex
	Quorum    int       `json:"quorum"`
	Cosigners []string  `json:"cosigners,omitempty"`
	Agreed    bool      `json:"agreed"`
	At        time.Time `json:"at"`
}

func CheckpointMsg(leaves uint64, root []byte) []byte {
	var e Enc
	e.U64(leaves)
	e.Bytes(root)
	return e.B
}

// LeafEntry: one local ledger entry's two leaf data-hashes.
type LeafEntry struct {
	Seq    uint64
	Open   [32]byte
	Cipher [32]byte
}

// EncodeLeafEntries: canonical signed payload for a leaf submission batch.
func EncodeLeafEntries(es []LeafEntry) []byte {
	var e Enc
	e.U16(uint16(len(es)))
	for _, x := range es {
		e.U64(x.Seq)
		e.Bytes(x.Open[:])
		e.Bytes(x.Cipher[:])
	}
	return e.B
}

func DecodeLeafEntries(b []byte) ([]LeafEntry, error) {
	d := Dec{B: b}
	n := int(d.U16())
	if d.Err != nil || n == 0 || n > MaxLeafBatch {
		return nil, ErrFrame
	}
	out := make([]LeafEntry, 0, n)
	for i := 0; i < n; i++ {
		var x LeafEntry
		x.Seq = d.U64()
		o, c := d.Bytes(), d.Bytes()
		if len(o) != 32 || len(c) != 32 {
			return nil, ErrFrame
		}
		copy(x.Open[:], o)
		copy(x.Cipher[:], c)
		out = append(out, x)
	}
	if err := d.Done(); err != nil {
		return nil, err
	}
	return out, nil
}
