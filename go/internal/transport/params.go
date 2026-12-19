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
	Name      string    `json:"name"`
	State     string    `json:"state"` // online · FAULT · offline · never
	Why       string    `json:"why,omitempty"`
	Addr      string    `json:"addr,omitempty"`
	TLS       string    `json:"tls,omitempty"`
	PQSig     bool      `json:"pq_sig"`
	LastBeat  time.Time `json:"last_beat"`
	RTT       int64     `json:"rtt_us"`
	Real      uint64    `json:"real"`
	Chaff     uint64    `json:"chaff"`
	Bad       uint64    `json:"bad"`
	RootLen   uint64    `json:"root_len"`
	Root      string    `json:"root,omitempty"`
	RootAgree bool      `json:"root_agree"`
}

// root reports: the node signs (len, root) of its ledger with its identity key.
const PurposeRoot = "qslims v1 root report"

func RootMsg(n uint64, root []byte) []byte {
	var e Enc
	e.U64(n)
	e.Bytes(root)
	return e.B
}
