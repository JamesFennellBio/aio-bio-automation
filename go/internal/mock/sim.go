// Package mock = SIMULATED bioreactors, driven by REAL everything else.
//
// fake: the reactor physics (until the ESP32 firmware exists) and peers.
// real: the ledger (every AddLeaf is a sealed ML-KEM-768 + X25519 entry, two
// BLAKE3 MMR leaves), the rules (parsed, compiled to the node bytecode, run by
// the VM every tick, signed on push), the files (a real directory; every op
// and every outside edit is logged with its BLAKE3), and the eon (the Altar's
// published manifest; entries are sealed to that PK_EON).
package mock

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"time"

	"qslims/internal/crypto/hybrid"
	"qslims/internal/crypto/qhash"
	"qslims/internal/crypto/sig"
	"qslims/internal/eon"
	"qslims/internal/files"
	"qslims/internal/ledger"
	"qslims/internal/ring"
	"qslims/internal/rules"
	"qslims/internal/vault"
)

const Hist = 600 // samples kept per metric

type State int

const (
	Running State = iota
	Idle
	Fault
)

type Metric struct {
	Key, Name, Unit string
	Lo, Hi          float64 // alarm band
	Data            []float64
	target, noise   float64
}

func (m *Metric) Last() float64 {
	if len(m.Data) == 0 {
		return 0
	}
	return m.Data[len(m.Data)-1]
}

func (m *Metric) Delta(n int) float64 {
	if len(m.Data) <= n {
		return 0
	}
	return m.Last() - m.Data[len(m.Data)-1-n]
}

func (m *Metric) Alarm() bool { v := m.Last(); return v < m.Lo || v > m.Hi }

type Reactor struct {
	ID, Name string
	State    State
	Metrics  []*Metric
	LastBeat time.Time
	Act      map[rules.Act]int32 // actuators, fixed point ×100
	Safe     bool                // a SAFE_STATE rule fired: actuators off until reset
	Note     string
	base     map[string]float64 // metric targets at nominal actuator settings
}

// Actuator in real units (%, rpm)
func (r *Reactor) Actuator(a rules.Act) float64 { return float64(r.Act[a]) / rules.Scale }

func (r *Reactor) M(key string) *Metric {
	for _, m := range r.Metrics {
		if m.Key == key {
			return m
		}
	}
	return nil
}

type Event struct {
	At         time.Time
	Icon       string
	Text       string
	Seq        uint64
	Leaf       uint64 // leaf count right after this entry (what △#n shows)
	OpenHash   qhash.Sum
	CipherHash qhash.Sum
}

// icon ↔ ledger Kind. the Kind is what's stored; the icon is just UI.
var kinds = map[string]string{
	"⌨": "ui.local", "⚠": "rule.fire", "⚿": "session.open", "⚙": "rule.push",
	"ᚱ": "eon.rune", "✶": "eon.seal", "✎": "file.op", "✖": "fault", "§": "rule.edit", "⌂": "vault", "☍": "link",
	"△": "mmr.agreed", "⌕": "haystack",
}

func iconFor(kind string) string {
	for i, k := range kinds {
		if k == kind {
			return i
		}
	}
	return "·"
}

type Sim struct {
	Reactors []*Reactor
	Events   []Event
	L        *ledger.Ledger
	Origin   string
	Err      error // last error, shown by the UI
	RTT      time.Duration
	Chaff    int  // %
	PQ       bool // sign rule pushes with ML-DSA-65 too
	Eon      int
	EonName  string
	Manifest *eon.Manifest // nil = no ceremony held yet; dev eon key in use
	ManPath  string

	// rules: the draft rulebook (rules.txt) and what the nodes are running
	Rules     []RuleStat
	Deployed  *rules.Table
	Pushed    Push
	rulesPath string
	signer    *sig.Signer
	signerPQ  *sig.Signer

	// files
	Files     files.Store
	Vault     *vault.Vault // nil while locked
	VaultDir  string
	faults    map[string]bool // vault objects already reported as failing authentication
	PlainLeft string          // where an imported plaintext copy still sits (UI warns)
	Docs      []files.Info
	LastOp    map[string]Event // newest ledger entry per document
	scanned   int

	net     *netState  // nil = not joined to a server
	Ring    *ring.Ring // blind PK_EON-wrapped log ring (nil = disabled)
	dataDir string

	// BeforeAppend, if set, runs before every ledger batch (the UI flushes
	// coalesced local notes here so non-local entries keep their order).
	BeforeAppend func()

	t, lastRun int
}

type Config struct {
	L                *ledger.Ledger
	Reader           *hybrid.PrivateKey // any recipient key: decrypts history on start
	Signer, SignerPQ *sig.Signer
	Dir              string // data dir: files/, rules.txt
	Manifest         *eon.Manifest
	ManPath          string
	Ring             *ring.Ring
	NoDevVault       bool // real opnode: caller attaches its own unlocked vault
}

func newMetric(key, name, unit string, lo, hi, target, noise float64) *Metric {
	return &Metric{Key: key, Name: name, Unit: unit, Lo: lo, Hi: hi, target: target, noise: noise}
}

// New starts the reactor sim on top of the real ledger, rulebook and files.
func New(c Config) *Sim {
	mk := func(id, name string, st State, t, ph, do, rpm float64) *Reactor {
		r := &Reactor{ID: id, Name: name, State: st, LastBeat: time.Now(),
			base: map[string]float64{"T": t, "pH": ph, "DO": do, "RPM": rpm},
			Act:  map[rules.Act]int32{rules.Heater: 50 * rules.Scale, rules.Base: 0, rules.Valve: 30 * rules.Scale, rules.Agitator: int32(rpm * rules.Scale)}}
		r.Metrics = []*Metric{
			newMetric("T", "Temp", "°C", t-0.6, t+0.6, t, 0.04),
			newMetric("pH", "pH", "", ph-0.15, ph+0.25, ph, 0.01),
			newMetric("DO", "Diss. O₂", "%", 45, 80, do, 0.6),
			newMetric("RPM", "Agitator", "rpm", 150, 300, rpm, 1.2),
			newMetric("OD", "OD₆₀₀", "", 0, 9, 1.2, 0.005),
			newMetric("P", "Press.", "kPa", 95, 115, 101.3, 0.15),
		}
		return r
	}
	s := &Sim{
		Reactors: []*Reactor{
			mk("BR-01", "Arrakis", Running, 37.1, 7.02, 38, 220), // BR-01 is suffocating; R7 will save it. drama.
			mk("BR-02", "Caladan", Idle, 22.4, 6.88, 90, 0),
			mk("BR-03", "Giedi", Fault, 36.8, 7.1, 55, 200),
			mk("BR-04", "Ix", Running, 30.0, 7.0, 70, 180),
		},
		L: c.L, Origin: "opnode-mock", Chaff: 30, Manifest: c.Manifest, ManPath: c.ManPath,
		signer: c.Signer, signerPQ: c.SignerPQ, LastOp: map[string]Event{}, Ring: c.Ring,
	}
	if c.Manifest != nil {
		s.Eon, s.EonName = int(c.Manifest.Eon), c.Manifest.Name
	}
	s.loadHistory(c.Reader)
	s.Reactors[1].M("RPM").noise = 0
	s.Reactors[1].M("RPM").Lo = 0
	// prefill history so graphs aren't empty on boot
	for i := 0; i < Hist; i++ {
		s.step(false) // prefill: not live, so no rules run and nothing is logged
	}
	s.Reactors[2].LastBeat = time.Now().Add(-41 * time.Second)
	s.Reactors[2].Note = "heartbeat lost"
	who := "dev eon key (no ceremony held)"
	if c.Manifest != nil {
		who = fmt.Sprintf("EON %d PK_EON %s", c.Manifest.Eon, c.Manifest.KeyID)
	}
	s.AddLeaf("⚿", "session open (mock) · sealing to "+who)
	s.dataDir = c.Dir
	if c.Dir != "" {
		s.openRules(filepath.Join(c.Dir, "rules.txt"))
		if !c.NoDevVault {
			s.openVault(c.Dir)
		}
	}
	return s
}

// physics: actuators move the targets, metrics chase the targets.
func (s *Sim) physics(r *Reactor) {
	if r.State == Fault {
		return
	}
	heater, base, valve := r.Actuator(rules.Heater), r.Actuator(rules.Base), r.Actuator(rules.Valve)
	r.M("T").target = r.base["T"] + (heater-50)*0.04
	r.M("pH").target = r.base["pH"] + base*0.03
	r.M("DO").target = r.base["DO"] + (valve-30)*0.8
	r.M("RPM").target = r.Actuator(rules.Agitator)
	// the O₂ controller relaxes back toward nominal (so R7 has to keep working)
	if r.State == Running && !r.Safe && r.Act[rules.Valve] > 30*rules.Scale {
		r.Act[rules.Valve] = max(30*rules.Scale, r.Act[rules.Valve]-3)
	}
}

func (s *Sim) step(live bool) {
	s.t++
	control := live && s.t-s.lastRun >= Period
	if control {
		s.lastRun = s.t
	}
	for _, r := range s.Reactors {
		s.physics(r)
		for _, m := range r.Metrics {
			v := m.target
			if len(m.Data) > 0 {
				v = m.Last()
			}
			pull := (m.target - v) * 0.02
			v += pull + rand.NormFloat64()*m.noise + math.Sin(float64(s.t)/40)*m.noise*0.3
			if r.State == Fault {
				v = m.Last() // frozen. no data from a dead node
				if len(m.Data) == 0 {
					v = m.target
				}
			}
			m.Data = append(m.Data, v)
			if len(m.Data) > Hist {
				m.Data = m.Data[len(m.Data)-Hist:]
			}
		}
		if r.State == Running {
			r.LastBeat = time.Now()
		}
		if control && r.State != Idle {
			s.runRules(r)
		}
	}
	if live {
		s.RTT = time.Duration(8+rand.IntN(9)) * time.Millisecond
	}
}

// AddLeaf: EVERYTHING goes in the mountain range. even you pressing F3.
// real ledger append: sealed to every recipient, 2 BLAKE3 leaves.
func (s *Sim) AddLeaf(icon, text string) { s.AddEntry(icon, text, nil) }

// AddEntry: like AddLeaf, plus an attachment (file content, a rule table)
// that is sealed into the same entry but not shown in the event list.
func (s *Sim) AddEntry(icon, text string, attach []byte) {
	kind, ok := kinds[icon]
	if !ok {
		kind = "misc"
	}
	body := []byte(text)
	if attach != nil {
		body = append(append(body, "\n\n"...), attach...)
	}
	s.AddEntries([]ledger.Entry{{Origin: s.Origin, Actor: "operator", Kind: kind, Body: body}})
}

// AddEntries appends a burst in ONE ledger batch (one lock, one fsync):
// one event per receipt, one ring mirror per sealed envelope, in seq order.
func (s *Sim) AddEntries(entries []ledger.Entry) []ledger.Receipt {
	if len(entries) == 0 {
		return nil
	}
	if s.BeforeAppend != nil {
		s.BeforeAppend()
	}
	es := append([]ledger.Entry(nil), entries...)
	for i := range es {
		if es[i].Origin == "" {
			es[i].Origin = s.Origin
		}
		if es[i].Actor == "" {
			es[i].Actor = "operator"
		}
	}
	rs, err := s.L.AppendBatch(es)
	if err != nil {
		s.Err = err
		return nil
	}
	for i, r := range rs {
		text, _, _ := strings.Cut(string(es[i].Body), "\n")
		s.push(Event{At: time.Now(), Icon: iconFor(es[i].Kind), Text: text, Seq: r.Seq, Leaf: r.Leaves,
			OpenHash: r.OpenHash, CipherHash: r.CipherHash})
		if s.Ring != nil {
			env, err := s.L.Cipher(r.Seq)
			if err != nil {
				s.Err = fmt.Errorf("ring mirror: %w", err)
				return rs
			}
			if _, err := s.Ring.Append(env); err != nil {
				s.Err = fmt.Errorf("ring append: %w", err)
			}
		}
	}
	return rs
}

// RingStats: live blind-ring counters (ok=false when no ring is configured).
func (s *Sim) RingStats() (ring.Stats, bool) {
	if s.Ring == nil {
		return ring.Stats{}, false
	}
	return s.Ring.Stats(), true
}

func (s *Sim) push(e Event) {
	s.Events = append(s.Events, e)
	if len(s.Events) > 200 {
		s.Events = s.Events[len(s.Events)-200:]
	}
}

// loadHistory decrypts the last 200 entries back into the event list.
func (s *Sim) loadHistory(reader *hybrid.PrivateKey) {
	n := s.L.Len()
	from := uint64(0)
	if n > 200 {
		from = n - 200
	}
	for seq := from; seq < n; seq++ {
		e, err := s.L.Decrypt(seq, reader)
		if err != nil {
			s.Err = fmt.Errorf("history seq %d: %w", seq, err)
			continue
		}
		oh, ch, _ := s.L.Hashes(seq)
		text, _, _ := strings.Cut(string(e.Body), "\n")
		s.push(Event{At: e.Time.Local(), Icon: iconFor(e.Kind), Text: text, Seq: seq,
			Leaf: 2 * (seq + 1), OpenHash: oh, CipherHash: ch})
	}
}

func (s *Sim) Leaves() uint64     { return s.L.Leaves() }
func (s *Sim) Peaks() int         { return len(s.L.PeakHeights()) }
func (s *Sim) PeakHeights() []int { return s.L.PeakHeights() }
func (s *Sim) RootHex() string    { r := s.L.Root(); return r.Hex() }

func FakeHash(seed string) string {
	h := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(h[:])
}

// DataDir: where this opnode keeps ledger/, vault/, link/ ("DATA" if none).
func (s *Sim) DataDir() string {
	if s.dataDir == "" {
		return "DATA"
	}
	return s.dataDir
}
