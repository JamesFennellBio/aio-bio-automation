// Package mock = SIMULATED bioreactors so the UI has something to stare at.
//
// the reactor numbers are fake. the LEDGER IS REAL: every AddLeaf is a sealed
// (ML-KEM-768 + X25519) entry in internal/ledger, two BLAKE3 MMR leaves each.
// peers/consensus don't exist yet (phase 3), so agreement is "this node only".
package mock

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand/v2"
	"time"

	"qslims/internal/crypto/hybrid"
	"qslims/internal/crypto/qhash"
	"qslims/internal/ledger"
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
	O2Valve  float64
	Note     string
}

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
	"ᚱ": "eon.rune", "✶": "eon.seal", "✎": "file.op", "✖": "fault",
}

func iconFor(kind string) string {
	for i, k := range kinds {
		if k == kind {
			return i
		}
	}
	return "·"
}

type Rule struct {
	ID, Src, Compiled string
	Fired             int
}

type Sim struct {
	Reactors []*Reactor
	Events   []Event
	Rules    []Rule
	L        *ledger.Ledger
	Origin   string
	Err      error // last ledger error, shown by the UI
	RTT      time.Duration
	Chaff    int // %
	Eon      int
	EonName  string
	t        int
}

func newMetric(key, name, unit string, lo, hi, target, noise float64) *Metric {
	return &Metric{Key: key, Name: name, Unit: unit, Lo: lo, Hi: hi, target: target, noise: noise}
}

// New starts the reactor sim on top of a real ledger. reader (any recipient
// key) is used to decrypt recent history back into the event list on startup,
// which is how events survive hot reloads.
func New(l *ledger.Ledger, reader *hybrid.PrivateKey) *Sim {
	mk := func(id, name string, st State, t, ph, do, rpm float64) *Reactor {
		r := &Reactor{ID: id, Name: name, State: st, LastBeat: time.Now(), O2Valve: 30}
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
			mk("BR-01", "Arrakis", Running, 37.1, 7.02, 62, 220),
			mk("BR-02", "Caladan", Idle, 22.4, 6.88, 90, 0),
			mk("BR-03", "Giedi", Fault, 36.8, 7.1, 55, 200),
			mk("BR-04", "Ix", Running, 30.0, 6.5, 70, 180),
		},
		Rules: []Rule{
			{ID: "R1", Src: "IF T > 37.5 THEN heater.duty -= 10", Compiled: "case 0x01: if t>3750 {heater-=10}"},
			{ID: "R4", Src: "IF pH < 6.9 THEN pump.base += 1", Compiled: "case 0x04: if ph<690 {base+=1}"},
			{ID: "R7", Src: "IF DO < 45 THEN valve.o2 += 5", Compiled: "case 0x07: if do<4500 {o2+=5}"},
			{ID: "R9", Src: "IF heartbeat.lost > 30s THEN SAFE_STATE", Compiled: "case 0x09: if hb>30 {safe()}"},
		},
		L: l, Origin: "opnode-mock", Chaff: 30, Eon: 4, EonName: "The Long Sand",
	}
	s.loadHistory(reader)
	s.Reactors[1].M("RPM").noise = 0
	s.Reactors[1].M("RPM").Lo = 0
	s.Reactors[0].M("DO").target = 38 // BR-01 is suffocating, R7 will save it. drama.
	// prefill history so graphs aren't empty on boot
	for i := 0; i < Hist; i++ {
		s.step(false) // prefill: not live, so no rules fire and nothing is logged
	}
	s.Reactors[2].LastBeat = time.Now().Add(-41 * time.Second)
	s.Reactors[2].Note = "heartbeat lost"
	s.AddLeaf("⚿", "session open (mock · dev keys)")
	return s
}

func (s *Sim) step(live bool) {
	s.t++
	for _, r := range s.Reactors {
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
		if r.State != Running {
			continue // idle/dead nodes don't run rules
		}
		r.LastBeat = time.Now()
		do := r.M("DO")
		if do.Last() < 45 && live && s.t%8 == 0 {
			r.O2Valve = math.Min(100, r.O2Valve+5)
			do.target += 4
			s.fire("R7", r, fmt.Sprintf("%s DO %.1f%% < 45 → valve.o2 %.0f%%", r.ID, do.Last(), r.O2Valve))
		} else if r.ID == "BR-01" && do.target > 70 && rand.IntN(200) == 0 {
			do.target = 38 // and down it goes again
		}
	}
	if live {
		s.RTT = time.Duration(8+rand.IntN(9)) * time.Millisecond
	}
}

func (s *Sim) fire(id string, r *Reactor, txt string) {
	for i := range s.Rules {
		if s.Rules[i].ID == id {
			s.Rules[i].Fired++
		}
	}
	r.Note = "rule " + id + " fired → O₂ valve +5%"
	s.AddLeaf("⚠", txt)
}

// Tick = one sample period
func (s *Sim) Tick() {
	s.step(true)
}

// AddLeaf: EVERYTHING goes in the mountain range. even you pressing F3.
// real ledger append: sealed to every recipient, 2 BLAKE3 leaves.
func (s *Sim) AddLeaf(icon, text string) {
	kind, ok := kinds[icon]
	if !ok {
		kind = "misc"
	}
	r, err := s.L.Append(ledger.Entry{Origin: s.Origin, Actor: "operator", Kind: kind, Body: []byte(text)})
	if err != nil {
		s.Err = err
		return
	}
	s.push(Event{At: time.Now(), Icon: icon, Text: text, Seq: r.Seq, Leaf: r.Leaves,
		OpenHash: r.OpenHash, CipherHash: r.CipherHash})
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
		s.push(Event{At: e.Time.Local(), Icon: iconFor(e.Kind), Text: string(e.Body), Seq: seq,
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
