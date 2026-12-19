// Package mock = fake bioreactors + fake ledger so the UI has something to stare at.
// NOTHING in here is crypto. the "MMR" is sha256 chained for looks only.
// real BLAKE3 MMR lands in internal/mmr (phase 1).
package mock

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"math/bits"
	"math/rand/v2"
	"time"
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
	At   time.Time
	Icon string
	Text string
	Leaf int
}

type Rule struct {
	ID, Src, Compiled string
	Fired             int
}

type Sim struct {
	Reactors []*Reactor
	Events   []Event
	Rules    []Rule
	Leaves   int
	Root     [32]byte
	Agree    int
	Opnodes  int
	RTT      time.Duration
	Chaff    int // %
	Eon      int
	EonName  string
	t        int
}

func newMetric(key, name, unit string, lo, hi, target, noise float64) *Metric {
	return &Metric{Key: key, Name: name, Unit: unit, Lo: lo, Hi: hi, target: target, noise: noise}
}

func New() *Sim {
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
		Opnodes: 4, Agree: 4, Chaff: 30, Eon: 4, EonName: "The Long Sand",
		Leaves: 48190,
	}
	s.Reactors[1].M("RPM").noise = 0
	s.Reactors[1].M("RPM").Lo = 0
	s.Reactors[0].M("DO").target = 38 // BR-01 is suffocating, R7 will save it. drama.
	// prefill history so graphs aren't empty on boot
	for i := 0; i < Hist; i++ {
		s.step(false)
	}
	s.Reactors[2].LastBeat = time.Now().Add(-41 * time.Second)
	s.Reactors[2].Note = "heartbeat lost"
	s.AddLeaf("⚿", "session open (keyfile)")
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
	if rand.IntN(40) == 0 {
		s.AddLeaf("☍", fmt.Sprintf("opnode-%d co-signed root", 1+rand.IntN(s.Opnodes)))
	}
}

// AddLeaf: EVERYTHING goes in the mountain range. even you pressing F3.
func (s *Sim) AddLeaf(icon, text string) {
	s.Leaves += 2 // open hash + cipher hash, always a pair
	h := sha256.New()
	h.Write(s.Root[:])
	h.Write([]byte(text))
	copy(s.Root[:], h.Sum(nil))
	s.Events = append(s.Events, Event{At: time.Now(), Icon: icon, Text: text, Leaf: s.Leaves})
	if len(s.Events) > 200 {
		s.Events = s.Events[len(s.Events)-200:]
	}
}

func (s *Sim) Peaks() int { return bits.OnesCount(uint(s.Leaves)) }

func (s *Sim) RootHex() string { return hex.EncodeToString(s.Root[:]) }

// PeakHeights: heights of each mountain in the range, tallest first. for the pretty picture.
func (s *Sim) PeakHeights() []int {
	var hs []int
	for b := bits.Len(uint(s.Leaves)) - 1; b >= 0; b-- {
		if s.Leaves&(1<<b) != 0 {
			hs = append(hs, b)
		}
	}
	return hs
}

func FakeHash(seed string) string {
	h := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(h[:])
}
