package mock

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"qslims/internal/rules"
)

// RuleStat: one rule in the DRAFT rulebook, and how often its deployed
// counterpart has fired.
type RuleStat struct {
	rules.Rule
	Fired int
	Last  time.Time
}

// Push: what the nodes are running.
type Push struct {
	Hash string // sha256 of the table bytes
	Size int
	Sig  string // "Ed25519" or "Ed25519+ML-DSA-65"
	At   time.Time
	Seq  uint64
}

// Period: the nodes run their rule table once per control period (5 s), not
// every sample. every actuator change the VM makes is therefore one ledger entry.
const Period = 20 // ticks

func (s *Sim) openRules(path string) {
	s.rulesPath = path
	rs, err := rules.Load(path)
	if errors.Is(err, fs.ErrNotExist) {
		for _, l := range rules.Defaults {
			id, src, _ := strings.Cut(l, ":")
			r, _ := rules.Parse(id, src)
			rs = append(rs, r)
		}
		if err = rules.Save(path, rs); err == nil {
			s.AddLeaf("§", fmt.Sprintf("rulebook created: %s (%d default rules)", path, len(rs)))
		}
	}
	if err != nil {
		s.Err = err
		return
	}
	s.setDraft(rs)
	s.Push() // the nodes boot with the rulebook on disk
}

func (s *Sim) setDraft(rs []rules.Rule) {
	old := map[uint8]RuleStat{}
	for _, r := range s.Rules {
		old[r.Op] = r
	}
	s.Rules = s.Rules[:0]
	for _, r := range rs {
		st := old[r.Op]
		st.Rule = r
		s.Rules = append(s.Rules, st)
	}
}

func (s *Sim) draft() []rules.Rule {
	var rs []rules.Rule
	for _, r := range s.Rules {
		rs = append(rs, r.Rule)
	}
	return rs
}

// DraftTable compiles the draft without deploying it.
func (s *Sim) DraftTable() (*rules.Table, error) { return rules.Compile(s.draft()) }

// Dirty: the draft differs from what the nodes run.
func (s *Sim) Dirty() bool {
	t, err := s.DraftTable()
	return err != nil || s.Deployed == nil || t.Hash() != s.Deployed.Hash()
}

// SetRule adds or replaces rule id in the draft and saves rules.txt.
// it does NOT reach the nodes until Push.
func (s *Sim) SetRule(id, src string) error {
	r, err := rules.Parse(id, src)
	if err != nil {
		return err
	}
	rs := s.draft()
	verb := "added"
	replaced := false
	for i := range rs {
		if rs[i].Op == r.Op {
			rs[i], replaced, verb = r, true, "edited"
		}
	}
	if !replaced {
		rs = append(rs, r)
	}
	t, err := rules.Compile(rs)
	if err != nil {
		return err
	}
	if err := rules.Save(s.rulesPath, t.Rules); err != nil {
		return err
	}
	s.setDraft(t.Rules)
	s.AddLeaf("§", fmt.Sprintf("rule %s %s: %s", r.ID, verb, r.Src))
	return nil
}

func (s *Sim) DeleteRule(id string) error {
	rs := s.draft()
	for i, r := range rs {
		if r.ID == strings.ToUpper(id) {
			rs = append(rs[:i], rs[i+1:]...)
			if err := rules.Save(s.rulesPath, rs); err != nil {
				return err
			}
			s.setDraft(rs)
			s.AddLeaf("§", fmt.Sprintf("rule %s retired: %s", r.ID, r.Src))
			return nil
		}
	}
	return fmt.Errorf("no rule %s", id)
}

// Push compiles the draft, signs the table bytes and deploys them to every node.
// the ledger entry carries the exact table + signature.
func (s *Sim) Push() error {
	t, err := s.DraftTable()
	if err != nil {
		return err
	}
	b := t.Bytes()
	signer, label := s.signer, "Ed25519"
	if s.PQ && s.signerPQ != nil {
		signer, label = s.signerPQ, "Ed25519+ML-DSA-65"
	}
	var sigHex string
	if signer != nil {
		sg, err := signer.Sign("qslims v1 rule table", b)
		if err != nil {
			return err
		}
		sigHex = hex.EncodeToString(sg)
	} else {
		label = "UNSIGNED"
	}
	// what a node does on receipt: decode the bytes. no source code travels.
	node, err := rules.Decode(b)
	if err != nil {
		return err
	}
	s.Deployed = node
	s.Pushed = Push{Hash: t.Hash(), Size: len(b), Sig: label, At: time.Now()}
	s.AddEntry("⚙", fmt.Sprintf("rule table pushed · %d rules · %d B · sha256 %s · %s",
		len(t.Rules), len(b), t.Hash()[:16], label), []byte("table="+hex.EncodeToString(b)+"\nsig="+sigHex))
	if n := len(s.Events); n > 0 {
		s.Pushed.Seq = s.Events[n-1].Seq
	}
	s.queueRule(b)
	return nil
}

// applyRemoteRules: a QRUL table arrived from the server (via the link) and
// is now what this opnode's simulated reactors run. UI thread only (Tick).
func (s *Sim) applyRemoteRules(raw []byte) {
	t, err := rules.Decode(raw)
	if err != nil {
		s.Err = fmt.Errorf("remote rule table: %w", err)
		return
	}
	h := t.Hash()
	if s.Deployed != nil && s.Deployed.Hash() == h {
		return
	}
	s.Deployed = t
	s.Pushed = Push{Hash: h, Size: len(raw), Sig: "server→node", At: time.Now()}
	s.AddLeaf("⚙", fmt.Sprintf("rule table from server · %d rules · %d B · sha256 %s…", len(t.Rules), len(raw), h[:16]))
}

func (s *Sim) readings(r *Reactor) rules.Readings {
	var in rules.Readings
	in.V[rules.HB] = int32(time.Since(r.LastBeat).Seconds() * rules.Scale)
	in.OK[rules.HB] = true
	if r.State == Fault {
		return in // a dead node's last numbers are stale: only the heartbeat counts
	}
	for s, k := range rules.SensorKey {
		if m := r.M(k); m != nil {
			in.V[s], in.OK[s] = int32(m.Last()*rules.Scale), true
		}
	}
	return in
}

func (s *Sim) runRules(r *Reactor) {
	if s.Deployed == nil || r.Safe {
		return
	}
	in := s.readings(r)
	for _, f := range s.Deployed.Eval(in, r.Act) {
		if f.Safe {
			r.Safe = true
			r.Act[rules.Heater], r.Act[rules.Valve], r.Act[rules.Agitator] = 0, 0, 0
			r.Note = "SAFE STATE (" + f.Rule.ID + ")"
			s.count(f.Rule.Op)
			s.AddLeaf("⚠", fmt.Sprintf("%s %s → SAFE_STATE · heater/valve/agitator off", f.Rule.ID, r.ID))
			return
		}
		s.count(f.Rule.Op)
		sk := rules.SensorKey[f.Rule.Sensor]
		r.Note = fmt.Sprintf("rule %s fired → %s %g→%g", f.Rule.ID, rules.ActKey[f.Act], float64(f.Old)/rules.Scale, float64(f.New)/rules.Scale)
		s.AddLeaf("⚠", fmt.Sprintf("%s %s %s %.4g (%s) → %s %g→%g", f.Rule.ID, r.ID, sk, float64(in.V[f.Rule.Sensor])/rules.Scale,
			f.Rule.Cond(), rules.ActKey[f.Act],
			float64(f.Old)/rules.Scale, float64(f.New)/rules.Scale))
	}
}

func (s *Sim) count(op uint8) {
	for i := range s.Rules {
		if s.Rules[i].Op == op {
			s.Rules[i].Fired++
			s.Rules[i].Last = time.Now()
		}
	}
}

// ResetSafe: an operator clears a SAFE_STATE after dealing with it.
func (s *Sim) ResetSafe(r *Reactor) {
	if !r.Safe {
		return
	}
	r.Safe, r.Note = false, ""
	r.Act[rules.Heater], r.Act[rules.Valve], r.Act[rules.Agitator] = 50*rules.Scale, 30*rules.Scale, int32(r.base["RPM"]*rules.Scale)
	if r.State == Fault {
		r.LastBeat = time.Now() // operator says the node is back; R9 will re-trip if it isn't
	}
	s.AddLeaf("⚙", r.ID+" safe state cleared by operator")
}
