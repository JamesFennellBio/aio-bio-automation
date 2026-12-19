// Package rules: the scientist rule language, its compiler, and the VM.
//
//	R7: IF DO < 45 THEN valve.o2 += 5
//	R9: IF heartbeat.lost > 30s THEN SAFE_STATE
//
// rules compile to a flat table of 13-byte instructions, all numbers in
// fixed point ×100 (so 45 → 4500, 6.9 → 690). the ESP32 firmware runs the
// same table as one `match op { … }`: no parser, no floats, no allocation on
// the node. the table's SHA-256 is what gets signed and pushed.
//
//	table  = "QRUL" ‖ ver u8 ‖ count u16 ‖ instr*
//	instr  = op u8 ‖ sensor u8 ‖ cmp u8 ‖ act u8 ‖ aop u8 ‖ thr i32 ‖ val i32   (big endian)
package rules

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
)

const Scale = 100 // fixed point

type Sensor uint8

const (
	T Sensor = iota + 1
	PH
	DO
	RPM
	OD
	P
	HB // seconds since last heartbeat
)

var sensorNames = map[string]Sensor{"t": T, "temp": T, "ph": PH, "do": DO, "rpm": RPM, "od": OD,
	"p": P, "press": P, "heartbeat.lost": HB, "hb": HB}
var SensorKey = map[Sensor]string{T: "T", PH: "pH", DO: "DO", RPM: "RPM", OD: "OD", P: "P", HB: "heartbeat.lost"}
var sensorShort = map[Sensor]string{T: "t", PH: "ph", DO: "do", RPM: "rpm", OD: "od", P: "p", HB: "hb"}

type Act uint8

const (
	Heater Act = iota + 1
	Base
	Valve
	Agitator
	Safe // SAFE_STATE: no operand
)

var actNames = map[string]Act{"heater.duty": Heater, "pump.base": Base, "valve.o2": Valve, "agitator.rpm": Agitator, "safe_state": Safe}
var ActKey = map[Act]string{Heater: "heater.duty", Base: "pump.base", Valve: "valve.o2", Agitator: "agitator.rpm", Safe: "SAFE_STATE"}
var actShort = map[Act]string{Heater: "heater", Base: "base", Valve: "o2", Agitator: "rpm"}

// actuator limits (fixed point), enforced by the VM, not trusted to the rule
var ActLimit = map[Act][2]int32{Heater: {0, 100 * Scale}, Base: {0, 100 * Scale}, Valve: {0, 100 * Scale}, Agitator: {0, 1200 * Scale}}

type Cmp uint8

const (
	LT Cmp = iota + 1
	LE
	GT
	GE
	EQ
	NE
)

var cmpNames = map[string]Cmp{"<": LT, "<=": LE, ">": GT, ">=": GE, "==": EQ, "!=": NE}
var cmpSym = map[Cmp]string{LT: "<", LE: "<=", GT: ">", GE: ">=", EQ: "==", NE: "!="}

type Aop uint8

const (
	Set Aop = iota + 1
	Add
	Sub
)

var aopNames = map[string]Aop{"=": Set, "+=": Add, "-=": Sub}
var aopSym = map[Aop]string{Set: "=", Add: "+=", Sub: "-="}

type Rule struct {
	ID     string // "R7"
	Op     uint8  // 7
	Src    string // normalised source
	Sensor Sensor
	Cmp    Cmp
	Thr    int32
	Act    Act
	Aop    Aop
	Val    int32
}

var (
	ErrSyntax = errors.New("rule syntax")
	ErrDupe   = errors.New("duplicate rule id")
)

func synErr(f string, a ...any) error { return fmt.Errorf("%w: "+f, append([]any{ErrSyntax}, a...)...) }

// num parses "45", "6.9", "30s", "37.5°C", "45%" into fixed point.
func num(s string) (int32, error) {
	s = strings.TrimRight(s, "s%°CcF")
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || math.Abs(f) > 2e7 {
		return 0, synErr("bad number %q", s)
	}
	return int32(math.Round(f * Scale)), nil
}

func fixed(v int32) string {
	s := strconv.FormatFloat(float64(v)/Scale, 'f', -1, 64)
	return s
}

// Parse one rule. id like "R7" (op = 7, 1..255).
func Parse(id, src string) (Rule, error) {
	r := Rule{ID: strings.ToUpper(strings.TrimSpace(id))}
	if len(r.ID) < 2 || r.ID[0] != 'R' {
		return r, synErr("rule id %q must look like R7", id)
	}
	n, err := strconv.Atoi(r.ID[1:])
	if err != nil || n < 1 || n > 255 {
		return r, synErr("rule id %q: number must be 1..255", id)
	}
	r.Op = uint8(n)
	f := strings.Fields(src)
	// IF <sensor> <cmp> <num> THEN (<act> <aop> <num> | SAFE_STATE)
	if len(f) < 6 || !strings.EqualFold(f[0], "IF") || !strings.EqualFold(f[4], "THEN") {
		return r, synErr("expected: IF <sensor> <op> <value> THEN <actuator> <op> <value>")
	}
	var ok bool
	if r.Sensor, ok = sensorNames[strings.ToLower(f[1])]; !ok {
		return r, synErr("unknown sensor %q (T pH DO RPM OD P heartbeat.lost)", f[1])
	}
	if r.Cmp, ok = cmpNames[f[2]]; !ok {
		return r, synErr("unknown comparison %q (< <= > >= == !=)", f[2])
	}
	if r.Thr, err = num(f[3]); err != nil {
		return r, err
	}
	if r.Act, ok = actNames[strings.ToLower(f[5])]; !ok {
		return r, synErr("unknown actuator %q (heater.duty pump.base valve.o2 agitator.rpm SAFE_STATE)", f[5])
	}
	if r.Act == Safe {
		if len(f) != 6 {
			return r, synErr("SAFE_STATE takes no operand")
		}
	} else {
		if len(f) != 8 {
			return r, synErr("expected: THEN %s <=|+=|-=> <value>", f[5])
		}
		if r.Aop, ok = aopNames[f[6]]; !ok {
			return r, synErr("unknown assignment %q (= += -=)", f[6])
		}
		if r.Val, err = num(f[7]); err != nil {
			return r, err
		}
	}
	r.Src = r.source()
	return r, nil
}

// Cond: the condition, rebuilt from the bytecode (decoded tables carry no source).
func (r Rule) Cond() string {
	s := fmt.Sprintf("%s %s %s", SensorKey[r.Sensor], cmpSym[r.Cmp], fixed(r.Thr))
	if r.Sensor == HB {
		s += "s"
	}
	return s
}

func (r Rule) source() string {
	s := "IF " + r.Cond()
	if r.Act == Safe {
		return s + " THEN SAFE_STATE"
	}
	return s + fmt.Sprintf(" THEN %s %s %s", ActKey[r.Act], aopSym[r.Aop], fixed(r.Val))
}

// Switch renders what the firmware's match arm looks like for this rule.
func (r Rule) Switch() string {
	cond := fmt.Sprintf("%s%s%d", sensorShort[r.Sensor], cmpSym[r.Cmp], r.Thr)
	if r.Act == Safe {
		return fmt.Sprintf("0x%02x => if %s {safe_state()}", r.Op, cond)
	}
	return fmt.Sprintf("0x%02x => if %s {%s%s%d}", r.Op, cond, actShort[r.Act], aopSym[r.Aop], r.Val)
}

// ── table ───────────────────────────────────────────────────────────────────

const instrSize = 13

type Table struct {
	Version uint8
	Rules   []Rule // sorted by op
}

func Compile(rs []Rule) (*Table, error) {
	seen := map[uint8]bool{}
	out := append([]Rule(nil), rs...)
	for _, r := range out {
		if seen[r.Op] {
			return nil, fmt.Errorf("%w: %s", ErrDupe, r.ID)
		}
		seen[r.Op] = true
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Op < out[j].Op })
	return &Table{Version: 1, Rules: out}, nil
}

func (t *Table) Bytes() []byte {
	b := append([]byte("QRUL"), t.Version)
	b = binary.BigEndian.AppendUint16(b, uint16(len(t.Rules)))
	for _, r := range t.Rules {
		b = append(b, r.Op, byte(r.Sensor), byte(r.Cmp), byte(r.Act), byte(r.Aop))
		b = binary.BigEndian.AppendUint32(b, uint32(r.Thr))
		b = binary.BigEndian.AppendUint32(b, uint32(r.Val))
	}
	return b
}

func (t *Table) Hash() string {
	h := sha256.Sum256(t.Bytes())
	return hex.EncodeToString(h[:])
}

// Decode is what the node does with a pushed table: no source, just bytes.
func Decode(b []byte) (*Table, error) {
	if len(b) < 7 || string(b[:4]) != "QRUL" {
		return nil, errors.New("rules: not a rule table")
	}
	n := int(binary.BigEndian.Uint16(b[5:7]))
	if len(b) != 7+n*instrSize {
		return nil, errors.New("rules: table length mismatch")
	}
	t := &Table{Version: b[4]}
	for i := 0; i < n; i++ {
		p := b[7+i*instrSize:]
		r := Rule{Op: p[0], Sensor: Sensor(p[1]), Cmp: Cmp(p[2]), Act: Act(p[3]), Aop: Aop(p[4]),
			Thr: int32(binary.BigEndian.Uint32(p[5:])), Val: int32(binary.BigEndian.Uint32(p[9:]))}
		r.ID = fmt.Sprintf("R%d", r.Op)
		t.Rules = append(t.Rules, r)
	}
	return t, nil
}

// ── VM ──────────────────────────────────────────────────────────────────────

// Readings: fixed-point sensor values, indexed by Sensor. ok[s] false = no data.
type Readings struct {
	V  [8]int32
	OK [8]bool
}

type Fire struct {
	Rule Rule
	Safe bool
	Act  Act
	Old  int32
	New  int32
}

// Eval runs the table once, exactly as the firmware's match loop does.
// unknown sensor/cmp/act = fail closed (SAFE_STATE). actuators are clamped.
// rules run in op order; later rules see earlier rules' actuator changes.
func (t *Table) Eval(in Readings, acts map[Act]int32) []Fire {
	var fired []Fire
	for _, r := range t.Rules {
		if r.Sensor < T || r.Sensor > HB || cmpSym[r.Cmp] == "" || ActKey[r.Act] == "" {
			fired = append(fired, Fire{Rule: r, Safe: true})
			continue
		}
		if !in.OK[r.Sensor] {
			continue
		}
		v := in.V[r.Sensor]
		var hit bool
		switch r.Cmp {
		case LT:
			hit = v < r.Thr
		case LE:
			hit = v <= r.Thr
		case GT:
			hit = v > r.Thr
		case GE:
			hit = v >= r.Thr
		case EQ:
			hit = v == r.Thr
		case NE:
			hit = v != r.Thr
		}
		if !hit {
			continue
		}
		if r.Act == Safe {
			fired = append(fired, Fire{Rule: r, Safe: true})
			continue
		}
		old := acts[r.Act]
		nv := old
		switch r.Aop {
		case Set:
			nv = r.Val
		case Add:
			nv = old + r.Val
		case Sub:
			nv = old - r.Val
		default:
			fired = append(fired, Fire{Rule: r, Safe: true})
			continue
		}
		lim := ActLimit[r.Act]
		nv = max(lim[0], min(lim[1], nv))
		if nv == old {
			continue // already at the limit / already set: nothing happened, nothing to report
		}
		acts[r.Act] = nv
		fired = append(fired, Fire{Rule: r, Act: r.Act, Old: old, New: nv})
	}
	return fired
}

// ── rulebook file ───────────────────────────────────────────────────────────

// Load reads a rulebook: one "R7: IF … THEN …" per line, # comments.
func Load(path string) ([]Rule, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Rule
	sc := bufio.NewScanner(f)
	for ln := 1; sc.Scan(); ln++ {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		id, src, ok := strings.Cut(l, ":")
		if !ok {
			return nil, fmt.Errorf("%s:%d: %w: missing \"R<n>:\"", path, ln, ErrSyntax)
		}
		r, err := Parse(id, src)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, ln, err)
		}
		out = append(out, r)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if _, err := Compile(out); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return out, nil
}

func Save(path string, rs []Rule) error {
	var b strings.Builder
	b.WriteString("# Q-SLIMS rulebook. one rule per line. edited by the opnode; every change is in the ledger.\n")
	for _, r := range rs {
		fmt.Fprintf(&b, "%s: %s\n", r.ID, r.Src)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

var Defaults = []string{
	"R1: IF T > 37.5 THEN heater.duty -= 10",
	"R2: IF T < 15 THEN heater.duty += 10",
	"R4: IF pH < 6.9 THEN pump.base += 1",
	"R7: IF DO < 45 THEN valve.o2 += 5",
	"R9: IF heartbeat.lost > 30s THEN SAFE_STATE",
}
