package rules

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func mustParse(t *testing.T, line string) Rule {
	t.Helper()
	id, src, _ := strings.Cut(line, ":")
	r, err := Parse(id, src)
	if err != nil {
		t.Fatalf("%s: %v", line, err)
	}
	return r
}

func TestParse(t *testing.T) {
	r := mustParse(t, "r7: if do < 45% then VALVE.O2 += 5")
	if r.ID != "R7" || r.Op != 7 || r.Sensor != DO || r.Cmp != LT || r.Thr != 4500 || r.Act != Valve || r.Aop != Add || r.Val != 500 {
		t.Fatalf("%+v", r)
	}
	if r.Src != "IF DO < 45 THEN valve.o2 += 5" {
		t.Fatalf("normalised %q", r.Src)
	}
	if r.Switch() != "0x07 => if do<4500 {o2+=500}" {
		t.Fatal(r.Switch())
	}
	hb := mustParse(t, "R9: IF heartbeat.lost > 30s THEN SAFE_STATE")
	if hb.Act != Safe || hb.Thr != 3000 || hb.Src != "IF heartbeat.lost > 30s THEN SAFE_STATE" {
		t.Fatalf("%+v", hb)
	}
	for _, bad := range []string{
		"R1: IF X < 4 THEN valve.o2 += 1", "R1: IF DO ~ 4 THEN valve.o2 += 1", "R1: IF DO < four THEN valve.o2 += 1",
		"R1: IF DO < 4 THEN laser += 1", "R1: IF DO < 4 THEN valve.o2 *= 2", "R1: IF DO < 4 THEN SAFE_STATE now",
		"R0: IF DO < 4 THEN SAFE_STATE", "R256: IF DO < 4 THEN SAFE_STATE", "X1: IF DO < 4 THEN SAFE_STATE",
		"R1: DO < 4", "R1: IF DO < NaN THEN SAFE_STATE", "R1: IF DO < 1e30 THEN SAFE_STATE",
	} {
		id, src, _ := strings.Cut(bad, ":")
		if _, err := Parse(id, src); !errors.Is(err, ErrSyntax) {
			t.Errorf("%q accepted (err=%v)", bad, err)
		}
	}
}

func table(t *testing.T, lines ...string) *Table {
	var rs []Rule
	for _, l := range lines {
		rs = append(rs, mustParse(t, l))
	}
	tb, err := Compile(rs)
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

func TestEval(t *testing.T) {
	tb := table(t, Defaults...)
	var in Readings
	set := func(s Sensor, v int32) { in.V[s], in.OK[s] = v, true }
	set(T, 3710)
	set(PH, 702)
	set(DO, 4120)
	set(HB, 100)
	acts := map[Act]int32{Valve: 9800, Heater: 5000}
	f := tb.Eval(in, acts)
	if len(f) != 1 || f[0].Rule.ID != "R7" || f[0].Old != 9800 || f[0].New != 10000 || acts[Valve] != 10000 {
		t.Fatalf("expected R7 clamped to 100%%: %+v acts=%v", f, acts)
	}
	set(HB, 3100)
	set(T, 3800)
	f = tb.Eval(in, acts)
	ids := ""
	for _, x := range f {
		ids += x.Rule.ID
	}
	if ids != "R1R9" || !f[1].Safe || acts[Heater] != 4000 { // R7: valve already at 100%, a no-op
		t.Fatalf("got %s %+v", ids, acts)
	}
	// at the clamp, R7 changes nothing, so it doesn't count as firing
	set(HB, 100)
	set(T, 3710)
	if f := tb.Eval(in, acts); len(f) != 0 {
		t.Fatalf("no-op fired: %+v", f)
	}
	// missing sensor data never fires
	if f := tb.Eval(Readings{}, map[Act]int32{}); len(f) != 0 {
		t.Fatalf("fired on no data: %+v", f)
	}
}

func TestTableRoundTripAndFailClosed(t *testing.T) {
	tb := table(t, Defaults...)
	b := tb.Bytes()
	if len(b) != 7+len(Defaults)*instrSize {
		t.Fatal(len(b))
	}
	tb2, err := Decode(b)
	if err != nil || tb2.Hash() != tb.Hash() {
		t.Fatalf("round trip: %v", err)
	}
	// a corrupted opcode field on the node → SAFE_STATE, never a guess
	b[7+3] = 0xEE
	tb3, _ := Decode(b)
	f := tb3.Eval(Readings{}, map[Act]int32{})
	if len(f) != 1 || !f[0].Safe {
		t.Fatalf("unknown actuator did not fail closed: %+v", f)
	}
	if _, err := Decode(b[:len(b)-1]); err == nil {
		t.Fatal("truncated table accepted")
	}
	if _, err := Compile([]Rule{mustParse(t, "R1: IF T > 1 THEN SAFE_STATE"), mustParse(t, "R1: IF T > 2 THEN SAFE_STATE")}); !errors.Is(err, ErrDupe) {
		t.Fatal("duplicate op accepted")
	}
}

func TestRulebookFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rules.txt")
	tb := table(t, Defaults...)
	if err := Save(p, tb.Rules); err != nil {
		t.Fatal(err)
	}
	rs, err := Load(p)
	if err != nil || len(rs) != len(Defaults) {
		t.Fatalf("%v %d", err, len(rs))
	}
	tb2, _ := Compile(rs)
	if tb2.Hash() != tb.Hash() {
		t.Fatal("save/load changed the table")
	}
}
