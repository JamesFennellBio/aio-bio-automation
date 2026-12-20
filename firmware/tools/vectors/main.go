// Command vectors regenerates the Rust golden vectors for firmware/qrul from
// the real Go rule VM (go/internal/rules). It is a development-time tool; the
// firmware itself has no Go dependency.
//
// Usage (from firmware/tools/vectors):
//
//	go run .
//
// It writes ../qrul/tests/vectors.json and ../qrul/tests/golden_data.rs.
// The module path starts with "qslims/" so Go's internal-package rule allows
// importing qslims/internal/rules without editing anything under go/.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"qslims/internal/rules"
	"sort"
	"strings"
)

type instr struct {
	op, sensor, cmp, act, aop uint8
	thr, val                  int32
}

func tableBytes(ver uint8, ins []instr) []byte {
	b := append([]byte("QRUL"), ver)
	b = append(b, byte(len(ins)>>8), byte(len(ins)))
	for _, r := range ins {
		b = append(b, r.op, r.sensor, r.cmp, r.act, r.aop)
		u := uint32(r.thr)
		b = append(b, byte(u>>24), byte(u>>16), byte(u>>8), byte(u))
		u = uint32(r.val)
		b = append(b, byte(u>>24), byte(u>>16), byte(u>>8), byte(u))
	}
	return b
}

type reading struct {
	Sensor int   `json:"sensor"`
	Value  int32 `json:"value"`
}
type initAct struct {
	Act   int   `json:"act"`
	Value int32 `json:"value"`
}
type input struct {
	Readings []reading `json:"readings"`
	Acts     []initAct `json:"acts"`
}
type fireOut struct {
	Op   uint8 `json:"op"`
	Safe bool  `json:"safe"`
	Act  uint8 `json:"act"`
	Old  int32 `json:"old"`
	New  int32 `json:"new"`
}
type vector struct {
	Name     string           `json:"name"`
	Version  uint8            `json:"version"`
	TableHex string           `json:"table_hex"`
	Input    input            `json:"input"`
	Fires    []fireOut        `json:"fires"`
	Acts     map[string]int32 `json:"acts"`
}

func run(tb *rules.Table, in input) ([]fireOut, map[string]int32) {
	var rd rules.Readings
	for _, r := range in.Readings {
		rd.V[rules.Sensor(r.Sensor)] = r.Value
		rd.OK[rules.Sensor(r.Sensor)] = true
	}
	acts := map[rules.Act]int32{}
	for _, a := range in.Acts {
		acts[rules.Act(a.Act)] = a.Value
	}
	out := []fireOut{}
	for _, x := range tb.Eval(rd, acts) {
		act := uint8(x.Act)
		if x.Safe {
			act = 0
		}
		out = append(out, fireOut{Op: x.Rule.Op, Safe: x.Safe, Act: act, Old: x.Old, New: x.New})
	}
	m := map[string]int32{}
	for k, v := range acts {
		m[fmt.Sprintf("%d", k)] = v
	}
	return out, m
}

func main() {
	// Parse the Go default rulebook with the real parser/compiler so the
	// golden bytes are genuinely what Go emits.
	var defRules []rules.Rule
	for _, d := range rules.Defaults {
		id, src, _ := strings.Cut(d, ":")
		r, err := rules.Parse(id, src)
		if err != nil {
			panic(err)
		}
		defRules = append(defRules, r)
	}
	def, err := rules.Compile(defRules)
	if err != nil {
		panic(err)
	}
	var defIns []instr
	for _, r := range def.Rules {
		defIns = append(defIns, instr{r.Op, uint8(r.Sensor), uint8(r.Cmp), uint8(r.Act), uint8(r.Aop), r.Thr, r.Val})
	}
	defBytes := tableBytes(def.Version, defIns)
	if hex.EncodeToString(defBytes) != hex.EncodeToString(def.Bytes()) {
		panic("table byte builder disagrees with rules.Table.Bytes")
	}

	var vecs []vector
	add := func(name string, raw []byte, in input) {
		tb, err := rules.Decode(raw)
		if err != nil {
			panic(name + ": " + err.Error())
		}
		f, a := run(tb, in)
		vecs = append(vecs, vector{name, raw[4], hex.EncodeToString(raw), in, f, a})
	}
	R := func(s int, v int32) reading { return reading{s, v} }
	A := func(a int, v int32) initAct { return initAct{a, v} }

	// Defaults table vectors: mirror Go TestEval plus extra clamping/no-op cases.
	add("defaults_r7_clamped_to_100", defBytes, input{
		[]reading{R(1, 3710), R(2, 702), R(3, 4120), R(7, 100)},
		[]initAct{A(3, 9800), A(1, 5000)}})
	add("defaults_r1_and_r9_noop_r7", defBytes, input{
		[]reading{R(1, 3800), R(2, 702), R(3, 4120), R(7, 3100)},
		[]initAct{A(3, 10000), A(1, 5000)}})
	add("defaults_no_fires_when_at_clamp", defBytes, input{
		[]reading{R(1, 3710), R(2, 702), R(3, 4120), R(7, 100)},
		[]initAct{A(3, 10000), A(1, 4000)}})
	add("defaults_no_sensor_data", defBytes, input{[]reading{}, []initAct{A(3, 5000)}})
	add("defaults_cold_ph_low_do_low", defBytes, input{
		[]reading{R(1, 1400), R(2, 680), R(3, 4000), R(7, 0)},
		[]initAct{}})
	add("defaults_heater_at_zero_sub_noop", defBytes, input{
		[]reading{R(1, 3800), R(7, 3001)},
		[]initAct{}})
	add("defaults_heater_clamp_10000_add", defBytes, input{
		[]reading{R(1, 1400)},
		[]initAct{A(1, 9500)}})
	add("defaults_missing_hb_only_do", defBytes, input{
		[]reading{R(3, 4499)},
		[]initAct{A(3, 0)}})

	// All six comparisons around the == boundary, each writing valve +1.
	var cmpIns []instr
	for i := 0; i < 6; i++ {
		cmpIns = append(cmpIns, instr{uint8(i + 1), 1, uint8(i + 1), 3, 2, 1000, 1})
	}
	cmpRaw := tableBytes(1, cmpIns)
	add("cmp_eq_boundary_all_six", cmpRaw, input{[]reading{R(1, 1000)}, []initAct{}})
	add("cmp_ne_low", cmpRaw, input{[]reading{R(1, 999)}, []initAct{}})
	add("cmp_ne_high", cmpRaw, input{[]reading{R(1, 1001)}, []initAct{}})
	add("cmp_missing_sensor", cmpRaw, input{[]reading{}, []initAct{}})

	// Unknown sensor/cmp/act fail closed before readings are consulted.
	unkRaw := tableBytes(1, []instr{
		{1, 0, 1, 1, 2, 100, 100},
		{2, 8, 1, 1, 2, 100, 100},
		{3, 1, 0, 1, 2, 100, 100},
		{4, 1, 7, 1, 2, 100, 100},
		{5, 1, 1, 0, 2, 100, 100},
		{6, 1, 1, 6, 2, 100, 100},
	})
	add("unknown_fields_fail_closed_no_readings", unkRaw, input{[]reading{}, []initAct{}})

	// Unknown aop only fails closed when a rule hits; Safe ignores aop; a missing
	// reading skips the rule (including the aop check).
	aopRaw := tableBytes(1, []instr{
		{1, 1, 1, 3, 0, 2000, 50},
		{2, 1, 3, 3, 4, 1000, 50},
		{3, 1, 1, 5, 9, 5000, 123},
		{4, 1, 1, 4, 1, 1500, 120500},
	})
	add("unknown_aop_hit_and_safe_ignores_aop", aopRaw, input{[]reading{R(1, 1000)}, []initAct{A(3, 100)}})
	add("unknown_aop_no_hit", aopRaw, input{[]reading{R(1, 3000)}, []initAct{A(3, 100)}})
	add("unknown_aop_missing_reading_safe_still", aopRaw, input{[]reading{}, []initAct{A(3, 100)}})

	// Clamping bounds and no-op after clamp.
	clampRaw := tableBytes(1, []instr{
		{1, 1, 1, 1, 2, 100, 2000000000},
		{2, 1, 1, 2, 3, 100, 500},
		{3, 1, 1, 3, 1, 100, 20000},
		{4, 1, 1, 4, 1, 100, 120500},
		{5, 1, 1, 4, 2, 100, 1},
	})
	add("clamp_bounds_and_noop_after_set", clampRaw, input{
		[]reading{R(1, 0)},
		[]initAct{A(1, 9000), A(2, 200), A(3, 0), A(4, 119999)}})
	add("clamp_negative_set_to_zero", clampRaw, input{
		[]reading{R(1, 0)},
		[]initAct{A(1, 10000), A(2, 0), A(3, 10000), A(4, 120000)}})

	// i32 wrapping arithmetic matches Go's two's-complement wrap.
	wrapRaw := tableBytes(1, []instr{
		{1, 1, 1, 1, 2, 100, 2147483647},
		{2, 1, 1, 3, 3, 100, -2147483648},
	})
	add("wrap_i32_add_clamps_to_zero", wrapRaw, input{
		[]reading{R(1, 0)}, []initAct{A(1, 10000)}})
	add("wrap_i32_sub_min_no_change", wrapRaw, input{
		[]reading{R(1, 0)}, []initAct{A(1, 0), A(3, 0)}})

	// Table byte order (not op-sorted) and duplicate ops are honoured by Eval.
	ordRaw := tableBytes(1, []instr{
		{9, 1, 1, 1, 1, 100, 5000},
		{1, 1, 1, 1, 2, 100, 1000},
		{1, 1, 2, 1, 3, 100, 100},
		{4, 5, 1, 4, 2, 100, 50000},
	})
	add("order_dependence_and_duplicate_ops", ordRaw, input{
		[]reading{R(1, 50), R(2, 50)}, []initAct{}})

	// Negative threshold, equality no-op, later rule still fires.
	negRaw := tableBytes(1, []instr{
		{1, 1, 1, 1, 1, 0, 1000},
		{2, 1, 3, 1, 1, -500, 1000},
		{3, 1, 5, 1, 1, 0, 1000},
	})
	add("negative_threshold_eq_noop", negRaw, input{
		[]reading{R(1, 0)}, []initAct{}})

	// SAFE_STATE with nonzero aop/val fields, unknown table version preserved.
	add("safe_with_nonzero_val", tableBytes(7, []instr{
		{1, 7, 3, 5, 3, 3000, 999},
	}), input{[]reading{R(7, 3001)}, []initAct{A(1, 2500)}})
	add("empty_table_v3", tableBytes(3, nil), input{[]reading{R(1, 1)}, []initAct{}})

	// Corrupted actuator field on the default table: fail closed with no data.
	corrupt := append([]byte(nil), defBytes...)
	corrupt[7+3] = 0xEE
	add("corrupt_actuator_fail_closed", corrupt, input{[]reading{R(1, 3800)}, []initAct{}})

	// Maximum supported table size: all 128 rules fire in one step.
	var many []instr
	for i := 0; i < 128; i++ {
		many = append(many, instr{uint8(i + 1), 1, 1, 3, 2, 1000, 1})
	}
	add("max_128_rules", tableBytes(1, many), input{
		[]reading{R(1, 999)}, []initAct{A(3, 0)}})

	dir := filepath.Join("..", "..", "qrul", "tests", "data")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		panic(err)
	}
	jsonBytes, err := json.MarshalIndent(vecs, "", " ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "vectors.json"), append(jsonBytes, '\n'), 0o644); err != nil {
		panic(err)
	}

	var b strings.Builder
	b.WriteString("// @generated by firmware/tools/vectors from go/internal/rules. Do not edit by hand.\n")
	b.WriteString("// Regenerate: cd firmware/tools/vectors && go run .\n\n")
	fmt.Fprintf(&b, "pub const DEFAULT_TABLE_HASH: &str =\n    %q;\n", def.Hash())
	fmt.Fprintf(&b, "pub const DEFAULT_TABLE_HEX: &str = %q;\n\n", hex.EncodeToString(defBytes))
	b.WriteString("pub struct Vector {\n")
	b.WriteString("    pub name: &'static str,\n")
	b.WriteString("    pub version: u8,\n")
	b.WriteString("    pub table_hex: &'static str,\n")
	b.WriteString("    pub readings: &'static [(u8, i32)],\n")
	b.WriteString("    pub acts_in: &'static [(u8, i32)],\n")
	b.WriteString("    pub fires: &'static [ExpectedFire],\n")
	b.WriteString("    pub acts_out: &'static [(u8, i32)],\n")
	b.WriteString("}\n\n")
	b.WriteString("pub struct ExpectedFire {\n")
	b.WriteString("    pub op: u8,\n")
	b.WriteString("    pub safe: bool,\n")
	b.WriteString("    pub act: u8,\n")
	b.WriteString("    pub old: i32,\n")
	b.WriteString("    pub new: i32,\n")
	b.WriteString("}\n\n")
	b.WriteString("pub const VECTORS: &[Vector] = &[\n")
	for _, v := range vecs {
		fmt.Fprintf(&b, "    Vector {\n        name: %q,\n        version: %d,\n        table_hex: %q,\n", v.Name, v.Version, v.TableHex)
		b.WriteString("        readings: &[")
		for i, r := range v.Input.Readings {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "(%d, %d)", r.Sensor, r.Value)
		}
		b.WriteString("],\n        acts_in: &[")
		for i, a := range v.Input.Acts {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "(%d, %d)", a.Act, a.Value)
		}
		b.WriteString("],\n        fires: &[")
		for i, f := range v.Fires {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "ExpectedFire { op: %d, safe: %t, act: %d, old: %d, new: %d }", f.Op, f.Safe, f.Act, f.Old, f.New)
		}
		b.WriteString("],\n        acts_out: &[")
		keys := make([]string, 0, len(v.Acts))
		for k := range v.Acts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, k := range keys {
			if i > 0 {
				b.WriteString(", ")
			}
			var act int
			fmt.Sscanf(k, "%d", &act)
			fmt.Fprintf(&b, "(%d, %d)", act, v.Acts[k])
		}
		b.WriteString("],\n    },\n")
	}
	b.WriteString("];\n")
	if err := os.WriteFile(filepath.Join(dir, "golden_data.rs"), []byte(b.String()), 0o644); err != nil {
		panic(err)
	}
	// Also drop the raw default table bytes into the ESP32 crate as the
	// flash-linked default QRUL table.
	espDir := filepath.Join("..", "..", "esp32", "table")
	if err := os.MkdirAll(espDir, 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(espDir, "default.qrul"), defBytes, 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("wrote %d vectors to %s and default table (%d bytes) to %s\n", len(vecs), dir, len(defBytes), espDir)
}
