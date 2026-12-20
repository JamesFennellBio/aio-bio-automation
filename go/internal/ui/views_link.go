package ui

import (
	"fmt"
	"strings"
	"time"

	"qslims/internal/mock"
)

// ── LINK ────────────────────────────────────────────────────────────────────
// the opnode's real connection to the server (internal/link). nothing here is
// simulated: if it isn't joined, it says so.

func rtt(d time.Duration) string {
	if d < time.Millisecond {
		return fmt.Sprintf("%dµs", d.Microseconds())
	}
	return fmt.Sprintf("%.1fms", float64(d.Microseconds())/1000)
}

func short(h string) string {
	if len(h) < 12 {
		return h
	}
	return h[:4] + "…" + h[len(h)-4:]
}

func pct(part, whole uint64) string {
	if whole == 0 {
		return "—"
	}
	return fmt.Sprintf("%.0f%%", 100*float64(part)/float64(whole))
}

func (m *Model) linkState(v mock.NetView) string {
	s := m.S
	switch v.State {
	case "up":
		return s.Ok.Render("● UP")
	case "dialing":
		return s.Warn.Render("◐ DIALING")
	case "down":
		return s.Err.Render("✖ DOWN")
	}
	return s.Dim.Render("○ NOT JOINED")
}

func (m *Model) viewLink(w, h int) Lines {
	s := m.S
	v := m.Sim.Net()
	bw := min(w-4, 110)
	in := bw - 2
	kv := func(k string, val string) string { return s.Dim.Render(fmt.Sprintf("   %-9s", k)) + val }
	cmd := func(c string) string { return s.Base.Render("     ") + s.Key.Render(c) }
	var body Lines
	if !v.Joined {
		body = Lines{"",
			s.center(s.Warn.Render("○ THIS OPNODE IS NOT JOINED TO A SERVER"), in), "",
			s.Base.Render("   everything still works locally: ledger, rules, files, vault. nothing leaves this machine."), "",
			s.Bold.Render("   on the server:"),
			cmd("qslims-server enroll -dir SRV opnode-1 -keyout node.key"),
			cmd("qslims-server bundle -dir SRV opnode-1 -addr lab.local:7443"), "",
			s.Bold.Render("   then on this node:"),
			cmd("mkdir -p " + m.Sim.DataDir() + "/link && mv opnode-1.join.json node.key " + m.Sim.DataDir() + "/link/"),
			cmd("chmod 600 " + m.Sim.DataDir() + "/link/node.key   # and restart"), "",
			s.Dim.Render("   or: qslims-mock -join FILE.join.json -nodekey FILE"), "",
			s.Dim.Render("   the bundle holds no secrets: the CA to pin, the server's identity key, an address."), "",
			s.Dim.Render("   ring: ") + m.linkRing(),
		}
	} else {
		b := v.B
		state := m.linkState(v)
		since := s.Dim.Render(" since " + v.Since.Format("15:04:05"))
		if v.State == "down" && !v.Retry.IsZero() {
			left := time.Until(v.Retry).Truncate(time.Second)
			since += s.Dim.Render(fmt.Sprintf(" · retry in %s (⏎ now) · attempt %d", max(0, left), v.Attempts))
		}
		pq := s.Err.Render("Ed25519 only ✖")
		if v.PQSig {
			pq = s.Ok.Render("ML-DSA-65 ✓")
		}
		body = Lines{"",
			kv("server", s.Bold.Render(b.Server)+s.Dim.Render("  ("+b.Lab+") as ")+s.Bold.Render(b.Node)+"  "+state+since),
		}
		if v.Err != "" {
			body = append(body, kv("", s.Err.Render(s.fit(v.Err, in-14))))
		}
		tls := s.Dim.Render("—")
		if v.TLS != "" {
			tls = s.Base.Render(strings.Replace(v.TLS, "TLS1.3", "TLS 1.3 ·", 1))
		}
		body = append(body,
			kv("tls", tls),
			kv("CA", s.Rune.Render(short(b.CAFP))+s.Dim.Render(" pinned · system roots ignored")),
			kv("identity", s.Rune.Render(short(b.ServerKey))+s.Dim.Render(" pinned · transcript sig ")+pq),
			kv("app key", s.Base.Render("ML-KEM-768+X25519 ⊕ TLS exporter → BLAKE3-KDF")+s.Dim.Render(" (fresh per connection)")),
			"")
		if v.State == "up" {
			r := s.Dim.Render("—")
			if v.HaveRTT {
				r = s.Ok.Render(rtt(v.RTT))
			}
			p := v.Params
			body = append(body,
				kv("udp", s.Base.Render(fmt.Sprintf("hb %s · rtt ", p.Heartbeat))+r+s.Base.Render(fmt.Sprintf(" · FAULT after %s · 512 B sealed", p.Timeout))),
				kv("out", s.Base.Render(fmt.Sprintf("%d heartbeats + %d chaff", v.Sent, v.Chaff))+s.Dim.Render(" = ")+s.Gold.Render(pct(v.Chaff, v.Sent+v.Chaff))+s.Dim.Render(fmt.Sprintf(" chaff (server asks %d%%)", p.ChaffPct))),
				kv("in", s.Base.Render(fmt.Sprintf("%d acks + %d chaff", v.Acks, v.ChaffIn))+s.Dim.Render(" = ")+s.Gold.Render(pct(v.ChaffIn, v.Acks+v.ChaffIn))+s.Dim.Render(" chaff · ")+badCount(m, v.Bad)),
				kv("root", s.Base.Render(fmt.Sprintf("local ledger %d entries, signed + reported %s", v.RootLen, ago(v.RootAt)))),
				kv("mmr", m.linkMMR(v)),
				kv("ring", m.linkRing()),
				"")
		}
		body = append(body, s.Bold.Render("   NODES")+s.Dim.Render("  (the server's view)"))
		if len(v.Nodes) == 0 {
			body = append(body, s.Dim.Render("     — no status yet —"))
		}
		for _, n := range v.Nodes {
			st := s.Dim.Render("○ " + n.State)
			switch n.State {
			case "online":
				st = s.Ok.Render("● online")
			case "FAULT":
				st = s.Err.Render("✖ FAULT")
			}
			me := "  "
			if n.Name == b.Node {
				me = s.Gold.Render("▶ ")
			}
			extra := n.Why
			if n.State == "online" {
				extra = fmt.Sprintf("beat %s · %d real / %d chaff in", ago(n.LastBeat), n.Real, n.Chaff)
				if n.Bad > 0 {
					extra += fmt.Sprintf(" · %d BAD", n.Bad)
				}
				if n.CkptSigned {
					extra += " · co-signed ✓"
				}
			}
			root := ""
			if n.Root != "" {
				root = fmt.Sprintf(" · root %s@%d", short(n.Root), n.RootLen)
			}
			body = append(body, s.Base.Render("   ")+me+s.Bold.Render(fmt.Sprintf("%-14s", n.Name))+st+s.Dim.Render(s.fit("  "+extra+root, max(10, in-32))))
		}
		body = append(body, "",
			s.Dim.Render("   the server sequences every opnode's open + cipher leaf hashes into one shared MMR;"),
			s.Dim.Render("   each opnode verifies the server's checkpoint signature and co-signs it (✓ = quorum)."),
			s.Dim.Render("   ring: ")+m.linkRing())
	}
	box := s.Box(Thick, s.Gold.Render(" ☍ LINK ")+m.linkState(v)+s.Base.Render(" "), s.Dim.Render("real · internal/link"), body, bw, min(h, len(body)+2))
	var out Lines
	for _, l := range box {
		out = append(out, s.center(l, w))
	}
	return out
}

// linkRing: the blind 20 GiB PK_EON-wrapped log ring on this opnode.
func (m *Model) linkRing() string {
	s := m.S
	st, ok := m.Sim.RingStats()
	if !ok {
		return s.Dim.Render("— disabled —")
	}
	if !st.HasRecords {
		return s.Base.Render(fmt.Sprintf("blind PK_EON ring · empty · cap %s", humanBytes(int(st.Capacity))))
	}
	return s.Base.Render(fmt.Sprintf("blind PK_EON ring %s / %s · %d sealed records",
		humanBytes(int(st.PayloadUsed)), humanBytes(int(st.Capacity)), st.Records)) +
		s.Dim.Render(fmt.Sprintf(" · %d segments · wrapped %d×", st.Segments, st.Wrapped))
}

// linkMMR: the server-sequenced shared MMR checkpoint + co-sign state.
func (m *Model) linkMMR(v mock.NetView) string {
	s := m.S
	if !v.HaveCkpt {
		return s.Dim.Render("— waiting for checkpoint —")
	}
	cp := v.Ckpt
	if cp.Leaves == 0 {
		return s.Dim.Render("canonical MMR empty · waiting for ledger leaves")
	}
	st := s.Warn.Render(fmt.Sprintf("co-signed %d/%d", len(cp.Cosigners), cp.Quorum))
	if cp.Agreed {
		st = s.Ok.Render(fmt.Sprintf("co-signed %d/%d ✓", len(cp.Cosigners), cp.Quorum))
	}
	return s.Base.Render(fmt.Sprintf("server-sequenced MMR %d leaves · root %s · ", cp.Leaves, short(cp.Root))) + st
}

func badCount(m *Model, n uint64) string {
	if n == 0 {
		return m.S.Ok.Render("0 bad")
	}
	return m.S.Err.Render(fmt.Sprintf("%d BAD (forged/replayed)", n))
}

// linkStatus: the footer's link segment.
func (m *Model) linkStatus(beat string) string {
	s := m.S
	v := m.Sim.Net()
	sep := s.Bord.Render(" │ ")
	switch {
	case !v.Joined:
		return s.Warn.Render("⛓ local only") + sep + s.Dim.Render("♡ not joined") + sep +
			s.Dim.Render(fmt.Sprintf("≋ chaff %d%% (when joined, the server decides)", m.chaff))
	case v.State != "up":
		return m.linkState(v) + s.Base.Render(" "+v.B.Server) + sep + s.Dim.Render("≋ chaff —")
	}
	r := "…"
	if v.HaveRTT {
		r = rtt(v.RTT)
	}
	pq := s.Ok.Render("PQ ✓")
	if !v.PQSig {
		pq = s.Warn.Render("PQ-KEX ✓ sig Ed25519")
	}
	return s.Ok.Render(beat) + s.Base.Render(" "+v.B.Server+" "+r+" · ") + pq + sep +
		s.Base.Render(fmt.Sprintf("≋ chaff %d%% ↑%s ↓%s", v.Params.ChaffPct, pct(v.Chaff, v.Sent+v.Chaff), pct(v.ChaffIn, v.Acks+v.ChaffIn)))
}
