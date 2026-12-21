package ui

import (
	"strings"

	"qslims/internal/ledger"
)

// leaf: buffer a local UI note. consecutive notes in one burst become ONE
// ui.local entry (newline-joined body) so every action is still in the hash
// chain but only one envelope/fsync is sealed.
func (m *Model) leaf(text string) { m.local = append(m.local, "local: "+text) }

// flushLocal seals the buffered notes as a single ui.local ledger entry.
func (m *Model) flushLocal() {
	if len(m.local) == 0 {
		return
	}
	body := []byte(strings.Join(m.local, "\n"))
	m.local = nil
	m.Sim.AddEntries([]ledger.Entry{{Kind: "ui.local", Body: body}})
}
