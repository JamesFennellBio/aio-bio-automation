package mock

import (
	"fmt"

	"qslims/internal/crypto/qhash"
	"qslims/internal/files"
	"qslims/internal/vault"
)

// file content up to this size is sealed INTO the ledger entry, so the ledger
// alone can reproduce every version of every document. bigger: hash only.
const attachMax = 64 << 10

// fingerprint of the document set as found at session start
func (s *Sim) logDocs(where string) {
	var all []byte
	for _, d := range s.Docs {
		all = append(all, d.Name...)
		all = append(all, d.Hash[:]...)
	}
	s.AddLeaf("✎", fmt.Sprintf("files: %d documents in %s · blake3(set) %s", len(s.Docs), where, qhash.Fast(all).Hex()[:16]))
}

func (s *Sim) refreshDocs() {
	if s.Files == nil {
		s.Docs = nil
		return
	}
	if d, err := s.Files.List(); err == nil {
		s.Docs = d
	} else {
		s.Err = err
	}
	s.reportFaults()
}

// reportFaults: a vault object that fails authentication is logged, once.
func (s *Sim) reportFaults() {
	if s.Files == nil {
		return
	}
	for _, f := range s.Files.Faults() {
		if !s.faults[f] {
			s.faults[f] = true
			s.AddLeaf("✖", "vault object failed authentication: "+f)
		}
	}
}

func short(h qhash.Sum) string { return h.Hex()[:12] }

func (s *Sim) fileLeaf(name, text string, body []byte) {
	if len(body) > attachMax {
		body = nil
	}
	s.AddEntry("✎", text, body)
	if n := len(s.Events); n > 0 && s.Err == nil {
		s.LastOp[name] = s.Events[n-1]
	}
}

func (s *Sim) FileCreate(name, body string) error {
	if s.Files == nil {
		return fmt.Errorf("no file store")
	}
	i, err := s.Files.Create(name, []byte(body))
	if err != nil {
		return err
	}
	s.refreshDocs()
	s.fileLeaf(name, fmt.Sprintf("file.create %s %dB blake3 %s", name, i.Size, short(i.Hash)), []byte(body))
	return nil
}

func (s *Sim) FileDelete(name string) error {
	if s.Files == nil {
		return vault.ErrLocked
	}
	before, err := s.Files.Stat(name)
	if err != nil {
		return err
	}
	body, _ := s.Files.Read(name)
	if err := s.Files.Delete(name); err != nil {
		return err
	}
	s.refreshDocs()
	// the final content goes into the ledger: deleting a file never deletes its history
	s.fileLeaf(name, fmt.Sprintf("file.delete %s (was %dB blake3 %s)", name, before.Size, short(before.Hash)), body)
	delete(s.LastOp, name)
	return nil
}

func (s *Sim) FileRename(from, to string) error {
	if s.Files == nil {
		return vault.ErrLocked
	}
	i, err := s.Files.Stat(from)
	if err != nil {
		return err
	}
	if err := s.Files.Rename(from, to); err != nil {
		return err
	}
	s.refreshDocs()
	delete(s.LastOp, from)
	s.fileLeaf(to, fmt.Sprintf("file.rename %s → %s blake3 %s", from, to, short(i.Hash)), nil)
	return nil
}

// FileOpened: the operator viewed a document.
func (s *Sim) FileOpened(name string) {
	if i, err := s.Files.Stat(name); err == nil {
		s.fileLeaf(name, fmt.Sprintf("file.view %s blake3 %s", name, short(i.Hash)), nil)
	}
}

// FileEdited: the operator's editor exited. before = Stat taken just before.
func (s *Sim) FileEdited(name string, before files.Info, editor string, editErr error) {
	after, err := s.Files.Stat(name)
	s.refreshDocs()
	switch {
	case err != nil:
		s.Err = fmt.Errorf("%s after edit: %w", name, err)
	case after.Hash == before.Hash:
		s.fileLeaf(name, fmt.Sprintf("file.open %s in %s · no change · blake3 %s", name, editor, short(after.Hash)), nil)
	default:
		body, _ := s.Files.Read(name)
		s.fileLeaf(name, fmt.Sprintf("file.edit %s in %s · %dB→%dB · blake3 %s→%s", name, editor, before.Size, after.Size,
			short(before.Hash), short(after.Hash)), body)
	}
	if editErr != nil {
		s.Err = fmt.Errorf("%s: %w", editor, editErr)
	}
}

// ScanFiles: anything changed in the directory behind our back gets logged too.
func (s *Sim) ScanFiles() {
	if s.Files == nil {
		return
	}
	now, err := s.Files.List()
	s.reportFaults()
	if err != nil {
		return
	}
	for _, c := range files.Diff(s.Docs, now) {
		var body []byte
		txt := ""
		switch c.Op {
		case "added":
			body, _ = s.Files.Read(c.Name)
			txt = fmt.Sprintf("file.external %s appeared · blake3 %s", c.Name, short(c.New))
		case "changed":
			body, _ = s.Files.Read(c.Name)
			txt = fmt.Sprintf("file.external %s changed outside Q-SLIMS · blake3 %s→%s", c.Name, short(c.Old), short(c.New))
		case "removed":
			txt = fmt.Sprintf("file.external %s removed outside Q-SLIMS (was blake3 %s)", c.Name, short(c.Old))
		}
		s.fileLeaf(c.Name, txt, body)
	}
	s.Docs = now
}

// Tick = one sample period (250 ms); the file directory is rescanned every 2 s.
func (s *Sim) Tick() {
	s.step(true)
	s.drainLink()
	if s.scanned++; s.scanned >= 8 {
		s.scanned = 0
		s.ScanFiles()
	}
}

type seedDoc struct{ name, body string }

var seedDocs = []seedDoc{
	{"run_014.csv", "time,reactor,T_C,pH,DO_pct,OD600\n00:00,BR-01,37.0,7.01,62.1,0.21\n01:00,BR-01,37.1,7.02,58.4,0.44\n02:00,BR-01,37.1,7.00,51.0,0.89\n03:00,BR-01,37.2,6.98,44.2,1.31\n04:00,BR-01,37.1,7.02,47.9,1.80\n"},
	{"protocol_ecoli_fedbatch.md", "# Fed-batch E. coli — SOP 7\n## Inoculation\n- Pre-warm media to **37 °C**\n- Inoculate at OD₆₀₀ = 0.05\n## Feeding\n- Start glucose feed when DO spikes > 80 %\n> R7 handles O₂ automatically. Do not override without a witness.\n"},
	{"notes.txt", "BR-03 dropped heartbeat. checked cable. not the cable.\nreplaced psu on BR-03. waiting on vendor for spare C6 board.\n"},
	{"calibration_ph.csv", "probe,buffer,read,offset\nBR-01,7.00,7.03,-0.03\nBR-02,7.00,6.98,+0.02\nBR-04,4.01,4.05,-0.04\n"},
}
