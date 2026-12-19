// Package files: the scientist's txt/md/csv documents, in one flat directory.
//
// only plain names (no paths, no dotfiles) with a .txt/.md/.csv extension are
// ever touched, so nothing here can be steered outside Dir. writes are atomic
// (temp file + rename). every file carries its BLAKE3 so callers can put the
// exact content hash in the ledger and notice edits made behind their back.
//
// two backends behind one interface: Plain (a directory, for tests/dev) and
// Vaulted (internal/vault: LUKS-style encryption at rest; see vaulted.go).
package files

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"qslims/internal/crypto/qhash"
)

const MaxSize = 4 << 20 // documents, not datasets

var Kinds = map[string]string{".txt": "txt", ".md": "md", ".csv": "csv"}

var (
	ErrName   = errors.New("files: name must be a plain name ending .txt, .md or .csv")
	ErrExists = errors.New("files: already exists")
	ErrTooBig = errors.New("files: larger than 4 MiB")
	ErrBinary = errors.New("files: not UTF-8 text")
)

type Info struct {
	Name string
	Kind string
	Size int64
	Mod  time.Time
	Hash qhash.Sum // BLAKE3 of the content
}

// Store: where documents live. names are always checked with ValidName.
type Store interface {
	List() ([]Info, error)
	Stat(name string) (Info, error)
	Read(name string) ([]byte, error)
	Create(name string, body []byte) (Info, error)
	Write(name string, body []byte) (Info, error)
	Delete(name string) error
	Rename(from, to string) error
	// Checkout gives an editor a real file path. Checkin reads it back (storing
	// it if changed) and cleans up. for Plain it's the file itself.
	Checkout(name string) (path string, checkin func() error, err error)
	Where() string
	Encrypted() bool
	// Faults: problems the last List found (e.g. objects failing authentication)
	Faults() []string
}

type Plain struct{ Dir string }

var _ Store = (*Plain)(nil)

func Open(dir string) (*Plain, bool, error) {
	_, err := os.Stat(dir)
	fresh := errors.Is(err, os.ErrNotExist)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	return &Plain{Dir: dir}, fresh, nil
}

func ValidName(name string) error {
	if name == "" || len(name) > 128 || strings.ContainsAny(name, `/\`+"\x00") ||
		strings.HasPrefix(name, ".") || name != filepath.Base(name) || !utf8.ValidString(name) {
		return ErrName
	}
	if _, ok := Kinds[strings.ToLower(filepath.Ext(name))]; !ok {
		return ErrName
	}
	for _, r := range name {
		if r < 0x20 {
			return ErrName
		}
	}
	return nil
}

func (s *Plain) Path(name string) (string, error) {
	if err := ValidName(name); err != nil {
		return "", err
	}
	return filepath.Join(s.Dir, name), nil
}

func (s *Plain) Stat(name string) (Info, error) {
	p, err := s.Path(name)
	if err != nil {
		return Info{}, err
	}
	b, fi, err := read(p)
	if err != nil {
		return Info{}, err
	}
	return Info{Name: name, Kind: Kinds[strings.ToLower(filepath.Ext(name))], Size: fi.Size(), Mod: fi.ModTime(), Hash: qhash.Fast(b)}, nil
}

func read(p string) ([]byte, os.FileInfo, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() { // no symlinks out of the directory
		return nil, nil, fmt.Errorf("files: %s is not a regular file", filepath.Base(p))
	}
	if fi.Size() > MaxSize {
		return nil, nil, ErrTooBig
	}
	b, err := os.ReadFile(p)
	return b, fi, err
}

func (s *Plain) Read(name string) ([]byte, error) {
	p, err := s.Path(name)
	if err != nil {
		return nil, err
	}
	b, _, err := read(p)
	return b, err
}

// List: every valid document in Dir, by name. anything else there is ignored.
func (s *Plain) List() ([]Info, error) {
	ents, err := os.ReadDir(s.Dir)
	if err != nil {
		return nil, err
	}
	var out []Info
	for _, e := range ents {
		if !e.Type().IsRegular() || ValidName(e.Name()) != nil {
			continue
		}
		if i, err := s.Stat(e.Name()); err == nil {
			out = append(out, i)
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Name < out[b].Name })
	return out, nil
}

func (s *Plain) write(name string, body []byte, create bool) (Info, error) {
	p, err := s.Path(name)
	if err != nil {
		return Info{}, err
	}
	if len(body) > MaxSize {
		return Info{}, ErrTooBig
	}
	if !utf8.Valid(body) {
		return Info{}, ErrBinary
	}
	if create {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			return Info{}, fmt.Errorf("%w: %s", ErrExists, name)
		}
		if err != nil {
			return Info{}, err
		}
		_, err = f.Write(body)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return Info{}, err
		}
		return s.Stat(name)
	}
	tmp, err := os.CreateTemp(s.Dir, ".tmp-*")
	if err != nil {
		return Info{}, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return Info{}, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return Info{}, err
	}
	if err := tmp.Close(); err != nil {
		return Info{}, err
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		return Info{}, err
	}
	return s.Stat(name)
}

func (s *Plain) Create(name string, body []byte) (Info, error) { return s.write(name, body, true) }
func (s *Plain) Write(name string, body []byte) (Info, error)  { return s.write(name, body, false) }

func (s *Plain) Delete(name string) error {
	p, err := s.Path(name)
	if err != nil {
		return err
	}
	return os.Remove(p)
}

func (s *Plain) Rename(from, to string) error {
	pf, err := s.Path(from)
	if err != nil {
		return err
	}
	pt, err := s.Path(to)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(pt); err == nil {
		return fmt.Errorf("%w: %s", ErrExists, to)
	}
	return os.Rename(pf, pt)
}

// Change: something in Dir differs from what we last saw.
type Change struct {
	Name     string
	Op       string // "added", "changed", "removed"
	Old, New qhash.Sum
}

// Diff compares a fresh listing against the previous one.
func Diff(prev, now []Info) []Change {
	pm := map[string]Info{}
	for _, i := range prev {
		pm[i.Name] = i
	}
	var out []Change
	for _, i := range now {
		p, ok := pm[i.Name]
		switch {
		case !ok:
			out = append(out, Change{Name: i.Name, Op: "added", New: i.Hash})
		case p.Hash != i.Hash:
			out = append(out, Change{Name: i.Name, Op: "changed", Old: p.Hash, New: i.Hash})
		}
		delete(pm, i.Name)
	}
	for n, p := range pm {
		out = append(out, Change{Name: n, Op: "removed", Old: p.Hash})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Name < out[b].Name })
	return out
}

func (s *Plain) Where() string    { return s.Dir }
func (s *Plain) Encrypted() bool  { return false }
func (s *Plain) Faults() []string { return nil }
func (s *Plain) Checkout(name string) (string, func() error, error) {
	p, err := s.Path(name)
	return p, func() error { return nil }, err
}
