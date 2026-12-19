package ui

import (
	"os"
	"path/filepath"
	"testing"
)

func TestThemeImport(t *testing.T) {
	d := t.TempDir()
	os.Setenv("QSLIMS_THEME_DIR", d)
	b, err := os.ReadFile("../../../docs/themes/example-solarized.json")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(d, "a.json"), b, 0o600)
	os.WriteFile(filepath.Join(d, "broken.json"), []byte("{bad"), 0o600)
	os.WriteFile(filepath.Join(d, "partial.json"), []byte(`{"fg":"#123456"}`), 0o600)
	th, errs := LoadThemes()
	if len(th) != len(Builtin)+2 {
		t.Fatalf("got %d themes", len(th))
	}
	if len(errs) != 1 {
		t.Fatalf("want 1 error for broken.json, got %v", errs)
	}
	p := th[len(th)-1]
	if p.Name != "partial" || p.Bg != Builtin[0].Bg || p.Fg != "#123456" {
		t.Fatalf("partial theme should inherit templeos defaults: %+v", p)
	}
}
