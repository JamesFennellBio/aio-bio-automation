package server

import (
	"bytes"
	"testing"

	"qslims/internal/crypto/hybrid"
)

func TestScientists(t *testing.T) {
	dir := t.TempDir()
	seed, err := NewScientistSeed()
	if err != nil {
		t.Fatal(err)
	}
	sk1, _ := hybrid.FromSeed(seed)
	seed2, _ := NewScientistSeed()
	sk2, _ := hybrid.FromSeed(seed2)
	if _, err := AddScientist(dir, "James", sk1.Public(), false); err != nil {
		t.Fatal(err)
	}
	if _, err := AddScientist(dir, "James", sk2.Public(), false); err == nil {
		t.Fatal("duplicate scientist accepted")
	}
	if _, err := AddScientist(dir, "Other", sk1.Public(), false); err == nil {
		t.Fatal("duplicate key accepted for another name")
	}
	list, err := Scientists(dir)
	if err != nil || len(list) != 1 || list[0].Name != "James" || list[0].KeyID == "" || list[0].Key == "" {
		t.Fatalf("list: %+v %v", list, err)
	}
	keys, err := ScientistKeys(dir)
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Bytes(), sk1.Public().Bytes()) {
		t.Fatal("keys:", err)
	}
	// replace re-keys James
	if _, err := AddScientist(dir, "James", sk2.Public(), true); err != nil {
		t.Fatal(err)
	}
	keys, _ = ScientistKeys(dir)
	if len(keys) != 1 || !bytes.Equal(keys[0].Bytes(), sk2.Public().Bytes()) {
		t.Fatal("replace did not re-key")
	}
	// add a second scientist, then remove
	if _, err := AddScientist(dir, "Dr. Yueh", sk1.Public(), false); err != nil {
		t.Fatal(err)
	}
	if err := RemoveScientist(dir, "James"); err != nil {
		t.Fatal(err)
	}
	list, _ = Scientists(dir)
	if len(list) != 1 || list[0].Name != "Dr. Yueh" {
		t.Fatalf("after remove: %+v", list)
	}
	if err := RemoveScientist(dir, "nobody"); err == nil {
		t.Fatal("removed missing scientist")
	}
	// empty dir → no keys
	if keys, err := ScientistKeys(t.TempDir()); err != nil || len(keys) != 0 {
		t.Fatal("empty dir:", keys, err)
	}
}
