//go:build !fido2 || !cgo

package fido2

import (
	"errors"
	"testing"
)

func TestStubUnsupported(t *testing.T) {
	if _, err := ListDevices(); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("ListDevices: %v", err)
	}
	if _, err := CreateCredential(Options{}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("CreateCredential: %v", err)
	}
	cred := Credential{RPID: DefaultRPID, CredentialID: []byte{1}}
	if _, err := DeriveSecret(cred, make([]byte, SaltLen), AssertOptions{}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("DeriveSecret: %v", err)
	}
}
