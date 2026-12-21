package fido2

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
)

type fakeNative struct {
	devs      []DeviceInfo
	err       error
	called    bool
	secret    []byte
	gotOpts   Options
	gotCred   Credential
	gotSalt   []byte
	gotAssert AssertOptions
}

func (f *fakeNative) List() ([]DeviceInfo, error) { return f.devs, f.err }

func (f *fakeNative) Create(o Options) (Credential, error) {
	f.called, f.gotOpts = true, o
	if f.err != nil {
		return Credential{}, f.err
	}
	return Credential{CredentialID: []byte("cred-1")}, nil
}

func (f *fakeNative) Derive(c Credential, salt []byte, o AssertOptions) ([]byte, error) {
	f.called, f.gotCred, f.gotSalt, f.gotAssert = true, c, append([]byte(nil), salt...), o
	if f.err != nil {
		return nil, f.err
	}
	if f.secret != nil {
		return f.secret, nil
	}
	h := sha256.New()
	h.Write(c.CredentialID)
	h.Write(salt)
	if c.UV {
		h.Write([]byte{1})
	}
	h.Write([]byte(o.PIN))
	return h.Sum(nil), nil
}

func useFake(t *testing.T, f *fakeNative) {
	old := native
	native = f
	t.Cleanup(func() { native = old })
}

func TestValidateSaltSecret(t *testing.T) {
	if err := ValidateSalt(make([]byte, SaltLen)); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 16, 31, 33} {
		if err := ValidateSalt(make([]byte, n)); !errors.Is(err, ErrSalt) {
			t.Fatalf("salt %d: %v", n, err)
		}
	}
	if err := ValidateSecret(make([]byte, SecretLen)); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 31, 33} {
		if err := ValidateSecret(make([]byte, n)); !errors.Is(err, ErrSecret) {
			t.Fatalf("secret %d: %v", n, err)
		}
	}
}

func TestCredentialValidationAndJSON(t *testing.T) {
	c := Credential{RPID: DefaultRPID, UserID: []byte{1, 2, 3}, CredentialID: []byte{4, 5, 6}, UV: true}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseCredential(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.RPID != c.RPID || !bytes.Equal(got.UserID, c.UserID) || !bytes.Equal(got.CredentialID, c.CredentialID) || !got.UV {
		t.Fatalf("round trip: %+v", got)
	}
	bad := []Credential{
		{RPID: "", CredentialID: []byte{1}},
		{RPID: "bad id", CredentialID: []byte{1}},
		{RPID: DefaultRPID, CredentialID: nil},
		{RPID: DefaultRPID, CredentialID: make([]byte, 1024)},
		{RPID: DefaultRPID, CredentialID: []byte{1}, UserID: make([]byte, 65)},
	}
	for i, bc := range bad {
		if err := bc.Validate(); !errors.Is(err, ErrCredential) {
			t.Fatalf("bad credential %d: %v", i, err)
		}
	}
	if _, err := ParseCredential([]byte("not json")); !errors.Is(err, ErrCredential) {
		t.Fatal(err)
	}
	if _, err := ParseCredential([]byte(`{"rp_id":"qslims.local"}`)); !errors.Is(err, ErrCredential) {
		t.Fatal(err)
	}
}

func TestCreateCredentialNormalizeAndUV(t *testing.T) {
	f := &fakeNative{}
	useFake(t, f)
	c, err := CreateCredential(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if f.gotOpts.RPID != DefaultRPID || f.gotOpts.RPName != DefaultRPName || f.gotOpts.UserName != DefaultUserName || f.gotOpts.UserDisplayName != DefaultUserName {
		t.Fatalf("defaults: %+v", f.gotOpts)
	}
	if len(f.gotOpts.UserID) != 16 || len(c.UserID) != 16 || c.UV || c.RPID != DefaultRPID {
		t.Fatalf("normalized: opts=%+v cred=%+v", f.gotOpts, c)
	}
	if !bytes.Equal(c.CredentialID, []byte("cred-1")) || !bytes.Equal(c.UserID, f.gotOpts.UserID) {
		t.Fatalf("credential fields: %+v", c)
	}

	f2 := &fakeNative{}
	useFake(t, f2)
	c, err = CreateCredential(Options{PIN: "123456", Resident: true, UserID: []byte("uid")})
	if err != nil {
		t.Fatal(err)
	}
	if !c.UV || !c.Resident || !f2.gotOpts.Resident || f2.gotOpts.PIN != "123456" || !bytes.Equal(f2.gotOpts.UserID, []byte("uid")) {
		t.Fatalf("pin/uv/resident: opts=%+v cred=%+v", f2.gotOpts, c)
	}

	f3 := &fakeNative{}
	useFake(t, f3)
	c, err = CreateCredential(Options{UV: true})
	if err != nil || !c.UV {
		t.Fatalf("uv flag: %+v %v", c, err)
	}
}

func TestCreateCredentialRejectsInvalid(t *testing.T) {
	f := &fakeNative{}
	useFake(t, f)
	for _, o := range []Options{
		{RPID: "bad id"},
		{RPID: "a.b", RPName: string(make([]byte, 65))},
		{UserName: "has\x00nul"},
		{PIN: "has\x00nul"},
		{PIN: string(make([]byte, 64))},
		{UserID: make([]byte, 65)},
	} {
		if _, err := CreateCredential(o); err == nil {
			t.Fatalf("accepted bad options: %+v", o)
		}
	}
	if f.called {
		t.Fatal("native called for invalid options")
	}
	f4 := &fakeNative{err: ErrNoDevice}
	useFake(t, f4)
	if _, err := CreateCredential(Options{}); !errors.Is(err, ErrNoDevice) {
		t.Fatal(err)
	}
}

func TestDeriveSecretStableAndValidated(t *testing.T) {
	f := &fakeNative{}
	useFake(t, f)
	cred := Credential{RPID: DefaultRPID, CredentialID: []byte("cred-1"), UV: true}
	salt := bytes.Repeat([]byte{7}, SaltLen)
	sec1, err := DeriveSecret(cred, salt, AssertOptions{PIN: "123456", Device: "/dev/hidraw0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateSecret(sec1); err != nil {
		t.Fatal(err)
	}
	sec2, err := DeriveSecret(cred, salt, AssertOptions{PIN: "123456", Device: "/dev/hidraw0"})
	if err != nil || !bytes.Equal(sec1, sec2) {
		t.Fatalf("not stable: %v %x %x", err, sec1, sec2)
	}
	other := bytes.Repeat([]byte{8}, SaltLen)
	sec3, err := DeriveSecret(cred, other, AssertOptions{PIN: "123456", Device: "/dev/hidraw0"})
	if err != nil || bytes.Equal(sec1, sec3) {
		t.Fatal("different salt gave same secret")
	}
	if !bytes.Equal(f.gotSalt, other) || f.gotAssert.PIN != "123456" || f.gotAssert.Device != "/dev/hidraw0" || len(f.gotCred.CredentialID) == 0 {
		t.Fatalf("native args: %+v %+v", f.gotCred, f.gotAssert)
	}

	// validation happens before touching the device
	f2 := &fakeNative{}
	useFake(t, f2)
	if _, err := DeriveSecret(cred, make([]byte, 31), AssertOptions{}); !errors.Is(err, ErrSalt) {
		t.Fatal(err)
	}
	if _, err := DeriveSecret(Credential{RPID: DefaultRPID}, salt, AssertOptions{}); !errors.Is(err, ErrCredential) {
		t.Fatal(err)
	}
	if _, err := DeriveSecret(cred, salt, AssertOptions{PIN: "x\x00y"}); !errors.Is(err, ErrPINInvalid) {
		t.Fatal(err)
	}
	if f2.called {
		t.Fatal("native called for invalid input")
	}

	// wrong-length native output and native errors are refused
	f3 := &fakeNative{secret: []byte{1, 2, 3}}
	useFake(t, f3)
	if _, err := DeriveSecret(cred, salt, AssertOptions{}); !errors.Is(err, ErrSecret) {
		t.Fatal(err)
	}
	f4 := &fakeNative{err: ErrPINRequired}
	useFake(t, f4)
	if _, err := DeriveSecret(cred, salt, AssertOptions{}); !errors.Is(err, ErrPINRequired) {
		t.Fatal(err)
	}
}

func TestListDevices(t *testing.T) {
	f := &fakeNative{devs: []DeviceInfo{{Path: "/dev/hidraw0", Manufacturer: "Yubico", Product: "YubiKey", VendorID: 0x1050, ProductID: 0x0406}}}
	useFake(t, f)
	devs, err := ListDevices()
	if err != nil || len(devs) != 1 || devs[0].Path != "/dev/hidraw0" {
		t.Fatalf("%+v %v", devs, err)
	}
	if s := devs[0].String(); s == "" {
		t.Fatal("empty device string")
	}
}
