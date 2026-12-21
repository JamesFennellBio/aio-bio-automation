// Package fido2: FIDO2 hmac-secret passkey support for Q-SLIMS vault slots.
//
// Real authenticator access lives behind //go:build fido2 && cgo (system
// libfido2 via pkg-config). Every other build compiles with a stub that
// returns ErrUnsupported.
//
// hmac-secret values differ depending on whether user verification (PIN or
// built-in UV) was performed, so CreateCredential records the UV choice in the
// credential descriptor and DeriveSecret must be called with the same PIN/UV
// configuration. Tokens with a PIN configured require that PIN when making or
// asserting the credential; pass it via Options.PIN / AssertOptions.PIN.
package fido2

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	SaltLen         = 32
	SecretLen       = 32
	DefaultRPID     = "qslims.local"
	DefaultRPName   = "Q-SLIMS"
	DefaultUserName = "qslims"
)

var (
	ErrUnsupported = errors.New("fido2: unsupported build (need -tags fido2, CGO_ENABLED=1 and system libfido2)")
	ErrNoDevice    = errors.New("fido2: no FIDO2 device found")
	ErrPINRequired = errors.New("fido2: authenticator requires a PIN")
	ErrPINInvalid  = errors.New("fido2: PIN rejected")
	ErrExtension   = errors.New("fido2: authenticator does not support hmac-secret")
	ErrTimeout     = errors.New("fido2: user presence timed out")
	ErrAuth        = errors.New("fido2: authenticator rejected the request")
	ErrSalt        = errors.New("fido2: salt must be 32 bytes")
	ErrSecret      = errors.New("fido2: hmac-secret must be 32 bytes")
	ErrCredential  = errors.New("fido2: invalid credential")
)

type DeviceInfo struct {
	Path         string `json:"path"`
	Manufacturer string `json:"manufacturer"`
	Product      string `json:"product"`
	VendorID     int16  `json:"vendor_id,omitempty"`
	ProductID    int16  `json:"product_id,omitempty"`
}

func (d DeviceInfo) String() string {
	return fmt.Sprintf("%s\t%s\t%s\t%04x:%04x", d.Path, d.Manufacturer, d.Product, uint16(d.VendorID), uint16(d.ProductID))
}

// Options configure credential creation.
type Options struct {
	RPID            string
	RPName          string
	UserName        string
	UserDisplayName string
	UserID          []byte
	PIN             string
	UV              bool
	Resident        bool
	Device          string
}

// AssertOptions configure an hmac-secret assertion. UV is taken from the
// credential descriptor so the hmac-secret salt input stays stable.
type AssertOptions struct {
	PIN    string
	Device string
}

// Credential is the public descriptor persisted next to a vault slot.
type Credential struct {
	RPID         string `json:"rp_id"`
	UserID       []byte `json:"user_id,omitempty"`
	CredentialID []byte `json:"credential_id"`
	UV           bool   `json:"uv"`
	Resident     bool   `json:"resident,omitempty"`
}

func (c Credential) Validate() error {
	if c.RPID == "" || len(c.RPID) > 253 || strings.ContainsAny(c.RPID, "\x00 \t\r\n") {
		return fmt.Errorf("%w: bad rp id", ErrCredential)
	}
	if len(c.CredentialID) == 0 || len(c.CredentialID) > 1023 {
		return fmt.Errorf("%w: credential id must be 1..1023 bytes", ErrCredential)
	}
	if len(c.UserID) > 64 {
		return fmt.Errorf("%w: user id too long", ErrCredential)
	}
	return nil
}

func ParseCredential(b []byte) (Credential, error) {
	var c Credential
	if err := json.Unmarshal(b, &c); err != nil {
		return Credential{}, fmt.Errorf("%w: %v", ErrCredential, err)
	}
	if err := c.Validate(); err != nil {
		return Credential{}, err
	}
	return c, nil
}

func ValidateSalt(salt []byte) error {
	if len(salt) != SaltLen {
		return fmt.Errorf("%w: got %d bytes, want %d", ErrSalt, len(salt), SaltLen)
	}
	return nil
}

func ValidateSecret(secret []byte) error {
	if len(secret) != SecretLen {
		return fmt.Errorf("%w: got %d bytes, want %d", ErrSecret, len(secret), SecretLen)
	}
	return nil
}

func (o Options) withDefaults() (Options, error) {
	if o.RPID == "" {
		o.RPID = DefaultRPID
	}
	if o.RPName == "" {
		o.RPName = DefaultRPName
	}
	if o.UserName == "" {
		o.UserName = DefaultUserName
	}
	if o.UserDisplayName == "" {
		o.UserDisplayName = o.UserName
	}
	if len(o.RPID) > 253 || strings.ContainsAny(o.RPID, "\x00 \t\r\n") {
		return o, fmt.Errorf("%w: bad rp id", ErrCredential)
	}
	for _, f := range []struct {
		name string
		val  string
	}{{"rp name", o.RPName}, {"user name", o.UserName}, {"user display name", o.UserDisplayName}} {
		if f.val == "" || len(f.val) > 64 || strings.ContainsRune(f.val, 0) {
			return o, fmt.Errorf("%w: bad %s", ErrCredential, f.name)
		}
	}
	if len(o.PIN) > 63 || strings.ContainsRune(o.PIN, 0) {
		return o, fmt.Errorf("%w: pin must be 1..63 bytes", ErrPINInvalid)
	}
	if len(o.UserID) == 0 {
		o.UserID = make([]byte, 16)
		if _, err := rand.Read(o.UserID); err != nil {
			return o, err
		}
	}
	if len(o.UserID) > 64 {
		return o, fmt.Errorf("%w: user id too long", ErrCredential)
	}
	return o, nil
}

type nativeToken interface {
	List() ([]DeviceInfo, error)
	Create(Options) (Credential, error)
	Derive(Credential, []byte, AssertOptions) ([]byte, error)
}

var native nativeToken = nativeImpl()

// ListDevices enumerates attached FIDO2 HID devices.
func ListDevices() ([]DeviceInfo, error) { return native.List() }

// CreateCredential makes a new credential with the hmac-secret extension.
// PIN/UV are requested when set; the returned descriptor records UV so later
// derivations use the same user-verification state.
func CreateCredential(opts Options) (Credential, error) {
	o, err := opts.withDefaults()
	if err != nil {
		return Credential{}, err
	}
	cred, err := native.Create(o)
	if err != nil {
		return Credential{}, err
	}
	cred.RPID = o.RPID
	cred.UserID = append([]byte(nil), o.UserID...)
	cred.UV = o.UV || o.PIN != ""
	cred.Resident = o.Resident
	if err := cred.Validate(); err != nil {
		return Credential{}, err
	}
	return cred, nil
}

// DeriveSecret asks the authenticator for the 32-byte hmac-secret output for
// salt. The result is stable for a given credential, salt and UV state.
func DeriveSecret(cred Credential, salt []byte, opts AssertOptions) ([]byte, error) {
	if err := cred.Validate(); err != nil {
		return nil, err
	}
	if err := ValidateSalt(salt); err != nil {
		return nil, err
	}
	if len(opts.PIN) > 63 || strings.ContainsRune(opts.PIN, 0) {
		return nil, fmt.Errorf("%w: pin must be 0..63 bytes", ErrPINInvalid)
	}
	sec, err := native.Derive(cred, salt, opts)
	if err != nil {
		return nil, err
	}
	if err := ValidateSecret(sec); err != nil {
		return nil, err
	}
	return sec, nil
}
