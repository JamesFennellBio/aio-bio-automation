//go:build fido2 && cgo

package fido2

/*
#cgo pkg-config: libfido2
#include <fido.h>
#include <stdlib.h>

static void qs_free(char *p) { free(p); }

static char *qs_hex(const unsigned char *p, size_t n) {
	static const char h[] = "0123456789abcdef";
	if (p == NULL)
		return NULL;
	char *s = malloc(n * 2 + 1);
	if (s == NULL)
		return NULL;
	for (size_t i = 0; i < n; i++) {
		s[2 * i] = h[(p[i] >> 4) & 15];
		s[2 * i + 1] = h[p[i] & 15];
	}
	s[2 * n] = '\0';
	return s;
}

static char *qs_cred_id(fido_cred_t *c) {
	return qs_hex(fido_cred_id_ptr(c), fido_cred_id_len(c));
}

static char *qs_assert_hmac(fido_assert_t *a) {
	return qs_hex(fido_assert_hmac_secret_ptr(a, 0),
	    fido_assert_hmac_secret_len(a, 0));
}

static int qs_cred_hash(fido_cred_t *c, const char *p, size_t n) {
	return fido_cred_set_clientdata_hash(c, (const unsigned char *)p, n);
}

static int qs_cred_user(fido_cred_t *c, const char *id, size_t idlen,
    const char *name, const char *display) {
	return fido_cred_set_user(c, (const unsigned char *)id, idlen,
	    name, display, NULL);
}

static int qs_assert_hash(fido_assert_t *a, const char *p, size_t n) {
	return fido_assert_set_clientdata_hash(a, (const unsigned char *)p, n);
}

static int qs_assert_salt(fido_assert_t *a, const char *p, size_t n) {
	return fido_assert_set_hmac_salt(a, (const unsigned char *)p, n);
}

static int qs_assert_cred(fido_assert_t *a, const char *p, size_t n) {
	return fido_assert_allow_cred(a, (const unsigned char *)p, n);
}
*/
import "C"

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
)

var fidoOnce sync.Once

type cgoNative struct{}

func nativeImpl() nativeToken { return cgoNative{} }

func cs(p *C.char) string {
	if p == nil {
		return ""
	}
	return C.GoString(p)
}

func fidoErr(rc C.int) error {
	msg := cs(C.fido_strerr(rc))
	var base error
	switch int(rc) {
	case int(C.FIDO_ERR_PIN_REQUIRED):
		base = ErrPINRequired
	case int(C.FIDO_ERR_PIN_INVALID), int(C.FIDO_ERR_PIN_AUTH_INVALID),
		int(C.FIDO_ERR_PIN_AUTH_BLOCKED), int(C.FIDO_ERR_PIN_BLOCKED),
		int(C.FIDO_ERR_PIN_POLICY_VIOLATION):
		base = ErrPINInvalid
	case int(C.FIDO_ERR_UNSUPPORTED_EXTENSION):
		base = ErrExtension
	case int(C.FIDO_ERR_TIMEOUT), int(C.FIDO_ERR_USER_ACTION_TIMEOUT),
		int(C.FIDO_ERR_ACTION_TIMEOUT):
		base = ErrTimeout
	case int(C.FIDO_ERR_NOTFOUND):
		base = ErrNoDevice
	default:
		base = ErrAuth
	}
	return fmt.Errorf("%w: %s (fido error %d)", base, msg, int(rc))
}

func ck(rc C.int) error {
	if rc == C.FIDO_OK {
		return nil
	}
	return fidoErr(rc)
}

func (cgoNative) List() ([]DeviceInfo, error) {
	fidoOnce.Do(func() { C.fido_init(0) })
	const maxDevs = 64
	list := C.fido_dev_info_new(C.size_t(maxDevs))
	if list == nil {
		return nil, errors.New("fido2: out of memory")
	}
	defer C.fido_dev_info_free(&list, C.size_t(maxDevs))
	var n C.size_t
	if err := ck(C.fido_dev_info_manifest(list, C.size_t(maxDevs), &n)); err != nil {
		return nil, err
	}
	out := make([]DeviceInfo, 0, int(n))
	for i := 0; i < int(n); i++ {
		di := C.fido_dev_info_ptr(list, C.size_t(i))
		if di == nil {
			continue
		}
		out = append(out, DeviceInfo{
			Path:         cs(C.fido_dev_info_path(di)),
			Manufacturer: cs(C.fido_dev_info_manufacturer_string(di)),
			Product:      cs(C.fido_dev_info_product_string(di)),
			VendorID:     int16(C.fido_dev_info_vendor(di)),
			ProductID:    int16(C.fido_dev_info_product(di)),
		})
	}
	return out, nil
}

func openDev(path string) (*C.fido_dev_t, error) {
	fidoOnce.Do(func() { C.fido_init(0) })
	if path == "" {
		devs, err := cgoNative{}.List()
		if err != nil {
			return nil, err
		}
		if len(devs) == 0 {
			return nil, ErrNoDevice
		}
		path = devs[0].Path
	}
	dev := C.fido_dev_new()
	if dev == nil {
		return nil, errors.New("fido2: out of memory")
	}
	cp := C.CString(path)
	rc := C.fido_dev_open(dev, cp)
	C.qs_free(cp)
	if rc != C.FIDO_OK {
		C.fido_dev_free(&dev)
		return nil, fidoErr(rc)
	}
	return dev, nil
}

func closeDev(dev *C.fido_dev_t) {
	C.fido_dev_close(dev)
	C.fido_dev_free(&dev)
}

func randHash() ([32]byte, error) {
	var h [32]byte
	_, err := rand.Read(h[:])
	return h, err
}

func (cgoNative) Create(opts Options) (Credential, error) {
	dev, err := openDev(opts.Device)
	if err != nil {
		return Credential{}, err
	}
	defer closeDev(dev)

	cred := C.fido_cred_new()
	if cred == nil {
		return Credential{}, errors.New("fido2: out of memory")
	}
	defer func() { C.fido_cred_free(&cred) }()

	hash, err := randHash()
	if err != nil {
		return Credential{}, err
	}
	ch := C.CString(string(hash[:]))
	defer C.qs_free(ch)
	rp := C.CString(opts.RPID)
	defer C.qs_free(rp)
	rpn := C.CString(opts.RPName)
	defer C.qs_free(rpn)
	uid := C.CString(string(opts.UserID))
	defer C.qs_free(uid)
	un := C.CString(opts.UserName)
	defer C.qs_free(un)
	ud := C.CString(opts.UserDisplayName)
	defer C.qs_free(ud)
	var pin *C.char
	if opts.PIN != "" {
		pin = C.CString(opts.PIN)
		defer C.qs_free(pin)
	}

	if err := ck(C.fido_cred_set_type(cred, C.COSE_ES256)); err != nil {
		return Credential{}, err
	}
	if err := ck(C.qs_cred_hash(cred, ch, C.size_t(len(hash)))); err != nil {
		return Credential{}, err
	}
	if err := ck(C.fido_cred_set_rp(cred, rp, rpn)); err != nil {
		return Credential{}, err
	}
	if err := ck(C.qs_cred_user(cred, uid, C.size_t(len(opts.UserID)), un, ud)); err != nil {
		return Credential{}, err
	}
	if err := ck(C.fido_cred_set_extensions(cred, C.int(C.FIDO_EXT_HMAC_SECRET))); err != nil {
		return Credential{}, err
	}
	if opts.Resident {
		if err := ck(C.fido_cred_set_rk(cred, C.FIDO_OPT_TRUE)); err != nil {
			return Credential{}, err
		}
	} else {
		if err := ck(C.fido_cred_set_rk(cred, C.FIDO_OPT_FALSE)); err != nil {
			return Credential{}, err
		}
	}
	if opts.UV || opts.PIN != "" {
		if err := ck(C.fido_cred_set_uv(cred, C.FIDO_OPT_TRUE)); err != nil {
			return Credential{}, err
		}
	} else {
		if err := ck(C.fido_cred_set_uv(cred, C.FIDO_OPT_FALSE)); err != nil {
			return Credential{}, err
		}
	}
	if rc := C.fido_dev_make_cred(dev, cred, pin); rc != C.FIDO_OK {
		return Credential{}, fidoErr(rc)
	}
	h := C.qs_cred_id(cred)
	if h == nil {
		return Credential{}, fmt.Errorf("%w: authenticator returned no credential id", ErrCredential)
	}
	defer C.qs_free(h)
	id, err := hex.DecodeString(C.GoString(h))
	if err != nil || len(id) == 0 {
		return Credential{}, fmt.Errorf("%w: bad credential id", ErrCredential)
	}
	return Credential{CredentialID: id}, nil
}

func (cgoNative) Derive(cred Credential, salt []byte, opts AssertOptions) ([]byte, error) {
	dev, err := openDev(opts.Device)
	if err != nil {
		return nil, err
	}
	defer closeDev(dev)

	a := C.fido_assert_new()
	if a == nil {
		return nil, errors.New("fido2: out of memory")
	}
	defer func() { C.fido_assert_free(&a) }()

	hash, err := randHash()
	if err != nil {
		return nil, err
	}
	ch := C.CString(string(hash[:]))
	defer C.qs_free(ch)
	rp := C.CString(cred.RPID)
	defer C.qs_free(rp)
	sl := C.CString(string(salt))
	defer C.qs_free(sl)
	cid := C.CString(string(cred.CredentialID))
	defer C.qs_free(cid)
	var pin *C.char
	if opts.PIN != "" {
		pin = C.CString(opts.PIN)
		defer C.qs_free(pin)
	}

	if err := ck(C.fido_assert_set_rp(a, rp)); err != nil {
		return nil, err
	}
	if err := ck(C.qs_assert_hash(a, ch, C.size_t(len(hash)))); err != nil {
		return nil, err
	}
	if err := ck(C.fido_assert_set_extensions(a, C.int(C.FIDO_EXT_HMAC_SECRET))); err != nil {
		return nil, err
	}
	if err := ck(C.qs_assert_salt(a, sl, C.size_t(len(salt)))); err != nil {
		return nil, err
	}
	if len(cred.CredentialID) > 0 {
		if err := ck(C.qs_assert_cred(a, cid, C.size_t(len(cred.CredentialID)))); err != nil {
			return nil, err
		}
	} else if err := ck(C.fido_assert_empty_allow_list(a)); err != nil {
		return nil, err
	}
	if err := ck(C.fido_assert_set_up(a, C.FIDO_OPT_TRUE)); err != nil {
		return nil, err
	}
	if cred.UV {
		if err := ck(C.fido_assert_set_uv(a, C.FIDO_OPT_TRUE)); err != nil {
			return nil, err
		}
	} else {
		if err := ck(C.fido_assert_set_uv(a, C.FIDO_OPT_FALSE)); err != nil {
			return nil, err
		}
	}
	if rc := C.fido_dev_get_assert(dev, a, pin); rc != C.FIDO_OK {
		return nil, fidoErr(rc)
	}
	if C.fido_assert_count(a) < 1 {
		return nil, fmt.Errorf("%w: no assertion returned", ErrAuth)
	}
	h := C.qs_assert_hmac(a)
	if h == nil {
		return nil, ErrExtension
	}
	defer C.qs_free(h)
	sec, err := hex.DecodeString(C.GoString(h))
	if err != nil {
		return nil, fmt.Errorf("%w: bad hex", ErrSecret)
	}
	return sec, nil
}
