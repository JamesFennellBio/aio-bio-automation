//go:build !fido2 || !cgo

package fido2

type stubNative struct{}

func nativeImpl() nativeToken { return stubNative{} }

func (stubNative) List() ([]DeviceInfo, error) { return nil, ErrUnsupported }

func (stubNative) Create(Options) (Credential, error) {
	return Credential{}, ErrUnsupported
}

func (stubNative) Derive(Credential, []byte, AssertOptions) ([]byte, error) {
	return nil, ErrUnsupported
}
