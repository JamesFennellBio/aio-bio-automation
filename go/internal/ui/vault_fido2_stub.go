//go:build !fido2 || !cgo

package ui

// stub build: internal/fido2 returns ErrUnsupported until rebuilt with -tags fido2.
const fido2Compiled = false
