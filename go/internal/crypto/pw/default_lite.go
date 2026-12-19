//go:build lite

package pw

// Default is what new password hashes use in this build: scrypt, 128 MiB.
var Default = Lite
