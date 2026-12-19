//go:build !lite

package pw

// Default is what new password hashes use in this build: Argon2id, 1 GiB.
var Default = Full
