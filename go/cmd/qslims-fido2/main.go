// qslims-fido2: FIDO2 hmac-secret passkey helper CLI for Q-SLIMS vault slots.
//
// Real token access requires building with -tags fido2 and cgo libfido2.
// PIN/UV note: hmac-secret output changes when user verification is performed,
// so use the same -pin/-uv settings for make and derive. Pass PIN via -pin or
// QSLIMS_FIDO2_PIN; tokens with a PIN configured require it.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"qslims/internal/fido2"
)

const usage = `usage: qslims-fido2 <command> [flags]

commands:
  list | probe                 enumerate FIDO2 devices
  make  -out FILE [flags]      make an hmac-secret credential (descriptor JSON)
  derive -cred FILE -salt HEX  derive the 32-byte hmac-secret for a salt

make flags:
  -out FILE     credential descriptor output (default fido2-cred.json)
  -rp-id ID     relying party id (default qslims.local)
  -rp-name NAME relying party name (default Q-SLIMS)
  -user NAME    user name (default qslims)
  -display NAME user display name (default user name)
  -user-id HEX  user id bytes (default random)
  -pin PIN      PIN (or env QSLIMS_FIDO2_PIN)
  -uv           require built-in user verification (otherwise touch only)
  -resident     request a discoverable/resident credential
  -device PATH  device path from list (default first device)

derive flags:
  -cred FILE    credential descriptor from make
  -salt HEX     per-slot 32-byte hmac salt in hex
  -out FILE     write raw 32-byte secret to FILE (0600) instead of hex
  -pin PIN      PIN (or env QSLIMS_FIDO2_PIN); must match make
  -device PATH  device path from list (default first device)
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(errOut, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "list", "probe":
		err = cmdList(out)
	case "make":
		err = cmdMake(args[1:], out)
	case "derive":
		err = cmdDerive(args[1:], out)
	case "help", "-h", "--help":
		fmt.Fprint(out, usage)
		return 0
	default:
		fmt.Fprintf(errOut, "qslims-fido2: unknown command %q\n%s", args[0], usage)
		return 2
	}
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(out, usage)
		return 0
	}
	if err != nil {
		fmt.Fprintf(errOut, "qslims-fido2: %v\n", err)
		if errors.Is(err, fido2.ErrPINRequired) {
			fmt.Fprintln(errOut, "hint: pass -pin PIN (or set QSLIMS_FIDO2_PIN); PIN/UV must match credential creation")
		}
		return 1
	}
	return 0
}

func cmdList(out io.Writer) error {
	devs, err := fido2.ListDevices()
	if err != nil {
		return err
	}
	if len(devs) == 0 {
		fmt.Fprintln(out, "no FIDO2 devices")
		return nil
	}
	for _, d := range devs {
		fmt.Fprintln(out, d)
	}
	return nil
}

func cmdMake(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("make", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var opts fido2.Options
	var outPath, userHex string
	fs.StringVar(&outPath, "out", "fido2-cred.json", "credential descriptor output")
	fs.StringVar(&opts.RPID, "rp-id", "", "relying party id")
	fs.StringVar(&opts.RPName, "rp-name", "", "relying party name")
	fs.StringVar(&opts.UserName, "user", "", "user name")
	fs.StringVar(&opts.UserDisplayName, "display", "", "user display name")
	fs.StringVar(&userHex, "user-id", "", "user id hex")
	fs.StringVar(&opts.PIN, "pin", "", "token PIN (or QSLIMS_FIDO2_PIN)")
	fs.BoolVar(&opts.UV, "uv", false, "require built-in user verification")
	fs.BoolVar(&opts.Resident, "resident", false, "request discoverable credential")
	fs.StringVar(&opts.Device, "device", "", "device path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("make: unexpected arguments: %v", fs.Args())
	}
	if userHex != "" {
		b, err := hex.DecodeString(userHex)
		if err != nil {
			return fmt.Errorf("make: bad -user-id hex: %w", err)
		}
		opts.UserID = b
	}
	if opts.PIN == "" {
		opts.PIN = os.Getenv("QSLIMS_FIDO2_PIN")
	}
	cred, err := fido2.CreateCredential(opts)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(cred, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFile(outPath, b); err != nil {
		return err
	}
	fmt.Fprintf(out, "credential %x\nwrote %s\n", cred.CredentialID, outPath)
	return nil
}

func cmdDerive(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("derive", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var credPath, saltHex, outPath, pin, device string
	fs.StringVar(&credPath, "cred", "", "credential descriptor file")
	fs.StringVar(&saltHex, "salt", "", "32-byte hmac salt hex")
	fs.StringVar(&outPath, "out", "", "write raw secret to file")
	fs.StringVar(&pin, "pin", "", "token PIN (or QSLIMS_FIDO2_PIN)")
	fs.StringVar(&device, "device", "", "device path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("derive: unexpected arguments: %v", fs.Args())
	}
	if credPath == "" || saltHex == "" {
		return errors.New("derive: -cred and -salt are required")
	}
	b, err := os.ReadFile(credPath)
	if err != nil {
		return fmt.Errorf("derive: %w", err)
	}
	cred, err := fido2.ParseCredential(b)
	if err != nil {
		return fmt.Errorf("derive: %w", err)
	}
	salt, err := hex.DecodeString(strings.TrimPrefix(saltHex, "0x"))
	if err != nil {
		return fmt.Errorf("derive: bad -salt hex: %w", err)
	}
	if err := fido2.ValidateSalt(salt); err != nil {
		return err
	}
	if pin == "" {
		pin = os.Getenv("QSLIMS_FIDO2_PIN")
	}
	secret, err := fido2.DeriveSecret(cred, salt, fido2.AssertOptions{PIN: pin, Device: device})
	if err != nil {
		return err
	}
	defer clear(secret)
	if outPath != "" {
		if err := writeFile(outPath, secret); err != nil {
			return err
		}
		fmt.Fprintf(out, "wrote %s (%d bytes)\n", outPath, len(secret))
		return nil
	}
	fmt.Fprintln(out, hex.EncodeToString(secret))
	return nil
}

func writeFile(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
