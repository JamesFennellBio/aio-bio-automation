// qslims-server: the lab's server, with its own PQ reverse proxy in front.
//
//	qslims-server init   -dir D -lab "Fennell Lab" -host lab.local,10.0.0.5 [-pq]
//	qslims-server enroll -dir D NAME -key HEX            (node made its own key: preferred)
//	qslims-server enroll -dir D NAME -keyout node.key    (server makes it: dev / bench only)
//	qslims-server bundle -dir D NAME -addr lab.local:7443 [-o NAME.join.json]
//	qslims-server revoke -dir D NAME
//	qslims-server nodes  -dir D
//	qslims-server sci add -dir D NAME (-key HEX | -keyout FILE) | list | rm
//	qslims-server rules  -dir D
//	qslims-server ping   -bundle NAME.join.json -key node.key [-for 5s] [-admin OP -arg X]
//	                     (join as that node, report; admin OP = nodes|revoke|reload)
//	qslims-server run    -dir D [-listen :7443] [-udp :7444] [-upstream URL]
//	                     [-hb 1s] [-timeout 10s] [-chaff 30] [-require-pq] [-admin NODE]
//	                     [-broadcast=true]  (public /qslims/checkpoint + /qslims/cipher/<seq>)
//
// every server event (joins, refusals, faults, enrolments) goes into the
// server's own ledger, sealed to the eon's PK_EON (DIR/eon/eon-N.public.json,
// from the Altar). no manifest → it refuses to run, unless -insecure-dev-eon.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"qslims/internal/crypto/hybrid"
	"qslims/internal/crypto/sig"
	"qslims/internal/eon"
	"qslims/internal/feed"
	"qslims/internal/ledger"
	"qslims/internal/link"
	"qslims/internal/pki"
	"qslims/internal/proxy"
	"qslims/internal/ring"
	"qslims/internal/rules"
	"qslims/internal/server"
	"qslims/internal/transport"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "init":
		err = cmdInit(args)
	case "enroll":
		err = cmdEnroll(args)
	case "bundle":
		err = cmdBundle(args)
	case "revoke":
		err = cmdRevoke(args)
	case "nodes":
		err = cmdNodes(args)
	case "sci":
		err = cmdSci(args)
	case "rules":
		err = cmdRules(args)
	case "run":
		err = cmdRun(args)
	case "ping":
		err = cmdPing(args)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "qslims-server:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: qslims-server init|enroll|bundle|revoke|nodes|sci|rules|run|ping …  (-h on any)")
	os.Exit(2)
}

// flags may come before or after the one positional NAME.
func parse(fs *flag.FlagSet, args []string) (string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return "", err
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(pos) > 1 {
		return "", fmt.Errorf("unexpected arguments: %v", pos[1:])
	}
	if len(pos) == 1 {
		return pos[0], nil
	}
	return "", nil
}

func open(dir string, c server.Config) (*server.Server, error) {
	if dir == "" {
		return nil, errors.New("-dir is required")
	}
	c.Dir = dir
	return server.Open(c)
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", "", "server directory (created)")
	lab := fs.String("lab", "Q-SLIMS Lab", "lab / organisation name")
	hosts := fs.String("host", "localhost,127.0.0.1", "comma-separated names/IPs nodes will dial")
	pq := fs.Bool("pq", false, "ML-DSA-65 for the CA, TLS cert and server identity (Ed25519 otherwise)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	if err := server.Init(*dir, *lab, strings.Split(*hosts, ","), *pq); err != nil {
		return err
	}
	ca, _ := pki.CAPEM(filepath.Join(*dir, "pki"))
	_, fp, _ := pki.Pool(ca)
	fmt.Printf("server initialised in %s\n  CA sha256  %s\n  identity   %s\n", *dir, fp, map[bool]string{true: "Ed25519 + ML-DSA-65", false: "Ed25519"}[*pq])
	fmt.Println("  keep pki/ca.key OFFLINE once your nodes are enrolled.")
	fmt.Println("  copy the Altar's eon-N.public.json into", filepath.Join(*dir, "eon")+"/", "before `run`.")
	return os.MkdirAll(filepath.Join(*dir, "eon"), 0o755)
}

func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	dir := fs.String("dir", "", "server directory")
	key := fs.String("key", "", "the node's identity public key, hex (from the node)")
	keyout := fs.String("keyout", "", "generate the node's key HERE instead (dev/bench: the seed is secret)")
	pq := fs.Bool("pq", true, "with -keyout: give the node an ML-DSA-65 key too")
	replace := fs.Bool("replace", false, "re-key an already enrolled node")
	name, err := parse(fs, args)
	if err != nil {
		return err
	}
	if name == "" || (*key == "") == (*keyout == "") {
		return errors.New("enroll NAME with exactly one of -key HEX or -keyout FILE")
	}
	var pub sig.PublicKey
	if *key != "" {
		b, err := hex.DecodeString(*key)
		if err != nil {
			return err
		}
		if pub, err = sig.ParsePublicKey(b); err != nil {
			return err
		}
	} else {
		seed := make([]byte, sig.SeedSize)
		rand.Read(seed)
		s, err := sig.FromSeed(seed, *pq)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(*keyout, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = f.Write(append([]byte{map[bool]byte{true: 1}[*pq]}, seed...))
		clear(seed)
		if err := errors.Join(err, f.Close()); err != nil {
			return err
		}
		pub = s.Public()
		fmt.Printf("node key written to %s (0600). move it to the node, then delete it here.\n", *keyout)
	}
	s, err := open(*dir, server.Config{})
	if err != nil {
		return err
	}
	if err := s.Enroll(name, pub, *replace); err != nil {
		return err
	}
	fmt.Printf("enrolled %s · key sha256 %s\n", name, pki.Fingerprint(pub.Bytes())[:32])
	return nil
}

func cmdBundle(args []string) error {
	fs := flag.NewFlagSet("bundle", flag.ExitOnError)
	dir := fs.String("dir", "", "server directory")
	addr := fs.String("addr", "", "host:port nodes dial (the proxy)")
	sname := fs.String("name", "", "TLS server name (default: host part of -addr)")
	udp := fs.String("udp-host", "", "UDP host (default: host part of -addr)")
	lab := fs.String("lab", "Q-SLIMS Lab", "lab name shown on the node")
	out := fs.String("o", "", "output file (default NAME.join.json)")
	name, err := parse(fs, args)
	if err != nil {
		return err
	}
	if name == "" || *addr == "" {
		return errors.New("bundle NAME -addr host:port")
	}
	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		return err
	}
	if *sname == "" {
		*sname = host
	}
	if *udp == "" {
		*udp = host
	}
	if *out == "" {
		*out = name + ".join.json"
	}
	s, err := open(*dir, server.Config{})
	if err != nil {
		return err
	}
	b, err := s.Bundle(*lab, name, *addr, *sname, *udp)
	if err != nil {
		return err
	}
	if err := b.Save(*out); err != nil {
		return err
	}
	fmt.Printf("join bundle → %s (no secrets in it; CA sha256 %s)\n", *out, b.CAFP)
	return nil
}

func cmdRevoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	dir := fs.String("dir", "", "server directory")
	name, err := parse(fs, args)
	if err != nil {
		return err
	}
	s, err := open(*dir, server.Config{})
	if err != nil {
		return err
	}
	return s.Revoke(name)
}

func cmdSci(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: qslims-server sci add NAME -dir D (-key HEX | -keyout FILE) | list -dir D | rm -dir D NAME")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "add":
		fs := flag.NewFlagSet("sci add", flag.ExitOnError)
		dir := fs.String("dir", "", "server directory")
		key := fs.String("key", "", "the scientist's PK_SCI public key, hex")
		keyout := fs.String("keyout", "", "generate the scientist's key seed HERE instead (dev/bench: the seed is secret)")
		replace := fs.Bool("replace", false, "replace an already registered scientist")
		name, err := parse(fs, rest)
		if err != nil {
			return err
		}
		if *dir == "" || name == "" || (*key == "") == (*keyout == "") {
			return errors.New("sci add -dir D NAME with exactly one of -key HEX or -keyout FILE")
		}
		var pub *hybrid.PublicKey
		if *key != "" {
			b, err := hex.DecodeString(*key)
			if err != nil {
				return err
			}
			if pub, err = hybrid.ParsePublicKey(b); err != nil {
				return err
			}
		} else {
			seed, err := server.NewScientistSeed()
			if err != nil {
				return err
			}
			f, err := os.OpenFile(*keyout, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				clear(seed)
				return err
			}
			if _, err := f.Write(seed); err != nil {
				f.Close()
				clear(seed)
				return err
			}
			if err := f.Close(); err != nil {
				clear(seed)
				return err
			}
			sk, err := hybrid.FromSeed(seed)
			clear(seed)
			if err != nil {
				return err
			}
			pub = sk.Public()
			fmt.Printf("scientist key seed written to %s (0600). keep it safe; the public key is on the server.\n", *keyout)
		}
		s, err := server.AddScientist(*dir, name, pub, *replace)
		if err != nil {
			return err
		}
		fmt.Printf("scientist %s registered · key_id %s\n  PK_SCI %s\n", s.Name, s.KeyID, s.Key)
		return nil
	case "list":
		fs := flag.NewFlagSet("sci list", flag.ExitOnError)
		dir := fs.String("dir", "", "server directory")
		if _, err := parse(fs, rest); err != nil {
			return err
		}
		list, err := server.Scientists(*dir)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "SCIENTIST\tKEY_ID\tADDED")
		for _, x := range list {
			fmt.Fprintf(tw, "%s\t%s\t%s\n", x.Name, x.KeyID, x.Added)
		}
		return tw.Flush()
	case "rm":
		fs := flag.NewFlagSet("sci rm", flag.ExitOnError)
		dir := fs.String("dir", "", "server directory")
		name, err := parse(fs, rest)
		if err != nil {
			return err
		}
		if *dir == "" || name == "" {
			return errors.New("sci rm -dir D NAME")
		}
		return server.RemoveScientist(*dir, name)
	default:
		return fmt.Errorf("unknown sci subcommand %q", sub)
	}
}

func cmdNodes(args []string) error {
	fs := flag.NewFlagSet("nodes", flag.ExitOnError)
	dir := fs.String("dir", "", "server directory")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	s, err := open(*dir, server.Config{})
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NODE\tSTATE")
	for _, n := range s.Status() {
		fmt.Fprintf(tw, "%s\t%s\n", n.Name, n.State)
	}
	return tw.Flush()
}

func serverLedger(dir string, insecure bool) (*ledger.Ledger, string, uint32, error) {
	m, mp, err := eon.Newest(filepath.Join(dir, "eon"))
	if err != nil {
		return nil, "", 0, err
	}
	var pk *hybrid.PublicKey
	var desc string
	var eonNum uint32
	switch {
	case m != nil:
		if pk, err = m.PK(); err != nil {
			return nil, "", 0, err
		}
		eonNum = m.Eon
		desc = fmt.Sprintf("sealed to EON %d %q (%s)", m.Eon, m.Name, filepath.Base(mp))
	case insecure:
		p := filepath.Join(dir, "DEV-ONLY-INSECURE-server-eon.seed")
		seed, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			seed = make([]byte, hybrid.SeedSize)
			rand.Read(seed)
			err = os.WriteFile(p, seed, 0o600)
		}
		if err != nil {
			return nil, "", 0, err
		}
		sk, err := hybrid.FromSeed(seed)
		if err != nil {
			return nil, "", 0, err
		}
		pk = sk.Public()
		desc = "sealed to a DEV-ONLY eon key stored next to it (NOT SECURE)"
	default:
		return nil, "", 0, fmt.Errorf("no eon manifest in %s: run the Eon Ceremony on the Altar and copy eon-N.public.json there (or -insecure-dev-eon for a bench test)", filepath.Join(dir, "eon"))
	}
	recipients := []*hybrid.PublicKey{pk}
	sci, err := server.ScientistKeys(dir)
	if err != nil {
		return nil, "", 0, err
	}
	recipients = append(recipients, sci...)
	if len(sci) > 0 {
		desc += fmt.Sprintf(" + %d PK_SCI", len(sci))
	}
	l, err := ledger.Open(filepath.Join(dir, "ledger"), recipients...)
	if err != nil {
		return nil, "", 0, err
	}
	if r := l.Recovered(); r != "" {
		desc += " · " + r
	}
	return l, desc, eonNum, nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	dir := fs.String("dir", "", "server directory")
	listen := fs.String("listen", ":7443", "proxy TCP address (TLS 1.3, X25519MLKEM768 only)")
	udpAddr := fs.String("udp", ":7444", "sealed UDP address (heartbeats, chaff)")
	upstream := fs.String("upstream", "", "optional HTTP upstream behind the proxy (http/1.1 ALPN)")
	hb := fs.Duration("hb", time.Second, "heartbeat interval nodes are told to use")
	timeout := fs.Duration("timeout", 10*time.Second, "silence before a node is marked FAULT")
	chaff := fs.Uint("chaff", 30, "share of all datagrams that are chaff, percent (0–90)")
	quorum := fs.Int("quorum", 0, "opnode co-signatures a canonical-MMR checkpoint needs (0 = all online nodes)")
	reqPQ := fs.Bool("require-pq", false, "refuse nodes whose signatures lack ML-DSA-65")
	admin := fs.String("admin", "", "enrolled node NAME allowed signed admin ops over the control channel")
	broadcast := fs.Bool("broadcast", true, "serve public read-only cipher broadcast (/qslims/checkpoint, /qslims/cipher/<seq>) on the HTTP side")
	insecure := fs.Bool("insecure-dev-eon", false, "no eon manifest: seal the server ledger to a dev key (bench only)")
	ringCap := fs.Int64("ring-cap", ring.DefaultCapacity, "blind PK_EON log ring capacity in bytes (0 disables)")
	ringSeg := fs.Int64("ring-seg", ring.DefaultSegmentSize, "ring segment size in bytes")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *chaff > 90 {
		return errors.New("-chaff must be 0–90")
	}
	if *quorum < 0 {
		return errors.New("-quorum must be >= 0 (0 = all online nodes)")
	}
	led, ldesc, eonNum, err := serverLedger(*dir, *insecure)
	if err != nil {
		return err
	}
	defer led.Close()
	var rg *ring.Ring
	if *ringCap > 0 {
		rg, err = ring.Open(filepath.Join(*dir, "ring"), ring.Options{Capacity: *ringCap, SegmentSize: *ringSeg})
		if err != nil {
			return fmt.Errorf("ring: %w", err)
		}
		defer rg.Close()
		st := rg.Stats()
		from := uint64(0)
		if st.HasRecords {
			from = st.Newest + 1
		}
		if from > led.Len() {
			return fmt.Errorf("server ring is ahead of the ledger (%d > %d)", from, led.Len())
		}
		if from < led.Len() {
			if _, err := ring.MirrorLedger(rg, led, from); err != nil {
				return fmt.Errorf("ring mirror: %w", err)
			}
		}
	}
	pc, err := net.ListenPacket("udp", *udpAddr)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	logf := func(f string, a ...any) {
		fmt.Printf("%s  %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(f, a...))
	}
	event := func(kind, text string) {
		r, err := led.Append(ledger.Entry{Origin: "server", Actor: "system", Kind: kind, Body: []byte(text)})
		if err != nil {
			logf("LEDGER WRITE FAILED: %v (%s %s)", err, kind, text)
			return
		}
		if rg != nil {
			if env, cerr := led.Cipher(r.Seq); cerr == nil {
				if _, aerr := rg.Append(env); aerr != nil {
					logf("RING WRITE FAILED: %v", aerr)
				}
			} else {
				logf("RING READ FAILED: %v", cerr)
			}
		}
		logf("⛰#%-6d %-12s %s", r.Seq, kind, text)
	}
	s, err := open(*dir, server.Config{UDPPort: uint16(pc.LocalAddr().(*net.UDPAddr).Port),
		Heartbeat: *hb, Timeout: *timeout, ChaffPct: uint8(*chaff), Quorum: *quorum, RequirePQ: *reqPQ,
		Eon: eonNum, Admin: *admin, Event: event, Log: logf})
	if err != nil {
		return err
	}
	cert, err := pki.ServerCert(filepath.Join(*dir, "pki"))
	if err != nil {
		return err
	}
	var up *url.URL
	if *upstream != "" {
		if up, err = url.Parse(*upstream); err != nil {
			return err
		}
	}
	var bc http.Handler
	if *broadcast {
		bc = feed.New(s, led)
	}
	px := proxy.New(proxy.Config{TLS: transport.ServerTLS(cert), Node: s.HandleNode, Upstream: up, Broadcast: bc, Log: logf})

	fmt.Println("╔═╡ Q-SLIMS SERVER ╞══════════════════════════════════════════════")
	fmt.Printf("║ proxy   %s · TLS 1.3 only · X25519MLKEM768 only · cert %s\n", ln.Addr(), cert.Leaf.PublicKeyAlgorithm)
	fmt.Printf("║ udp     %s · %d-byte sealed datagrams · chaff %d%% · hb %s · FAULT after %s\n",
		pc.LocalAddr(), transport.DatagramSize, *chaff, *hb, *timeout)
	fmt.Printf("║ ledger  %d entries · %s\n", led.Len(), ldesc)
	fmt.Printf("║ eon#    %d · admin node %q\n", eonNum, *admin)
	cp := s.Checkpoint()
	qstr := fmt.Sprintf("%d", *quorum)
	if *quorum == 0 {
		qstr = "all online nodes"
	}
	fmt.Printf("║ canon   server-sequenced MMR · %d leaves · root %s · quorum %s\n", cp.Leaves, cp.Root[:16]+"…", qstr)
	if *broadcast {
		fmt.Printf("║ public  /qslims/checkpoint · /qslims/cipher/<seq> · %d server entries · CORS *\n", led.Len())
	}
	if *upstream != "" {
		fmt.Printf("║ http    → %s\n", *upstream)
	}
	fmt.Println("╚═════════════════════════════════════════════════════════════════")
	event("server.start", fmt.Sprintf("listening %s / udp %s · chaff %d%% · require-pq %v", ln.Addr(), pc.LocalAddr(), *chaff, *reqPQ))

	go s.ServeUDP(pc)
	go s.Monitor()
	errc := make(chan error, 1)
	go func() { errc <- px.Serve(ln) }()
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
wait:
	for {
		select {
		case sg := <-sigc:
			if sg != syscall.SIGHUP {
				break wait
			}
			a, r, rerr := s.Reload()
			if rerr != nil {
				logf("reload: %v", rerr)
			} else {
				event("server.reload", fmt.Sprintf("nodes.json reloaded · added %v · removed/re-keyed %v", a, r))
			}
		case err = <-errc:
			break wait
		}
	}
	s.Close()
	px.Close()
	event("server.stop", "shut down")
	return err
}

func cmdRules(args []string) error {
	fs := flag.NewFlagSet("rules", flag.ExitOnError)
	dir := fs.String("dir", "", "server directory")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	s, err := open(*dir, server.Config{})
	if err != nil {
		return err
	}
	defer s.Close()
	raw, h, from, at := s.RuleTable()
	if len(raw) == 0 {
		fmt.Println("no rule table pushed to this server yet.")
		return nil
	}
	t, err := rules.Decode(raw)
	if err != nil {
		return err
	}
	fmt.Printf("rule table · sha256 %s · %d rules · %d B · from %s · %s\n", h, len(t.Rules), len(raw), from, at.Local().Format("15:04:05"))
	for _, r := range t.Rules {
		fmt.Printf("  0x%02x  %s\n", r.Op, r.Switch())
	}
	return nil
}

func cmdPing(args []string) error {
	fs := flag.NewFlagSet("ping", flag.ExitOnError)
	bp := fs.String("bundle", "", "join bundle")
	kp := fs.String("key", "", "the node's key file (from enroll -keyout)")
	dur := fs.Duration("for", 5*time.Second, "how long to stay connected")
	adminOp := fs.String("admin", "", "issue signed admin op over the control channel: nodes|revoke|reload")
	adminArg := fs.String("arg", "", "argument for -admin (node name for revoke)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	b, err := transport.LoadBundle(*bp)
	if err != nil {
		return err
	}
	me, err := link.LoadKey(*kp)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *dur)
	defer cancel()
	t0 := time.Now()
	l, err := link.Dial(ctx, b, me)
	if err != nil {
		return err
	}
	fmt.Printf("joined %s as %s in %s\n  %v · server identity ML-DSA %v\n  eon# %d · epoch# %d\n  udp: hb %s · chaff %d%% · FAULT after %s\n",
		b.Server, b.Node, time.Since(t0).Round(time.Millisecond), l.TLS, l.PQSig, l.Eon, l.Epoch, l.Params.Heartbeat, l.Params.ChaffPct, l.Params.Timeout)
	l.Run(ctx)
	rtt, _ := l.RTT()
	fmt.Printf("  sent %d heartbeats + %d chaff · got %d acks + %d chaff · %d bad · rtt %s\n",
		l.Sent.Load(), l.Chaff.Load(), l.Acks.Load(), l.ChaffIn.Load(), l.Bad.Load(), rtt)
	st, err := l.Status()
	if err == nil {
		for _, n := range st {
			fmt.Printf("  %-12s %-8s %s\n", n.Name, n.State, n.Why)
		}
	}
	if cp, err := l.Checkpoint(); err == nil {
		fmt.Printf("  canonical MMR %d leaves root %s co-signed %d/%d (agreed %v)\n",
			cp.Leaves, cp.Root, len(cp.Cosigners), cp.Quorum, cp.Agreed)
	}
	if *adminOp != "" {
		body, err := l.Admin(*adminOp, *adminArg)
		if err != nil {
			return err
		}
		fmt.Printf("  admin %s: %s\n", *adminOp, body)
	}
	return l.Close()
}
