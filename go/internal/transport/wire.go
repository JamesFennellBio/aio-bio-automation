package transport

// wire packet (big-endian), every control-channel frame:
//
//	sendertype u8 ‖ msgtype u8 ‖ msglen u32 ‖ msg[msglen] ‖ checksum[32] ‖ epoch# u64 ‖ eon# u32
//
// the checksum is BLAKE3-256 over the domain-separated encoding of
// sendertype ‖ msgtype ‖ msglen ‖ msg ‖ epoch ‖ eon. (the TLS 1.3 +
// ML-KEM/X25519 channel already gives confidentiality + AEAD; the trailing
// checksum catches corruption/truncation and the fields carry routing/era
// context before a session exists.)
//
// epoch#: wire/protocol epoch the sender is speaking (WireEpoch = 1).
// eon#:   the Eon the sender is operating under (0 = none published/unknown).

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"qslims/internal/crypto/qhash"
)

const (
	maxMsg      = 4 << 20 // 4 MiB
	wireCtx     = "qslims v1 wire packet"
	checksumLen = 32
)

type SenderType uint8

const (
	SenderSystem SenderType = iota // unset / legacy wrapper
	SenderNode                     // opnode
	SenderServer                   // lab server
	SenderAltar                    // airgapped Altar
)

const (
	WireEpoch uint64 = 1
	WireEon   uint32 = 0
)

// Packet is one control-channel frame.
type Packet struct {
	Sender SenderType
	Type   MsgType
	Body   []byte
	Epoch  uint64
	Eon    uint32
}

// MsgType values. "msgtype" in the wire layout.
type MsgType uint8

const (
	MClientHello MsgType = iota + 1
	MServerHello
	MClientAuth
	MWelcome
	MRootReport
	MStatusReq
	MStatus
	MError
	MBye
	MLeafSubmit // opnode → server: sign + submit local ledger leaf pairs
	MCkptReq    // opnode → server: fetch the current server-signed MMR checkpoint
	MCoSign     // opnode → server: co-sign a checkpoint (leaves, root)
	MRulePush   // opnode → server: scientist pushes a signed QRUL rule table
	MRuleReq    // opnode → server: fetch the current QRUL rule table (empty if none)
	MAdminReq   // admin node → server: signed admin op (nodes / revoke / reload)
	MAdmin      // server → admin node: signed admin response
)

var (
	ErrFrame    = errors.New("transport: bad frame")
	ErrChecksum = errors.New("transport: wire checksum mismatch")
	ErrSender   = errors.New("transport: unexpected sender type")
)

func (p Packet) checksum() qhash.Sum {
	n := len(wireCtx) + 2 + 4 + len(p.Body) + 8 + 4
	b := make([]byte, 0, n)
	b = append(b, wireCtx...)
	b = append(b, byte(p.Sender), byte(p.Type))
	b = binary.BigEndian.AppendUint32(b, uint32(len(p.Body)))
	b = append(b, p.Body...)
	b = binary.BigEndian.AppendUint64(b, p.Epoch)
	b = binary.BigEndian.AppendUint32(b, p.Eon)
	return qhash.Fast(b)
}

// WritePacket writes one framed packet: sendertype‖msgtype‖msglen‖msg‖checksum‖epoch#‖eon#.
func WritePacket(w io.Writer, p Packet) error {
	if len(p.Body) > maxMsg {
		return ErrFrame
	}
	out := make([]byte, 0, 2+4+len(p.Body)+checksumLen+8+4)
	out = append(out, byte(p.Sender), byte(p.Type))
	out = binary.BigEndian.AppendUint32(out, uint32(len(p.Body)))
	out = append(out, p.Body...)
	ck := p.checksum()
	out = append(out, ck[:]...)
	out = binary.BigEndian.AppendUint64(out, p.Epoch)
	out = binary.BigEndian.AppendUint32(out, p.Eon)
	_, err := w.Write(out)
	return err
}

// ReadPacket reads and verifies one wire packet.
func ReadPacket(r io.Reader) (Packet, error) {
	var head [6]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return Packet{}, err
	}
	p := Packet{Sender: SenderType(head[0]), Type: MsgType(head[1])}
	n := binary.BigEndian.Uint32(head[2:])
	if n > maxMsg {
		return p, fmt.Errorf("%w: msg length %d", ErrFrame, n)
	}
	if p.Sender > SenderAltar {
		return p, fmt.Errorf("%w: %d", ErrSender, p.Sender)
	}
	p.Body = make([]byte, n)
	if _, err := io.ReadFull(r, p.Body); err != nil {
		return p, err
	}
	var tail [checksumLen + 8 + 4]byte
	if _, err := io.ReadFull(r, tail[:]); err != nil {
		return p, err
	}
	got := tail[:checksumLen]
	p.Epoch = binary.BigEndian.Uint64(tail[checksumLen:])
	p.Eon = binary.BigEndian.Uint32(tail[checksumLen+8:])
	want := p.checksum()
	if subtle.ConstantTimeCompare(got, want[:]) != 1 {
		return p, ErrChecksum
	}
	return p, nil
}

// WriteFrame: compatibility wrapper with the default envelope metadata.
func WriteFrame(w io.Writer, t MsgType, payload []byte) error {
	return WritePacket(w, Packet{Sender: SenderSystem, Type: t, Body: payload, Epoch: WireEpoch, Eon: WireEon})
}

// ReadFrame: compatibility wrapper returning type + body after verification.
func ReadFrame(r io.Reader) (MsgType, []byte, error) {
	p, err := ReadPacket(r)
	if err != nil {
		return 0, nil, err
	}
	return p.Type, p.Body, nil
}

// ── tiny binary encoder: u16-length-prefixed fields, no reflection ──────────

type Enc struct{ B []byte }

func (e *Enc) U8(v uint8)   { e.B = append(e.B, v) }
func (e *Enc) U16(v uint16) { e.B = binary.BigEndian.AppendUint16(e.B, v) }
func (e *Enc) U32(v uint32) { e.B = binary.BigEndian.AppendUint32(e.B, v) }
func (e *Enc) U64(v uint64) { e.B = binary.BigEndian.AppendUint64(e.B, v) }
func (e *Enc) Bytes(b []byte) {
	e.U16(uint16(len(b)))
	e.B = append(e.B, b...)
}
func (e *Enc) Str(s string) { e.Bytes([]byte(s)) }

type Dec struct {
	B   []byte
	Err error
}

func (d *Dec) need(n int) bool {
	if d.Err != nil || len(d.B) < n {
		d.Err = ErrFrame
		return false
	}
	return true
}
func (d *Dec) U8() uint8 {
	if !d.need(1) {
		return 0
	}
	v := d.B[0]
	d.B = d.B[1:]
	return v
}
func (d *Dec) U16() uint16 {
	if !d.need(2) {
		return 0
	}
	v := binary.BigEndian.Uint16(d.B)
	d.B = d.B[2:]
	return v
}
func (d *Dec) U32() uint32 {
	if !d.need(4) {
		return 0
	}
	v := binary.BigEndian.Uint32(d.B)
	d.B = d.B[4:]
	return v
}
func (d *Dec) U64() uint64 {
	if !d.need(8) {
		return 0
	}
	v := binary.BigEndian.Uint64(d.B)
	d.B = d.B[8:]
	return v
}
func (d *Dec) Bytes() []byte {
	n := int(d.U16())
	if !d.need(n) {
		return nil
	}
	v := append([]byte(nil), d.B[:n]...)
	d.B = d.B[n:]
	return v
}
func (d *Dec) Str() string { return string(d.Bytes()) }

// Done: everything consumed and no error. trailing bytes are an error.
func (d *Dec) Done() error {
	if d.Err == nil && len(d.B) != 0 {
		d.Err = fmt.Errorf("%w: %d trailing bytes", ErrFrame, len(d.B))
	}
	return d.Err
}
