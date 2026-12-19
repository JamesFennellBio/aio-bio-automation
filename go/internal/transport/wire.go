package transport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// frame = u32 length ‖ u8 type ‖ payload. length counts type+payload.
const MaxFrame = 4 << 20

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
)

var ErrFrame = errors.New("transport: bad frame")

func WriteFrame(w io.Writer, t MsgType, payload []byte) error {
	if len(payload)+1 > MaxFrame {
		return ErrFrame
	}
	hdr := binary.BigEndian.AppendUint32(nil, uint32(len(payload)+1))
	hdr = append(hdr, byte(t))
	if _, err := w.Write(append(hdr, payload...)); err != nil {
		return err
	}
	return nil
}

func ReadFrame(r io.Reader) (MsgType, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	if n < 1 || n > MaxFrame {
		return 0, nil, fmt.Errorf("%w: length %d", ErrFrame, n)
	}
	b := make([]byte, n-1)
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, nil, err
	}
	return MsgType(hdr[4]), b, nil
}

// ── tiny binary encoder: u16-length-prefixed fields, no reflection ──────────

type Enc struct{ B []byte }

func (e *Enc) U8(v uint8)   { e.B = append(e.B, v) }
func (e *Enc) U16(v uint16) { e.B = binary.BigEndian.AppendUint16(e.B, v) }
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
