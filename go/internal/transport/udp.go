package transport

// sealed UDP: every datagram is exactly DatagramSize bytes.
//
//	session id [8] ‖ counter u64 [8] ‖ ChaCha20-Poly1305(
//	    key = per-direction session key, nonce = 0⁴ ‖ counter,
//	    aad = id ‖ counter,
//	    pt  = type u8 ‖ len u16 ‖ payload ‖ zero pad )
//
// chaff is a real sealed datagram with type 0: same size, same key, same
// counter sequence. on the wire it cannot be told apart from a heartbeat or
// telemetry. the receiver drops it after authenticating it (so chaff can't be
// forged to inflate stats either). replays are refused by a 1024-wide sliding
// window, and only AFTER the tag verifies.
//
// the session id is visible (it's how the server finds the key). it is random
// per connection, so it links packets within one session, never across them.

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	DatagramSize = 512
	headerSize   = 8 + 8
	innerSize    = DatagramSize - headerSize - chacha20poly1305.Overhead
	MaxPayload   = innerSize - 3
	windowBits   = 1024
)

type PacketType uint8

const (
	PChaff PacketType = iota
	PHeartbeat
	PHeartbeatAck
	PTelemetry
)

var (
	ErrSession = errors.New("udp: unknown session")
	ErrReplay  = errors.New("udp: replayed or too old")
	ErrAuth    = errors.New("udp: authentication failed")
	ErrSize    = errors.New("udp: wrong datagram size")
)

type Channel struct {
	ID   [8]byte
	send cipher.AEAD
	recv cipher.AEAD
	ctr  atomic.Uint64

	mu     sync.Mutex
	top    uint64 // highest counter accepted (0 = none yet; counters start at 1)
	window [windowBits / 64]uint64
}

func NewChannel(id [8]byte, sendKey, recvKey [32]byte) (*Channel, error) {
	s, err := chacha20poly1305.New(sendKey[:])
	if err != nil {
		return nil, err
	}
	r, err := chacha20poly1305.New(recvKey[:])
	if err != nil {
		return nil, err
	}
	return &Channel{ID: id, send: s, recv: r}, nil
}

func nonce(ctr uint64) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(n[4:], ctr)
	return n
}

// Seal builds one datagram. Chaff() is Seal(PChaff, nil).
func (c *Channel) Seal(t PacketType, payload []byte) ([]byte, error) {
	if len(payload) > MaxPayload {
		return nil, ErrSize
	}
	ctr := c.ctr.Add(1)
	if ctr == 0 {
		return nil, errors.New("udp: counter exhausted; reconnect")
	}
	out := make([]byte, headerSize, DatagramSize)
	copy(out, c.ID[:])
	binary.BigEndian.PutUint64(out[8:], ctr)
	pt := make([]byte, innerSize)
	pt[0] = byte(t)
	binary.BigEndian.PutUint16(pt[1:], uint16(len(payload)))
	copy(pt[3:], payload)
	return c.send.Seal(out, nonce(ctr), pt, out[:headerSize]), nil
}

func (c *Channel) Chaff() ([]byte, error) { return c.Seal(PChaff, nil) }

// Peek: the session id of a datagram, for demultiplexing before Open.
func Peek(dg []byte) (id [8]byte, ok bool) {
	if len(dg) != DatagramSize {
		return id, false
	}
	copy(id[:], dg)
	return id, true
}

// Open authenticates, decrypts and replay-checks one datagram.
func (c *Channel) Open(dg []byte) (PacketType, []byte, error) {
	if len(dg) != DatagramSize {
		return 0, nil, ErrSize
	}
	if [8]byte(dg[:8]) != c.ID {
		return 0, nil, ErrSession
	}
	ctr := binary.BigEndian.Uint64(dg[8:16])
	if ctr == 0 || !c.fresh(ctr) {
		return 0, nil, ErrReplay
	}
	pt, err := c.recv.Open(nil, nonce(ctr), dg[headerSize:], dg[:headerSize])
	if err != nil {
		return 0, nil, ErrAuth
	}
	if !c.accept(ctr) { // re-check under the lock: two goroutines, same packet
		return 0, nil, ErrReplay
	}
	n := int(binary.BigEndian.Uint16(pt[1:]))
	if n > MaxPayload {
		return 0, nil, ErrAuth
	}
	return PacketType(pt[0]), pt[3 : 3+n], nil
}

func (c *Channel) fresh(ctr uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.check(ctr)
}

func (c *Channel) check(ctr uint64) bool {
	if ctr > c.top {
		return true
	}
	if c.top-ctr >= windowBits {
		return false
	}
	i := ctr % windowBits
	return c.window[i/64]&(1<<(i%64)) == 0
}

func (c *Channel) accept(ctr uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.check(ctr) {
		return false
	}
	if ctr > c.top {
		// clear the slots we slide past
		if ctr-c.top >= windowBits {
			c.window = [windowBits / 64]uint64{}
		} else {
			for x := c.top + 1; x < ctr; x++ {
				i := x % windowBits
				c.window[i/64] &^= 1 << (i % 64)
			}
		}
		c.top = ctr
	}
	i := ctr % windowBits
	c.window[i/64] |= 1 << (i % 64)
	return true
}
