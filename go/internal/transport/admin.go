package transport

// Admin over the existing node control channel. only a node enrolled in the
// server AND named by Config.Admin may issue these; every request is signed by
// that node's identity key and bound to the session id + a fresh nonce, and the
// server's response is signed by the pinned server identity and bound to the
// same session id + nonce. a non-admin or unauthenticated node cannot revoke.

import (
	"fmt"
)

const (
	PurposeAdmin     = "qslims v1 admin request"
	PurposeAdminResp = "qslims v1 admin response"

	AdminNodes  = "nodes"
	AdminRevoke = "revoke"
	AdminReload = "reload"
)

// AdminReloadResult is the JSON body of an "reload" admin response.
type AdminReloadResult struct {
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
}

func AdminReqMsg(sid [8]byte, nonce uint64, op, arg string) []byte {
	var e Enc
	e.Bytes(sid[:])
	e.U64(nonce)
	e.Str(op)
	e.Str(arg)
	return e.B
}

func EncodeAdminReq(sid [8]byte, nonce uint64, op, arg string, sg []byte) []byte {
	var e Enc
	e.Bytes(sid[:])
	e.U64(nonce)
	e.Str(op)
	e.Str(arg)
	e.Bytes(sg)
	return e.B
}

func DecodeAdminReq(b []byte) (sid [8]byte, nonce uint64, op, arg string, sg []byte, err error) {
	d := Dec{B: b}
	s := d.Bytes()
	nonce, op, arg, sg = d.U64(), d.Str(), d.Str(), d.Bytes()
	if err := d.Done(); err != nil {
		return sid, 0, "", "", nil, err
	}
	if len(s) != 8 || len(op) == 0 || len(op) > 64 || len(arg) > 1024 || len(sg) == 0 {
		return sid, 0, "", "", nil, fmt.Errorf("%w: admin request", ErrFrame)
	}
	copy(sid[:], s)
	return sid, nonce, op, arg, sg, nil
}

func AdminRespMsg(sid [8]byte, nonce uint64, ok bool, errMsg string, body []byte) []byte {
	var e Enc
	e.Bytes(sid[:])
	e.U64(nonce)
	var flag uint8
	if ok {
		flag = 1
	}
	e.U8(flag)
	e.Str(errMsg)
	e.Bytes(body)
	return e.B
}

func EncodeAdminResp(sid [8]byte, nonce uint64, ok bool, errMsg string, body, sg []byte) []byte {
	var e Enc
	e.Bytes(sid[:])
	e.U64(nonce)
	var flag uint8
	if ok {
		flag = 1
	}
	e.U8(flag)
	e.Str(errMsg)
	e.Bytes(body)
	e.Bytes(sg)
	return e.B
}

func DecodeAdminResp(b []byte) (sid [8]byte, nonce uint64, ok bool, errMsg string, body, sg []byte, err error) {
	d := Dec{B: b}
	s := d.Bytes()
	nonce, flag, errMsg, body, sg := d.U64(), d.U8(), d.Str(), d.Bytes(), d.Bytes()
	if err := d.Done(); err != nil {
		return sid, 0, false, "", nil, nil, err
	}
	if len(s) != 8 || flag > 1 || len(sg) == 0 || len(errMsg) > 1024 {
		return sid, 0, false, "", nil, nil, fmt.Errorf("%w: admin response", ErrFrame)
	}
	copy(sid[:], s)
	return sid, nonce, flag == 1, errMsg, body, sg, nil
}
