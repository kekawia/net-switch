package sniff

import "slices"

const (
	recordHandshake      = 0x16
	handshakeClientHello = 1
	maxRecord            = 1 << 14 // RFC 8446 5.1: a plaintext record carries at most 2^14 bytes
	extServerName        = 0
	nameTypeHost         = 0
)

// tlsRecords gathers the ClientHello from the handshake records that open a
// TLS connection. A ClientHello may span records and TCP segments; the records
// after it (ChangeCipherSpec, early data) are never read.
func tlsRecords(b []byte) (string, Status) {
	var msg []byte
	owned := false
	for {
		if len(b) < 5 {
			if b[0] != recordHandshake || (len(b) >= 2 && b[1] != 3) {
				return "", Unnamed
			}
			return "", More
		}
		if b[0] != recordHandshake || b[1] != 3 {
			return "", Unnamed
		}
		n := int(b[3])<<8 | int(b[4])
		if n == 0 || n > maxRecord {
			return "", Unnamed
		}
		fragment := b[5:]
		partial := len(fragment) < n
		if !partial {
			fragment = fragment[:n]
		}
		switch {
		case msg == nil:
			msg = fragment
		case !owned:
			// The first record's bytes are the caller's: copy before growing.
			msg = append(slices.Clip(msg), fragment...)
			owned = true
		default:
			msg = append(msg, fragment...)
		}
		if name, status := handshake(msg); status != More || partial {
			return name, status
		}
		b = b[5+n:]
		if len(b) == 0 {
			return "", More
		}
	}
}

// handshake reads a ClientHello handshake message once all of it is present.
// QUIC carries the same message in its CRYPTO frames.
func handshake(msg []byte) (string, Status) {
	if len(msg) == 0 {
		return "", More
	}
	if msg[0] != handshakeClientHello {
		return "", Unnamed
	}
	if len(msg) < 4 {
		return "", More
	}
	n := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
	if 4+n > MaxFirstMessage {
		return "", Unnamed
	}
	if len(msg) < 4+n {
		return "", More
	}
	return clientHelloName(msg[4 : 4+n])
}

// clientHelloName returns the host name in a ClientHello's server_name
// extension (RFC 8446 4.1.2, RFC 6066 3).
func clientHelloName(m []byte) (string, Status) {
	c := cursor(m)
	if _, ok := c.take(2 + 32); !ok { // legacy_version, random
		return "", Unnamed
	}
	if _, ok := c.vec8(); !ok { // legacy_session_id
		return "", Unnamed
	}
	if _, ok := c.vec16(); !ok { // cipher_suites
		return "", Unnamed
	}
	if _, ok := c.vec8(); !ok { // legacy_compression_methods
		return "", Unnamed
	}
	extensions, ok := c.vec16()
	if !ok {
		return "", Unnamed
	}
	for len(extensions) > 0 {
		kind, ok1 := extensions.u16()
		data, ok2 := extensions.vec16()
		if !ok1 || !ok2 {
			return "", Unnamed
		}
		if kind != extServerName {
			continue
		}
		list, ok := data.vec16()
		if !ok {
			return "", Unnamed
		}
		for len(list) > 0 {
			kind, ok1 := list.u8()
			name, ok2 := list.vec16()
			if !ok1 || !ok2 {
				return "", Unnamed
			}
			if kind == nameTypeHost {
				if clean, ok := CleanName(string(name)); ok {
					return clean, Named
				}
				return "", Unnamed
			}
		}
		return "", Unnamed
	}
	return "", Unnamed
}

// cursor reads big-endian fields from the front of a byte slice.
type cursor []byte

func (c *cursor) take(n int) (cursor, bool) {
	if len(*c) < n {
		return nil, false
	}
	out := (*c)[:n]
	*c = (*c)[n:]
	return out, true
}

func (c *cursor) u8() (int, bool) {
	b, ok := c.take(1)
	if !ok {
		return 0, false
	}
	return int(b[0]), true
}

func (c *cursor) u16() (int, bool) {
	b, ok := c.take(2)
	if !ok {
		return 0, false
	}
	return int(b[0])<<8 | int(b[1]), true
}

func (c *cursor) vec8() (cursor, bool) {
	n, ok := c.u8()
	if !ok {
		return nil, false
	}
	return c.take(n)
}

func (c *cursor) vec16() (cursor, bool) {
	n, ok := c.u16()
	if !ok {
		return nil, false
	}
	return c.take(n)
}
