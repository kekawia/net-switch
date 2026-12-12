package sniff

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"slices"
)

// The two QUIC versions whose Initial packets this package can open, with the
// values RFC 9001 5.2 and RFC 9369 3.3 give them.
const (
	quicV1 uint32 = 0x00000001
	quicV2 uint32 = 0x6b3343cf
)

var (
	saltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	saltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

// MaxQUICDatagrams bounds how many datagrams a QUIC reader takes before it
// gives up. Chrome's post-quantum ClientHello fills two Initial packets; a
// client that has not finished its ClientHello in eight is not a browser or a
// download client worth waiting for.
const MaxQUICDatagrams = 8

// QUIC gathers the ClientHello from the Initial packets a client sends first
// on a UDP flow. Initial packets are encrypted with keys anyone can derive
// from the packet itself (RFC 9001 5.2), so reading them needs no secret.
// The zero value is ready; a reader serves one flow.
type QUIC struct {
	done      Status
	name      string
	datagrams int
	version   uint32
	dcid      []byte
	aead      cipher.AEAD
	hp        cipher.Block
	iv        []byte
	crypto    []byte // the CRYPTO stream so far, by offset
	filled    []span // ranges of crypto that have arrived, sorted, merged
}

type span struct{ start, end int }

// Add reads one datagram the client sent. The datagram is left as it was.
// Once Add returns Named or Unnamed, later calls return the same answer.
func (q *QUIC) Add(datagram []byte) (string, Status) {
	if q.done != More {
		return q.name, q.done
	}
	q.datagrams++
	if !q.datagram(datagram) {
		return q.finish("", Unnamed)
	}
	if name, status := handshake(q.prefix()); status != More {
		return q.finish(name, status)
	}
	if q.datagrams >= MaxQUICDatagrams {
		return q.finish("", Unnamed)
	}
	return "", More
}

func (q *QUIC) finish(name string, status Status) (string, Status) {
	q.done, q.name = status, name
	q.aead, q.hp, q.crypto, q.filled = nil, nil, nil, nil
	return name, status
}

// prefix returns the CRYPTO stream bytes that arrived without a gap.
func (q *QUIC) prefix() []byte {
	if len(q.filled) == 0 || q.filled[0].start != 0 {
		return nil
	}
	return q.crypto[:q.filled[0].end]
}

// datagram reads the QUIC packets coalesced in one datagram (RFC 9000 12.2)
// and reports whether they could be read.
func (q *QUIC) datagram(d []byte) bool {
	read := false
	for len(d) > 0 {
		if d[0]&0x80 == 0 {
			// A short header packet runs to the end of the datagram and is
			// never part of a client's first flight.
			break
		}
		c := cursor(d)
		first, _ := c.u8()
		v, ok := c.take(4)
		if !ok {
			return false
		}
		version := binary.BigEndian.Uint32(v)
		if version != quicV1 && version != quicV2 {
			return false
		}
		dcid, ok := c.vec8()
		if !ok || len(dcid) > 20 {
			return false
		}
		scid, ok := c.vec8()
		if !ok || len(scid) > 20 {
			return false
		}
		kind := first >> 4 & 3
		initial := (version == quicV1 && kind == 0) || (version == quicV2 && kind == 1)
		if initial {
			if n, ok := varint(&c); !ok || !skip(&c, n) { // token
				return false
			}
		}
		length, ok := varint(&c)
		if !ok || length > uint64(len(c)) {
			return false
		}
		pnOffset := len(d) - len(c)
		end := pnOffset + int(length)
		if initial {
			if !q.initial(version, dcid, d[:end], pnOffset) {
				return false
			}
			read = true
		}
		d = d[end:]
	}
	// A datagram of 0-RTT packets alone is fine once an Initial has given the
	// keys; one before any Initial is not the start of a QUIC connection.
	return read || q.aead != nil
}

// initial opens one Initial packet and takes its CRYPTO frames.
func (q *QUIC) initial(version uint32, dcid, packet []byte, pnOffset int) bool {
	if q.aead == nil {
		if !q.keys(version, dcid) {
			return false
		}
	} else if version != q.version || string(dcid) != string(q.dcid) {
		// Every Initial in a client's first flight carries the connection ID
		// its keys came from (RFC 9001 5.2).
		return false
	}
	// Header protection: the 16 bytes sampled 4 past the packet number's
	// start encrypt to a mask over the low header bits and the packet number
	// (RFC 9001 5.4).
	if len(packet) < pnOffset+4+16 {
		return false
	}
	p := slices.Clone(packet)
	var mask [16]byte
	q.hp.Encrypt(mask[:], p[pnOffset+4:pnOffset+4+16])
	p[0] ^= mask[0] & 0x0f
	pnLen := int(p[0]&3) + 1
	var pn uint64
	for i := range pnLen {
		p[pnOffset+i] ^= mask[1+i]
		pn = pn<<8 | uint64(p[pnOffset+i])
	}
	// No packet has come back from the server, so the truncated number is the
	// whole one (RFC 9000 A.3 with nothing received).
	nonce := slices.Clone(q.iv)
	for i := range 8 {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	header := p[:pnOffset+pnLen]
	payload, err := q.aead.Open(nil, nonce, p[pnOffset+pnLen:], header)
	if err != nil {
		return false
	}
	return q.frames(payload)
}

// frames takes the CRYPTO frames of an Initial packet's payload. Only the
// frames RFC 9000 12.4 allows in Initial packets may appear.
func (q *QUIC) frames(p []byte) bool {
	c := cursor(p)
	for len(c) > 0 {
		kind, _ := c.u8()
		switch kind {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK: largest, delay, range count, first range
			var ranges uint64
			for i := range 4 {
				v, ok := varint(&c)
				if !ok {
					return false
				}
				if i == 2 {
					ranges = v
				}
			}
			if ranges > uint64(len(c)) {
				return false
			}
			more := 2 * ranges // a gap and a length per range
			if kind == 0x03 {
				more += 3 // ECN counts
			}
			for range more {
				if _, ok := varint(&c); !ok {
					return false
				}
			}
		case 0x06: // CRYPTO
			offset, ok1 := varint(&c)
			length, ok2 := varint(&c)
			if !ok1 || !ok2 || length > uint64(len(c)) || offset+length > MaxFirstMessage {
				return false
			}
			data, _ := c.take(int(length))
			q.put(int(offset), data)
		case 0x1c: // CONNECTION_CLOSE
			for range 2 {
				if _, ok := varint(&c); !ok {
					return false
				}
			}
			if n, ok := varint(&c); !ok || !skip(&c, n) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// put copies CRYPTO data to its offset. Chrome sends its ClientHello in many
// small frames, shuffled, with PING and PADDING between them.
func (q *QUIC) put(offset int, data []byte) {
	if len(data) == 0 {
		return
	}
	end := offset + len(data)
	if end > len(q.crypto) {
		q.crypto = append(q.crypto, make([]byte, end-len(q.crypto))...)
	}
	copy(q.crypto[offset:end], data)
	merged := make([]span, 0, len(q.filled)+1)
	s := span{offset, end}
	placed := false
	for _, f := range q.filled {
		switch {
		case f.end < s.start:
			merged = append(merged, f)
		case s.end < f.start:
			if !placed {
				merged = append(merged, s)
				placed = true
			}
			merged = append(merged, f)
		default:
			s.start, s.end = min(s.start, f.start), max(s.end, f.end)
		}
	}
	if !placed {
		merged = append(merged, s)
	}
	q.filled = merged
}

// keys derives the client's Initial keys from the connection ID it chose.
func (q *QUIC) keys(version uint32, dcid []byte) bool {
	key, iv, hp, err := initialSecrets(version, dcid)
	if err != nil {
		return false
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return false
	}
	q.hp, err = aes.NewCipher(hp)
	if err != nil {
		return false
	}
	q.version, q.dcid, q.aead, q.iv = version, slices.Clone(dcid), aead, iv
	return true
}

// initialSecrets returns the client's Initial packet key, IV and header
// protection key (RFC 9001 5.2, RFC 9369 3.3).
func initialSecrets(version uint32, dcid []byte) (key, iv, hp []byte, err error) {
	salt, prefix := saltV1, "quic "
	if version == quicV2 {
		salt, prefix = saltV2, "quicv2 "
	}
	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return nil, nil, nil, err
	}
	client, err := expandLabel(initial, "client in", 32)
	if err != nil {
		return nil, nil, nil, err
	}
	if key, err = expandLabel(client, prefix+"key", 16); err != nil {
		return nil, nil, nil, err
	}
	if iv, err = expandLabel(client, prefix+"iv", 12); err != nil {
		return nil, nil, nil, err
	}
	hp, err = expandLabel(client, prefix+"hp", 16)
	return key, iv, hp, err
}

// expandLabel is TLS 1.3's HKDF-Expand-Label with an empty context (RFC 8446
// 7.1).
func expandLabel(secret []byte, label string, length int) ([]byte, error) {
	info := hkdfLabel(label, length)
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

func hkdfLabel(label string, length int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = append(info, byte(length>>8), byte(length), byte(len(full)))
	info = append(info, full...)
	return append(info, 0)
}

// varint reads a QUIC variable-length integer (RFC 9000 16).
func varint(c *cursor) (uint64, bool) {
	if len(*c) == 0 {
		return 0, false
	}
	n := 1 << ((*c)[0] >> 6)
	b, ok := c.take(n)
	if !ok {
		return 0, false
	}
	v := uint64(b[0] & 0x3f)
	for _, x := range b[1:] {
		v = v<<8 | uint64(x)
	}
	return v, true
}

func skip(c *cursor, n uint64) bool {
	if n > uint64(len(*c)) {
		return false
	}
	*c = (*c)[n:]
	return true
}
