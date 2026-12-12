package sniff

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/hex"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// goClientHello returns the first TLS record Go's own client sends, which
// carries a post-quantum key share since Go 1.24, as Chrome's does.
func goClientHello(t testing.TB, serverName string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		defer client.Close()
		_ = tls.Client(client, &tls.Config{ServerName: serverName, InsecureSkipVerify: serverName == "", NextProtos: []string{"h2", "http/1.1"}}).Handshake()
	}()
	_ = server.SetReadDeadline(time.Now().Add(10 * time.Second))
	head := make([]byte, 5)
	if _, err := io.ReadFull(server, head); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(head[3])<<8|int(head[4]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatal(err)
	}
	return append(head, body...)
}

// records splits a handshake message into TLS records of at most size bytes.
func records(msg []byte, size int) []byte {
	var out []byte
	for len(msg) > 0 {
		n := min(size, len(msg))
		out = append(out, recordHandshake, 3, 1, byte(n>>8), byte(n))
		out = append(out, msg[:n]...)
		msg = msg[n:]
	}
	return out
}

func TestStreamReadsGoClientHello(t *testing.T) {
	record := goClientHello(t, "Dl.CallOfDuty.com")
	if len(record) < 1200 {
		t.Fatalf("Go's ClientHello is %d bytes; the test wants the large post-quantum one", len(record))
	}
	msg := record[5:]
	cases := map[string][]byte{
		"one record":         record,
		"records of 100":     records(msg, 100),
		"records of 1":       records(msg, 1),
		"then ChangeCipher":  append(append([]byte{}, record...), 0x14, 3, 3, 0, 1, 1),
		"then early data":    append(append([]byte{}, record...), 0x17, 3, 3, 0, 2, 9, 9),
		"split, then others": append(records(msg, 700), 0x17, 3, 3, 0, 1),
	}
	for label, b := range cases {
		before := bytes.Clone(b)
		if name, status := Stream(b); status != Named || name != "dl.callofduty.com" {
			t.Errorf("%s: got %q %v", label, name, status)
		}
		if !bytes.Equal(b, before) {
			t.Errorf("%s: Stream changed its input", label)
		}
	}
}

func TestStreamPrefixesWaitForTheWholeClientHello(t *testing.T) {
	b := records(goClientHello(t, "dl.callofduty.com")[5:], 300)
	for i := range len(b) {
		if name, status := Stream(b[:i]); status != More {
			t.Fatalf("prefix of %d of %d bytes: %q %v", i, len(b), name, status)
		}
	}
}

func TestStreamHTTP(t *testing.T) {
	for _, c := range []struct {
		in     string
		name   string
		status Status
	}{
		{"GET /file.bin HTTP/1.1\r\nHost: Dl.CallOfDuty.com\r\nAccept: */*\r\n\r\n", "dl.callofduty.com", Named},
		{"GET / HTTP/1.1\r\nUser-Agent: x\r\nhost:example.com:8080\r\n\r\n", "example.com", Named},
		{"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", "example.com", Named},
		{"GET / HTTP/1.1\nHost: a.example\n\n", "a.example", Named},
		{"POST /x HTTP/1.1\r\nHost: steamcontent.com\r\n", "steamcontent.com", Named},
		{"GET / HTTP/1.0\r\n\r\n", "", Unnamed},
		{"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n", "", Unnamed},
		{"GET / HTTP/1.1\r\nHost: 203.0.113.5\r\n\r\n", "", Unnamed},
		{"GET / HTTP/1.1\r\nHost: bad name\r\n\r\n", "", Unnamed},
		{"G", "", More},
		{"DELE", "", More},
		{"GET / HTTP/1.1", "", More},
		{"GET / HTTP/1.1\r\nHo", "", More},
		{"SSH-2.0-OpenSSH_9.6\r\n", "", Unnamed},
		{"get / HTTP/1.1\r\nHost: a.example\r\n\r\n", "", Unnamed},
		{"\x00\x01\x02", "", Unnamed},
		{"\x17\x03\x03\x00\x05hello", "", Unnamed},
		{"\x16\x03", "", More},
		{"\x16\x02", "", Unnamed},
		{"\x16\x03\x01\x00\x00", "", Unnamed},
		{"\x16\x03\x01\x40\x01", "", Unnamed},
		{"\x16\x03\x01\x00\x04\x02\x00\x00\x00", "", Unnamed},
	} {
		name, status := Stream([]byte(c.in))
		if name != c.name || status != c.status {
			t.Errorf("%q: got %q %v, want %q %v", c.in, name, status, c.name, c.status)
		}
	}
}

func TestStreamClientHelloWithoutName(t *testing.T) {
	if name, status := Stream(goClientHello(t, "")); status != Unnamed || name != "" {
		t.Fatalf("got %q %v", name, status)
	}
	// A ClientHello longer than the reader holds is not waited for.
	huge := []byte{handshakeClientHello, 0x01, 0x00, 0x00}
	if _, status := Stream(records(huge, 4)); status != Unnamed {
		t.Fatalf("oversized ClientHello: %v", status)
	}
}

func TestCleanName(t *testing.T) {
	long := strings.Repeat("a", 63)
	for _, c := range []struct {
		in, out string
		ok      bool
	}{
		{"Example.COM.", "example.com", true},
		{"_dmarc.example.com", "_dmarc.example.com", true},
		{"localhost", "localhost", true},
		{long + ".com", long + ".com", true},
		{long + "a.com", "", false},
		{strings.Repeat("a.", 126) + "ab", "", false},
		{"", "", false},
		{".", "", false},
		{"a..b", "", false},
		{".a", "", false},
		{"1.2.3.4", "", false},
		{"::1", "", false},
		{"exa mple.com", "", false},
		{"ünï.com", "", false},
		{"a/b.com", "", false},
	} {
		out, ok := CleanName(c.in)
		if out != c.out || ok != c.ok {
			t.Errorf("%q: got %q %v", c.in, out, ok)
		}
	}
}

// RFC 9001 A.2 and RFC 9369 A.2: the same client Initial, protected for
// QUIC v1 and v2.
const rfcCryptoFrame = `
060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868
04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578
616d706c652e636f6dff01000100000a 00080006001d00170018001000070005
04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba
baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400
0d0010000e0403050306030203080408 050806002d00020101001c0002400100
3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000
75300901100f088394c8f03e51570806 048000ffff`

const rfc9001Packet = `
c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11
d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399
1c260ec4c60d17b31f8429157bb35a12 82a643a8d2262cad67500cadb8e7378c
8eb7539ec4d4905fed1bee1fc8aafba1 7c750e2c7ace01e6005f80fcb7df6212
30c83711b39343fa028cea7f7fb5ff89 eac2308249a02252155e2347b63d58c5
457afd84d05dfffdb20392844ae81215 4682e9cf012f9021a6f0be17ddd0c208
4dce25ff9b06cde535d0f920a2db1bf3 62c23e596d11a4f5a6cf3948838a3aec
4e15daf8500a6ef69ec4e3feb6b1d98e 610ac8b7ec3faf6ad760b7bad1db4ba3
485e8a94dc250ae3fdb41ed15fb6a8e5 eba0fc3dd60bc8e30c5c4287e53805db
059ae0648db2f64264ed5e39be2e20d8 2df566da8dd5998ccabdae053060ae6c
7b4378e846d29f37ed7b4ea9ec5d82e7 961b7f25a9323851f681d582363aa5f8
9937f5a67258bf63ad6f1a0b1d96dbd4 faddfcefc5266ba6611722395c906556
be52afe3f565636ad1b17d508b73d874 3eeb524be22b3dcbc2c7468d54119c74
68449a13d8e3b95811a198f3491de3e7 fe942b330407abf82a4ed7c1b311663a
c69890f4157015853d91e923037c227a 33cdd5ec281ca3f79c44546b9d90ca00
f064c99e3dd97911d39fe9c5d0b23a22 9a234cb36186c4819e8b9c5927726632
291d6a418211cc2962e20fe47feb3edf 330f2c603a9d48c0fcb5699dbfe58964
25c5bac4aee82e57a85aaf4e2513e4f0 5796b07ba2ee47d80506f8d2c25e50fd
14de71e6c418559302f939b0e1abd576 f279c4b2e0feb85c1f28ff18f58891ff
ef132eef2fa09346aee33c28eb130ff2 8f5b766953334113211996d20011a198
e3fc433f9f2541010ae17c1bf202580f 6047472fb36857fe843b19f5984009dd
c324044e847a4f4a0ab34f719595de37 252d6235365e9b84392b061085349d73
203a4a13e96f5432ec0fd4a1ee65accd d5e3904df54c1da510b0ff20dcc0c77f
cb2c0e0eb605cb0504db87632cf3d8b4 dae6e705769d1de354270123cb11450e
fc60ac47683d7b8d0f811365565fd98c 4c8eb936bcab8d069fc33bd801b03ade
a2e1fbc5aa463d08ca19896d2bf59a07 1b851e6c239052172f296bfb5e724047
90a2181014f3b94a4e97d117b4381303 68cc39dbb2d198065ae3986547926cd2
162f40a29f0c3c8745c0f50fba3852e5 66d44575c29d39a03f0cda721984b6f4
40591f355e12d439ff150aab7613499d bd49adabc8676eef023b15b65bfc5ca0
6948109f23f350db82123535eb8a7433 bdabcb909271a6ecbcb58b936a88cd4e
8f2e6ff5800175f113253d8fa9ca8885 c2f552e657dc603f252e1a8e308f76f0
be79e2fb8f5d5fbbe2e30ecadd220723 c8c0aea8078cdfcb3868263ff8f09400
54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab
760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9
f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4
056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064
7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241
e221af44860018ab0856972e194cd934`

const rfc9369Packet = `
d76b3343cf088394c8f03e5157080000 449ea0c95e82ffe67b6abcdb4298b485
dd04de806071bf03dceebfa162e75d6c 96058bdbfb127cdfcbf903388e99ad04
9f9a3dd4425ae4d0992cfff18ecf0fdb 5a842d09747052f17ac2053d21f57c5d
250f2c4f0e0202b70785b7946e992e58 a59ac52dea6774d4f03b55545243cf1a
12834e3f249a78d395e0d18f4d766004 f1a2674802a747eaa901c3f10cda5500
cb9122faa9f1df66c392079a1b40f0de 1c6054196a11cbea40afb6ef5253cd68
18f6625efce3b6def6ba7e4b37a40f77 32e093daa7d52190935b8da58976ff33
12ae50b187c1433c0f028edcc4c2838b 6a9bfc226ca4b4530e7a4ccee1bfa2a3
d396ae5a3fb512384b2fdd851f784a65 e03f2c4fbe11a53c7777c023462239dd
6f7521a3f6c7d5dd3ec9b3f233773d4b 46d23cc375eb198c63301c21801f6520
bcfb7966fc49b393f0061d974a2706df 8c4a9449f11d7f3d2dcbb90c6b877045
636e7c0c0fe4eb0f697545460c806910 d2c355f1d253bc9d2452aaa549e27a1f
ac7cf4ed77f322e8fa894b6a83810a34 b361901751a6f5eb65a0326e07de7c12
16ccce2d0193f958bb3850a833f7ae43 2b65bc5a53975c155aa4bcb4f7b2c4e5
4df16efaf6ddea94e2c50b4cd1dfe060 17e0e9d02900cffe1935e0491d77ffb4
fdf85290fdd893d577b1131a610ef6a5 c32b2ee0293617a37cbb08b847741c3b
8017c25ca9052ca1079d8b78aebd4787 6d330a30f6a8c6d61dd1ab5589329de7
14d19d61370f8149748c72f132f0fc99 f34d766c6938597040d8f9e2bb522ff9
9c63a344d6a2ae8aa8e51b7b90a4a806 105fcbca31506c446151adfeceb51b91
abfe43960977c87471cf9ad4074d30e1 0d6a7f03c63bd5d4317f68ff325ba3bd
80bf4dc8b52a0ba031758022eb025cdd 770b44d6d6cf0670f4e990b22347a7db
848265e3e5eb72dfe8299ad7481a4083 22cac55786e52f633b2fb6b614eaed18
d703dd84045a274ae8bfa73379661388 d6991fe39b0d93debb41700b41f90a15
c4d526250235ddcd6776fc77bc97e7a4 17ebcb31600d01e57f32162a8560cacc
7e27a096d37a1a86952ec71bd89a3e9a 30a2a26162984d7740f81193e8238e61
f6b5b984d4d3dfa033c1bb7e4f0037fe bf406d91c0dccf32acf423cfa1e70710
10d3f270121b493ce85054ef58bada42 310138fe081adb04e2bd901f2f13458b
3d6758158197107c14ebb193230cd115 7380aa79cae1374a7c1e5bbcb80ee23e
06ebfde206bfb0fcbc0edc4ebec30966 1bdd908d532eb0c6adc38b7ca7331dce
8dfce39ab71e7c32d318d136b6100671 a1ae6a6600e3899f31f0eed19e3417d1
34b90c9058f8632c798d4490da498730 7cba922d61c39805d072b589bd52fdf1
e86215c2d54e6670e07383a27bbffb5a ddf47d66aa85a0c6f9f32e59d85a44dd
5d3b22dc2be80919b490437ae4f36a0a e55edf1d0b5cb4e9a3ecabee93dfc6e3
8d209d0fa6536d27a5d6fbb17641cde2 7525d61093f1b28072d111b2b4ae5f89
d5974ee12e5cf7d5da4d6a31123041f3 3e61407e76cffcdcfd7e19ba58cf4b53
6f4c4938ae79324dc402894b44faf8af bab35282ab659d13c93f70412e85cb19
9a37ddec600545473cfb5a05e08d0b20 9973b2172b4d21fb69745a262ccde96b
a18b2faa745b6fe189cf772a9f84cbfc`

var rfcDCID = []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}

func TestInitialSecretsMatchTheRFCs(t *testing.T) {
	for _, c := range []struct {
		version     uint32
		key, iv, hp string
		labels      map[string]string
	}{
		{quicV1, "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2", map[string]string{
			"client in": "00200f746c73313320636c69656e7420696e00",
			"quic key":  "00100e746c7331332071756963206b657900",
			"quic iv":   "000c0d746c733133207175696320697600",
			"quic hp":   "00100d746c733133207175696320687000",
		}},
		{quicV2, "8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9", map[string]string{
			"quicv2 key": "001010746c73313320717569637632206b657900",
			"quicv2 iv":  "000c0f746c7331332071756963763220697600",
			"quicv2 hp":  "00100f746c7331332071756963763220687000",
		}},
	} {
		key, iv, hp, err := initialSecrets(c.version, rfcDCID)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(key) != c.key || hex.EncodeToString(iv) != c.iv || hex.EncodeToString(hp) != c.hp {
			t.Errorf("version %#x: key %x iv %x hp %x", c.version, key, iv, hp)
		}
		for label, want := range c.labels {
			length := map[string]int{"client in": 32, "quic key": 16, "quic iv": 12, "quic hp": 16, "quicv2 key": 16, "quicv2 iv": 12, "quicv2 hp": 16}[label]
			if got := hex.EncodeToString(hkdfLabel(label, length)); got != want {
				t.Errorf("label %q: %s, want %s", label, got, want)
			}
		}
	}
}

func TestQUICReadsTheRFCSamplePackets(t *testing.T) {
	for label, packet := range map[string]string{"v1": rfc9001Packet, "v2": rfc9369Packet} {
		b := mustHex(t, packet)
		if len(b) != 1200 {
			t.Fatalf("%s sample is %d bytes", label, len(b))
		}
		before := bytes.Clone(b)
		var q QUIC
		if name, status := q.Add(b); status != Named || name != "example.com" {
			t.Fatalf("%s: got %q %v", label, name, status)
		}
		if !bytes.Equal(b, before) {
			t.Fatalf("%s: Add changed the datagram", label)
		}
		// One changed byte anywhere fails the packet's authentication.
		for _, at := range []int{0, 20, 600, 1199} {
			bad := bytes.Clone(b)
			bad[at] ^= 0x40
			var q QUIC
			if name, status := q.Add(bad); status == Named {
				t.Fatalf("%s: byte %d changed, still read %q", label, at, name)
			}
		}
	}
}

// sealInitial protects a client Initial packet as a QUIC client does, with a
// 4-byte packet number and no token.
func sealInitial(t testing.TB, version uint32, dcid []byte, pn uint32, payload []byte) []byte {
	t.Helper()
	key, iv, hpKey, err := initialSecrets(version, dcid)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	hp, _ := aes.NewCipher(hpKey)
	first := byte(0xc3)
	if version == quicV2 {
		first = 0xd3
	}
	length := 4 + len(payload) + aead.Overhead()
	header := []byte{first, byte(version >> 24), byte(version >> 16), byte(version >> 8), byte(version), byte(len(dcid))}
	header = append(header, dcid...)
	header = append(header, 0, 0, 0x40|byte(length>>8), byte(length))
	pnOffset := len(header)
	header = append(header, byte(pn>>24), byte(pn>>16), byte(pn>>8), byte(pn))
	nonce := bytes.Clone(iv)
	for i := range 4 {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	packet := aead.Seal(bytes.Clone(header), nonce, payload, header)
	var mask [16]byte
	hp.Encrypt(mask[:], packet[pnOffset+4:pnOffset+20])
	packet[0] ^= mask[0] & 0x0f
	for i := range 4 {
		packet[pnOffset+i] ^= mask[1+i]
	}
	return packet
}

func TestSealInitialMatchesTheRFCs(t *testing.T) {
	frame := mustHex(t, rfcCryptoFrame)
	payload := append(frame, make([]byte, 1162-len(frame))...)
	for version, packet := range map[uint32]string{quicV1: rfc9001Packet, quicV2: rfc9369Packet} {
		if got := sealInitial(t, version, rfcDCID, 2, payload); !bytes.Equal(got, mustHex(t, packet)) {
			t.Fatalf("version %#x: the test's sealing differs from the RFC sample", version)
		}
	}
}

func cryptoFrame(offset int, data []byte) []byte {
	return append([]byte{0x06, 0x40 | byte(offset>>8), byte(offset), 0x40 | byte(len(data)>>8), byte(len(data))}, data...)
}

// chromeFlight splits a ClientHello as Chrome does: small CRYPTO frames,
// shuffled, with PING and PADDING between, spread over several Initials.
func chromeFlight(t testing.TB, version uint32, msg []byte, packets int, rng *rand.Rand) [][]byte {
	t.Helper()
	var frames [][]byte
	for off := 0; off < len(msg); {
		n := min(1+rng.IntN(60), len(msg)-off)
		frames = append(frames, cryptoFrame(off, msg[off:off+n]))
		off += n
	}
	rng.Shuffle(len(frames), func(i, j int) { frames[i], frames[j] = frames[j], frames[i] })
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	out := make([][]byte, packets)
	per := (len(frames) + packets - 1) / packets
	for p := range packets {
		var payload []byte
		for _, f := range frames[min(p*per, len(frames)):min((p+1)*per, len(frames))] {
			payload = append(payload, f...)
			if rng.IntN(3) == 0 {
				payload = append(payload, 0x01) // PING
			}
			if rng.IntN(3) == 0 {
				payload = append(payload, make([]byte, rng.IntN(8))...) // PADDING
			}
		}
		payload = append(payload, make([]byte, max(0, 1100-len(payload)))...)
		out[p] = sealInitial(t, version, dcid, uint32(p), payload)
	}
	return out
}

func TestQUICReassemblesShuffledFramesAcrossPackets(t *testing.T) {
	msg := goClientHello(t, "dl.callofduty.com")[5:]
	rng := rand.New(rand.NewPCG(1, 2))
	for _, version := range []uint32{quicV1, quicV2} {
		for round := range 50 {
			packets := chromeFlight(t, version, msg, 2+round%3, rng)
			order := rng.Perm(len(packets))
			var q QUIC
			for i, p := range order {
				name, status := q.Add(packets[p])
				if i < len(order)-1 && status != More {
					t.Fatalf("round %d: after %d of %d packets: %q %v", round, i+1, len(order), name, status)
				}
				if i == len(order)-1 && (status != Named || name != "dl.callofduty.com") {
					t.Fatalf("round %d: %q %v", round, name, status)
				}
			}
		}
	}
}

// A real QUIC client's first flight: quic-go with Go's post-quantum key share,
// whose ClientHello no longer fits one Initial packet.
func TestQUICReadsRealClients(t *testing.T) {
	for _, version := range []quic.Version{quic.Version1, quic.Version2} {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = quic.DialAddr(ctx, pc.LocalAddr().String(), &tls.Config{ServerName: "dl.callofduty.com", NextProtos: []string{"h3"}}, &quic.Config{Versions: []quic.Version{version}})
		}()
		var q QUIC
		buf := make([]byte, 65536)
		var name string
		var status Status
		datagrams := 0
		for status == More {
			_ = pc.SetReadDeadline(time.Now().Add(10 * time.Second))
			n, _, err := pc.ReadFromUDP(buf)
			if err != nil {
				t.Fatalf("version %v: %v", version, err)
			}
			datagrams++
			name, status = q.Add(buf[:n])
		}
		cancel()
		pc.Close()
		<-done
		if status != Named || name != "dl.callofduty.com" {
			t.Fatalf("version %v: %q %v", version, name, status)
		}
		if datagrams < 2 {
			t.Fatalf("version %v: the ClientHello fit one datagram; the test wants the split one", version)
		}
		t.Logf("version %v: name read after %d datagrams", version, datagrams)
	}
}

func TestQUICCoalescedAndRepeatedPackets(t *testing.T) {
	msg := goClientHello(t, "dl.callofduty.com")[5:]
	packets := chromeFlight(t, quicV1, msg, 2, rand.New(rand.NewPCG(3, 4)))
	var q QUIC
	// A repeat of the first packet, then both in one datagram, then trailing
	// zero bytes some clients use to pad a datagram.
	if _, status := q.Add(packets[0]); status != More {
		t.Fatal(status)
	}
	if _, status := q.Add(packets[0]); status != More {
		t.Fatal(status)
	}
	both := append(append(bytes.Clone(packets[0]), packets[1]...), make([]byte, 30)...)
	if name, status := q.Add(both); status != Named || name != "dl.callofduty.com" {
		t.Fatalf("%q %v", name, status)
	}
	if name, status := q.Add([]byte("anything")); status != Named || name != "dl.callofduty.com" {
		t.Fatal("a finished reader changed its answer")
	}
}

func TestQUICGivesUp(t *testing.T) {
	msg := goClientHello(t, "dl.callofduty.com")[5:]
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	pad := func(p []byte) []byte { return append(p, make([]byte, 1100)...) }
	cases := map[string][][]byte{
		"DNS query":     {{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}},
		"short header":  {append([]byte{0x40}, make([]byte, 1200)...)},
		"unknown ver.":  {append([]byte{0xc3, 0xff, 0x00, 0x00, 0x1d, 8}, make([]byte, 1200)...)},
		"empty":         {{}},
		"truncated":     {sealInitial(t, quicV1, dcid, 0, pad(cryptoFrame(0, msg[:500])))[:900]},
		"far offset":    {sealInitial(t, quicV1, dcid, 0, pad(cryptoFrame(MaxFirstMessage-10, msg[:20])))},
		"stream frame":  {sealInitial(t, quicV1, dcid, 0, pad([]byte{0x08, 0x00, 0x01, 'x'}))},
		"not a hello":   {sealInitial(t, quicV1, dcid, 0, pad(cryptoFrame(0, []byte{2, 0, 0, 1, 0})))},
		"other conn ID": {sealInitial(t, quicV1, dcid, 0, pad(cryptoFrame(0, msg[:500]))), sealInitial(t, quicV1, []byte{9, 9, 9, 9}, 1, pad(cryptoFrame(500, msg[500:])))},
	}
	var trickle [][]byte
	for i := range MaxQUICDatagrams {
		trickle = append(trickle, sealInitial(t, quicV1, dcid, uint32(i), pad(cryptoFrame(i*10, msg[i*10:i*10+10]))))
	}
	cases["too many datagrams"] = trickle
	for label, datagrams := range cases {
		var q QUIC
		var name string
		var status Status
		for _, d := range datagrams {
			name, status = q.Add(d)
		}
		if status != Unnamed || name != "" {
			t.Errorf("%s: %q %v", label, name, status)
		}
	}
}

// The worst first message a reader holds: 16 KB of one-byte records. Each
// record must not copy what came before it again.
func BenchmarkStreamTinyRecords(b *testing.B) {
	msg := append([]byte{handshakeClientHello, 0, 0x3f, 0xfc}, make([]byte, 0x3ffc)...)
	in := records(msg, 1)[:MaxFirstMessage]
	for b.Loop() {
		Stream(in)
	}
}

func BenchmarkStreamGoClientHello(b *testing.B) {
	in := goClientHello(b, "dl.callofduty.com")
	for b.Loop() {
		Stream(in)
	}
}

func BenchmarkQUICRFCPacket(b *testing.B) {
	in := mustHex(b, rfc9001Packet)
	for b.Loop() {
		var q QUIC
		q.Add(in)
	}
}

func FuzzStream(f *testing.F) {
	f.Add(goClientHello(f, "dl.callofduty.com"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"))
	f.Add([]byte{0x16, 3, 1, 0, 4, 1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		before := bytes.Clone(b)
		name, status := Stream(b)
		if status == Named {
			if clean, ok := CleanName(name); !ok || clean != name {
				t.Fatalf("named %q, not a clean name", name)
			}
		} else if name != "" {
			t.Fatalf("status %v with name %q", status, name)
		}
		if !bytes.Equal(b, before) {
			t.Fatal("Stream changed its input")
		}
	})
}

func FuzzQUIC(f *testing.F) {
	v1 := mustHex(f, rfc9001Packet)
	f.Add(v1, []byte{})
	f.Add(v1[:600], v1[600:])
	f.Add(mustHex(f, rfc9369Packet), []byte{0x40, 1, 2})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		var q QUIC
		for _, d := range [][]byte{a, b} {
			before := bytes.Clone(d)
			name, status := q.Add(d)
			if status == Named {
				if clean, ok := CleanName(name); !ok || clean != name {
					t.Fatalf("named %q, not a clean name", name)
				}
			}
			if !bytes.Equal(d, before) {
				t.Fatal("Add changed its input")
			}
		}
	})
}
