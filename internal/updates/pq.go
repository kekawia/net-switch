package updates

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"strings"
)

// Update signatures are composite: ML-DSA-87 (FIPS 204) and ECDSA P-384 with
// SHA-384 must both verify. The 2026-12-02 NSA advisory moved signing to
// ML-DSA now and named EdDSA among the algorithms to replace; P-384 is the
// classical curve it still accepts, so the P-384 half still holds if a flaw
// ever appears in ML-DSA or in this young implementation. The root is compiled
// into every install, so it gets both. Plan: ns-plan/PQ-UPDATE-SIGNING-PLAN.md.
const (
	publicKeyPrefix = "netswitch-pq1:"
	secretKeyPrefix = "netswitch-pq1-secret:"
	signaturePrefix = "netswitch-pq1-sig:"
	// SignatureSuffix names a signed file's detached signature.
	SignatureSuffix = ".sig"

	p384PublicKeySize = 97 // uncompressed point
	p384ScalarSize    = 48
	// A secret key file ends with 8 bytes of SHA-256 over its key material, so
	// a damaged backup of the offline root is refused instead of silently
	// becoming another key.
	secretChecksumSize = 8
	// An ASN.1 P-384 signature: SEQUENCE of two INTEGERs of at most 49 bytes.
	p384MinSignatureSize = 8
	p384MaxSignatureSize = 104
)

// Each use signs under its own label, so a signature made for one purpose is
// never accepted for another. ML-DSA takes the label as its context string;
// ECDSA signs SHA-384(label || 0x00 || message).
const (
	LabelReleaseKey = "net-switch update release key v1"
	LabelManifest   = "net-switch update manifest v1"
	LabelPossession = "net-switch update key possession v1"
)

const secretKeyComment = "# Net Switch update signing secret key (ML-DSA-87 and P-384). Anyone with this file can sign Net Switch updates: keep the root's offline."

type publicKey struct {
	mldsa *mldsa.PublicKey
	p384  *ecdsa.PublicKey
}

type secretKey struct {
	mldsa *mldsa.PrivateKey
	p384  *ecdsa.PrivateKey
}

// oneLine returns text without one optional trailing line break, refusing
// anything else that is not part of the encoded value.
func oneLine(text string, maximum int) (string, error) {
	if len(text) > maximum {
		return "", errors.New("update key or signature exceeds its size limit")
	}
	text = strings.TrimSuffix(strings.TrimSuffix(text, "\n"), "\r")
	if strings.ContainsAny(text, "\r\n\x00 \t") {
		return "", errors.New("update key or signature must be one line")
	}
	return text, nil
}

func decodeValue(text, prefix string, minimum, maximum int) ([]byte, error) {
	if !strings.HasPrefix(text, prefix) {
		return nil, errors.New("not a Net Switch post-quantum key or signature")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(text, prefix))
	if err != nil || len(raw) < minimum || len(raw) > maximum {
		return nil, errors.New("invalid Net Switch post-quantum key or signature encoding")
	}
	return raw, nil
}

func parsePublicKey(text string) (publicKey, error) {
	line, err := oneLine(text, 8192)
	if err != nil {
		return publicKey{}, err
	}
	size := mldsa.MLDSA87PublicKeySize + p384PublicKeySize
	raw, err := decodeValue(line, publicKeyPrefix, size, size)
	if err != nil {
		return publicKey{}, err
	}
	pq, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw[:mldsa.MLDSA87PublicKeySize])
	if err != nil {
		return publicKey{}, errors.New("invalid ML-DSA-87 public key")
	}
	classic, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), raw[mldsa.MLDSA87PublicKeySize:])
	if err != nil {
		return publicKey{}, errors.New("invalid P-384 public key")
	}
	return publicKey{mldsa: pq, p384: classic}, nil
}

// concat copies its parts into a new slice, so no key's own buffer is grown or
// later cleared through an append.
func concat(parts ...[]byte) []byte {
	var out []byte
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

func (k publicKey) text() (string, error) {
	classic, err := k.p384.Bytes()
	if err != nil {
		return "", err
	}
	return publicKeyPrefix + base64.StdEncoding.EncodeToString(concat(k.mldsa.Bytes(), classic)), nil
}

// CanonicalPublicKey checks a public key and returns it without a line break,
// as the root constant and release key statements hold it.
func CanonicalPublicKey(text string) (string, error) {
	key, err := parsePublicKey(text)
	if err != nil {
		return "", err
	}
	return key.text()
}

func parseSecretKey(text string) (secretKey, error) {
	if len(text) > 4096 {
		return secretKey{}, errors.New("update secret key exceeds its size limit")
	}
	var values []string
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			values = append(values, line)
		}
	}
	if len(values) != 1 {
		return secretKey{}, errors.New("an update secret key file holds exactly one key line")
	}
	material := mldsa.PrivateKeySize + p384ScalarSize
	raw, err := decodeValue(values[0], secretKeyPrefix, material+secretChecksumSize, material+secretChecksumSize)
	if err != nil {
		return secretKey{}, err
	}
	defer clear(raw)
	if !bytes.Equal(secretChecksum(raw[:material]), raw[material:]) {
		return secretKey{}, errors.New("update secret key file is damaged: its checksum does not match")
	}
	return newSecretKey(raw[:mldsa.PrivateKeySize], raw[mldsa.PrivateKeySize:material])
}

func secretChecksum(material []byte) []byte {
	sum := sha256.Sum256(concat([]byte(secretKeyPrefix), material))
	return sum[:secretChecksumSize]
}

func newSecretKey(seed, scalar []byte) (secretKey, error) {
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return secretKey{}, errors.New("invalid ML-DSA-87 secret key")
	}
	classic, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), scalar)
	if err != nil {
		return secretKey{}, errors.New("invalid P-384 secret key")
	}
	return secretKey{mldsa: pq, p384: classic}, nil
}

func (k secretKey) public() publicKey {
	return publicKey{mldsa: k.mldsa.PublicKey(), p384: &k.p384.PublicKey}
}

func (k secretKey) text() (string, error) {
	scalar, err := k.p384.Bytes()
	if err != nil {
		return "", err
	}
	material := concat(k.mldsa.Bytes(), scalar)
	clear(scalar)
	defer clear(material)
	raw := concat(material, secretChecksum(material))
	defer clear(raw)
	return secretKeyComment + "\n" + secretKeyPrefix + base64.StdEncoding.EncodeToString(raw) + "\n", nil
}

// GenerateKeyPair returns a new public key file and its unencrypted secret
// key file. The caller creates the secret file with owner-only access and
// never replaces an existing one.
func GenerateKeyPair() (public, secret string, err error) {
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return "", "", err
	}
	classic, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	key := secretKey{mldsa: pq, p384: classic}
	if public, err = key.public().text(); err != nil {
		return "", "", err
	}
	if secret, err = key.text(); err != nil {
		return "", "", err
	}
	return public + "\n", secret, nil
}

// PublicKeyFromSecret returns the canonical public key of a secret key file.
func PublicKeyFromSecret(secret string) (string, error) {
	key, err := parseSecretKey(secret)
	if err != nil {
		return "", err
	}
	return key.public().text()
}

func classicDigest(label string, message []byte) []byte {
	h := sha512.New384()
	h.Write([]byte(label))
	h.Write([]byte{0})
	h.Write(message)
	return h.Sum(nil)
}

// Sign signs message for one labelled use with both halves of the secret key,
// and checks the result with the derived public key before returning it.
func Sign(secret, label string, message []byte) ([]byte, error) {
	key, err := parseSecretKey(secret)
	if err != nil {
		return nil, err
	}
	pq, err := key.mldsa.Sign(nil, message, &mldsa.Options{Context: label})
	if err != nil {
		return nil, err
	}
	classic, err := ecdsa.SignASN1(rand.Reader, key.p384, classicDigest(label, message))
	if err != nil {
		return nil, err
	}
	signature := []byte(signaturePrefix + base64.StdEncoding.EncodeToString(concat(pq, classic)) + "\n")
	public, err := key.public().text()
	if err != nil {
		return nil, err
	}
	if err := Verify(public, label, message, signature); err != nil {
		return nil, errors.Join(errors.New("a fresh update signature did not verify"), err)
	}
	return signature, nil
}

// Verify accepts a signature only when both its ML-DSA-87 and its P-384 halves
// verify message under label with the given public key.
func Verify(public, label string, message, signature []byte) error {
	key, err := parsePublicKey(public)
	if err != nil {
		return err
	}
	line, err := oneLine(string(signature), 16384)
	if err != nil {
		return err
	}
	raw, err := decodeValue(line, signaturePrefix, mldsa.MLDSA87SignatureSize+p384MinSignatureSize, mldsa.MLDSA87SignatureSize+p384MaxSignatureSize)
	if err != nil {
		return err
	}
	if err := mldsa.Verify(key.mldsa, message, raw[:mldsa.MLDSA87SignatureSize], &mldsa.Options{Context: label}); err != nil {
		return errors.New("update signature's ML-DSA-87 half did not verify")
	}
	if !ecdsa.VerifyASN1(key.p384, classicDigest(label, message), raw[mldsa.MLDSA87SignatureSize:]) {
		return errors.New("update signature's P-384 half did not verify")
	}
	return nil
}

// DevelopmentRootSecret is the deliberately public signer of the development
// root, derived from fixed public seeds. Test builds and the hosted installer
// fixture use it; CheckProductionRoot refuses its public key, so a release can
// never trust it.
func DevelopmentRootSecret() string {
	seed := sha256.Sum256([]byte("Net Switch development root, never a release trust anchor: ML-DSA-87"))
	scalar := sha512.Sum384([]byte("Net Switch development root, never a release trust anchor: P-384"))
	key, err := newSecretKey(seed[:], scalar[:])
	if err != nil {
		panic("development root seeds no longer make a valid key: " + err.Error())
	}
	text, err := key.text()
	if err != nil {
		panic(err)
	}
	return text
}

func sameKeyHalf(a, b publicKey) bool {
	if a.mldsa.Equal(b.mldsa) {
		return true
	}
	x, errX := a.p384.Bytes()
	y, errY := b.p384.Bytes()
	return errX == nil && errY == nil && bytes.Equal(x, y)
}
