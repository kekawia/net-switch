package updates

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func signatureBytes(t *testing.T, signature []byte) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(strings.TrimSpace(string(signature)), signaturePrefix))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signatureText(raw []byte) []byte {
	return []byte(signaturePrefix + base64.StdEncoding.EncodeToString(raw) + "\n")
}

func TestCompositeSignatureNeedsBothHalvesAndItsLabel(t *testing.T) {
	public, secret, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	message := []byte(`{"version":"1.1.0"}`)
	sig, err := Sign(secret, LabelManifest, message)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(public, LabelManifest, message, sig); err != nil {
		t.Fatal(err)
	}
	if derived, err := PublicKeyFromSecret(secret); err != nil || derived+"\n" != public {
		t.Fatal("public and secret key files disagree", err)
	}
	other, otherSecret, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	otherSig, err := Sign(otherSecret, LabelManifest, message)
	if err != nil {
		t.Fatal(err)
	}
	raw := signatureBytes(t, sig)
	otherRaw := signatureBytes(t, otherSig)
	pqFlipped := append([]byte{}, raw...)
	pqFlipped[100] ^= 1
	classicFlipped := append([]byte{}, raw...)
	classicFlipped[len(classicFlipped)-5] ^= 1
	// Each half alone, completed with the other key's valid half, must fail:
	// both halves are required.
	pqOnly := concat(raw[:mldsa.MLDSA87SignatureSize], otherRaw[mldsa.MLDSA87SignatureSize:])
	classicOnly := concat(otherRaw[:mldsa.MLDSA87SignatureSize], raw[mldsa.MLDSA87SignatureSize:])
	for _, test := range []struct {
		name               string
		label              string
		message, signature []byte
	}{
		{"wrong_message", LabelManifest, []byte("changed"), sig},
		{"release_key_label", LabelReleaseKey, message, sig},
		{"possession_label", LabelPossession, message, sig},
		{"ml_dsa_half_changed", LabelManifest, message, signatureText(pqFlipped)},
		{"p384_half_changed", LabelManifest, message, signatureText(classicFlipped)},
		{"only_ml_dsa_half_valid", LabelManifest, message, signatureText(pqOnly)},
		{"only_p384_half_valid", LabelManifest, message, signatureText(classicOnly)},
		{"p384_half_missing", LabelManifest, message, signatureText(raw[:mldsa.MLDSA87SignatureSize])},
		{"trailing_bytes", LabelManifest, message, signatureText(append(append([]byte{}, raw...), 0))},
		{"trailing_line", LabelManifest, message, append(append([]byte{}, sig...), []byte("extra\n")...)},
		{"two_line_breaks", LabelManifest, message, append(append([]byte{}, sig...), '\n')},
		{"wrong_prefix", LabelManifest, message, []byte(strings.Replace(string(sig), signaturePrefix, "netswitch-pq2-sig:", 1))},
		{"empty", LabelManifest, message, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			if Verify(public, test.label, test.message, test.signature) == nil {
				t.Fatal("invalid signature accepted")
			}
		})
	}
	if Verify(other, LabelManifest, message, sig) == nil {
		t.Fatal("wrong key accepted")
	}
	for _, key := range []string{"", "netswitch-pq1:", public + "\n", strings.Replace(public, publicKeyPrefix, "netswitch-pq1: ", 1), public[:len(public)-10] + "\n"} {
		if Verify(key, LabelManifest, message, sig) == nil {
			t.Fatalf("malformed public key %.24q accepted", key)
		}
	}
	// A line break, as files carry one, is the only padding a key may have.
	if Verify(strings.TrimSuffix(public, "\n"), LabelManifest, message, sig) != nil || Verify(strings.TrimSuffix(public, "\n")+"\r\n", LabelManifest, message, sig) != nil {
		t.Fatal("a key's own line break was refused")
	}
}

func TestSecretKeyFileDamageIsRefused(t *testing.T) {
	_, secret, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, "# ") || strings.Count(secret, "\n") != 2 {
		t.Fatal("secret key file lost its warning line", secret)
	}
	lines := strings.Split(strings.TrimSpace(secret), "\n")
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(lines[1], secretKeyPrefix))
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []int{0, 40, len(raw) - 1} {
		damaged := append([]byte{}, raw...)
		damaged[at] ^= 1
		text := lines[0] + "\n" + secretKeyPrefix + base64.StdEncoding.EncodeToString(damaged) + "\n"
		if _, err := Sign(text, LabelManifest, nil); err == nil {
			t.Fatalf("damaged secret key (byte %d) signed", at)
		}
	}
	for _, text := range []string{lines[1], lines[1] + "\n" + lines[1] + "\n", "# only a comment\n"} {
		_, err := Sign(text, LabelManifest, nil)
		if (text == lines[1]) != (err == nil) {
			t.Fatalf("secret key file %.30q: error %v", text, err)
		}
	}
}

func TestDevelopmentRootIsExplicitAndCannotShip(t *testing.T) {
	derived, err := PublicKeyFromSecret(DevelopmentRootSecret())
	if err != nil {
		t.Fatal(err)
	}
	if derived != DevelopmentRootPublicKey {
		t.Fatalf("development root fixture drifted; its public key is now:\n%s", derived)
	}
	if RootPublicKey == DevelopmentRootPublicKey && CheckProductionRoot() == nil {
		t.Fatal("development root passed release gate")
	}
}

func TestProductionRootRefusesTheDevelopmentKeyOrEitherHalfOfIt(t *testing.T) {
	development, err := parsePublicKey(DevelopmentRootPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkProductionRoot(public); err != nil {
		t.Fatal("independent root refused", err)
	}
	independent, err := parsePublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	mixed := func(pq, classic publicKey) string {
		text, err := publicKey{mldsa: pq.mldsa, p384: classic.p384}.text()
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	for _, text := range []string{DevelopmentRootPublicKey, DevelopmentRootPublicKey + "\n", mixed(development, independent), mixed(independent, development)} {
		if err := checkProductionRoot(text); err == nil {
			t.Fatal("a root sharing the public development key was accepted")
		}
	}
}

type signingFixture struct {
	root, rootSecret, releaseSecret string
	now                             time.Time
	key                             ReleaseKeyStatement
	manifest                        Manifest
	installer                       []byte
}

func newSigningFixture(t *testing.T) signingFixture {
	t.Helper()
	root, rootSecret, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	release, releaseSecret, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	installer := []byte("a signed test installer, never executed")
	digest := sha256.Sum256(installer)
	return signingFixture{root: root, rootSecret: rootSecret, releaseSecret: releaseSecret, now: now, installer: installer,
		key:      ReleaseKeyStatement{Purpose: "netswitch-release-signing", PublicKey: strings.TrimSpace(release), IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(48 * time.Hour)},
		manifest: Manifest{Product: "net-switch", Architecture: "x64", Version: "1.1.0", URL: InstallerURL("1.1.0", "x64"), SHA256: hex.EncodeToString(digest[:]), Size: int64(len(installer)), IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)},
	}
}

func (f signingFixture) bundle(t *testing.T) Bundle {
	t.Helper()
	key, err := json.Marshal(f.key)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := json.Marshal(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	keySig, err := Sign(f.rootSecret, LabelReleaseKey, key)
	if err != nil {
		t.Fatal(err)
	}
	manifestSig, err := Sign(f.releaseSecret, LabelManifest, manifest)
	if err != nil {
		t.Fatal(err)
	}
	return Bundle{Key: key, KeySignature: keySig, Manifest: manifest, ManifestSignature: manifestSig}
}

func TestSignedChainRejectsAuthenticatedWrongContracts(t *testing.T) {
	fixture := newSigningFixture(t)
	manifest, err := VerifyBundle(fixture.root, fixture.bundle(t), "1.0.0", "x64", fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := manifest.VerifyInstaller(bytes.NewReader(fixture.installer)); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []struct {
		name   string
		change func(*signingFixture)
	}{
		{"key_purpose", func(f *signingFixture) { f.key.Purpose = "another-product" }},
		{"key_expired", func(f *signingFixture) { f.key.ExpiresAt = f.now }},
		{"key_future", func(f *signingFixture) { f.key.IssuedAt = f.now.Add(time.Minute) }},
		{"key_not_a_key", func(f *signingFixture) { f.key.PublicKey = "netswitch-pq1:AAAA" }},
		{"product", func(f *signingFixture) { f.manifest.Product = "another-product" }},
		{"architecture", func(f *signingFixture) { f.manifest.Architecture = "arm64" }},
		{"same_version", func(f *signingFixture) { f.manifest.Version = "1.0.0" }},
		{"downgrade", func(f *signingFixture) { f.manifest.Version = "0.9.9" }},
		{"noncanonical", func(f *signingFixture) { f.manifest.Version = "01.1.0" }},
		{"integer_overflow", func(f *signingFixture) { f.manifest.Version = "9007199254740993.0.0" }},
		{"expired", func(f *signingFixture) { f.manifest.ExpiresAt = f.now }},
		{"outlives_key", func(f *signingFixture) { f.manifest.ExpiresAt = f.key.ExpiresAt.Add(time.Hour) }},
		{"wrong_host", func(f *signingFixture) { f.manifest.URL = "https://example.com/setup.exe" }},
		{"wrong_asset_version", func(f *signingFixture) { f.manifest.URL = InstallerURL("1.0.0", "x64") }},
		{"invalid_hash", func(f *signingFixture) { f.manifest.SHA256 = "bad" }},
		{"oversized", func(f *signingFixture) { f.manifest.Size = MaxInstallerSize + 1 }},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			f := fixture
			mutate.change(&f)
			if _, err := VerifyBundle(f.root, f.bundle(t), "1.0.0", "x64", f.now); err == nil {
				t.Fatal("invalid signed contract accepted")
			}
		})
	}
	for _, data := range [][]byte{fixture.installer[:3], append(append([]byte{}, fixture.installer...), 'x'), bytes.Repeat([]byte{'x'}, len(fixture.installer))} {
		if manifest.VerifyInstaller(bytes.NewReader(data)) == nil {
			t.Fatal("wrong installer bytes accepted")
		}
	}
	bundle := fixture.bundle(t)
	bundle.Key[len(bundle.Key)-2] ^= 1
	if _, err := VerifyBundle(fixture.root, bundle, "1.0.0", "x64", fixture.now); err == nil {
		t.Fatal("changed root statement accepted")
	}
	// The manifest's signature can't stand in for the statement's, or the
	// reverse: each is made for its own label.
	bundle = fixture.bundle(t)
	swapped := Bundle{Key: bundle.Key, KeySignature: bundle.KeySignature, Manifest: bundle.Key, ManifestSignature: bundle.KeySignature}
	if _, err := VerifyBundle(fixture.root, swapped, "1.0.0", "x64", fixture.now); err == nil {
		t.Fatal("the root's statement signature was accepted as a manifest signature")
	}
	releaseSignedStatement, err := Sign(fixture.releaseSecret, LabelReleaseKey, bundle.Key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReleaseKey(fixture.root, bundle.Key, releaseSignedStatement, fixture.now); err == nil {
		t.Fatal("a release key authorized itself")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestClientUsesNumericRepositorySignedAssetsAndBoundedDownload(t *testing.T) {
	f := newSigningFixture(t)
	b := f.bundle(t)
	files := map[string][]byte{
		"netswitch-release-key.json": b.Key, "netswitch-release-key.json" + SignatureSuffix: b.KeySignature,
		"update-manifest-x64.json": b.Manifest, "update-manifest-x64.json" + SignatureSuffix: b.ManifestSignature,
		"NetSwitch-Setup-1.1.0-x64.exe": f.installer,
	}
	var assets []any
	responses := map[string][]byte{}
	for name, data := range files {
		url := ReleaseBase + "download/v1.1.0/" + name
		assets = append(assets, map[string]any{"name": name, "browser_download_url": url})
		responses[url] = data
	}
	responses[LatestReleaseAPIURL], _ = json.Marshal(map[string]any{"tag_name": "v1.1.0", "html_url": ReleaseBase + "tag/v1.1.0", "assets": assets})
	var requests []string
	client := &Client{Root: f.root, Platform: "windows", Now: func() time.Time { return f.now }, HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		requests = append(requests, r.URL.String())
		body, ok := responses[r.URL.String()]
		if !ok {
			return nil, errors.New("unexpected request: " + r.URL.String())
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header), Request: r}, nil
	})}}
	offer, err := client.Check(context.Background(), "1.0.0", "x64")
	if err != nil || offer == nil || offer.Bundle == nil {
		t.Fatal("no verified offer", err)
	}
	if len(requests) != 5 || requests[0] != LatestReleaseAPIURL {
		t.Fatal("wrong discovery requests", requests)
	}
	manifest, err := VerifyBundle(f.root, *offer.Bundle, "1.0.0", "x64", f.now)
	if err != nil {
		t.Fatal(err)
	}
	var downloaded bytes.Buffer
	var progress int64
	if err := client.Download(context.Background(), manifest, &downloaded, func(n int64) { progress = n }); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(downloaded.Bytes(), f.installer) || progress != manifest.Size {
		t.Fatal("download or progress differs")
	}
	responses[manifest.URL] = append(append([]byte{}, f.installer...), 'x')
	if err := client.Download(context.Background(), manifest, io.Discard, nil); !errors.Is(err, ErrInstallerIntegrity) {
		t.Fatal("extra bytes accepted", err)
	}
	requests = nil
	client.Platform = "linux"
	offer, err = client.Check(context.Background(), "1.0.0", "arm64")
	if err != nil || offer == nil || !offer.PackageManager || offer.Installer != "" || len(requests) != 1 {
		t.Fatal("Linux fetched or offered an installer", offer, requests, err)
	}
	for _, target := range []string{"http://github.com/x", "https://example.com/x", "https://github.com:444/x", "https://user@github.com/x"} {
		request, _ := http.NewRequest(http.MethodGet, target, nil)
		if client.httpClient().CheckRedirect(request, nil) == nil {
			t.Fatal("unsafe redirect accepted", target)
		}
	}
}
