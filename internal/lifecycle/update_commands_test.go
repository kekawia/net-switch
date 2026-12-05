package lifecycle

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/updates"
)

func TestUpdateSigningCommands(t *testing.T) {
	root := t.TempDir()
	path := func(name string) string { return filepath.Join(root, name) }
	run := func(args ...string) {
		t.Helper()
		if err := updateCommand(args); err != nil {
			t.Fatal(args[0], err)
		}
	}
	for _, name := range []string{"root", "release"} {
		run("update-keygen", "--key", path(name+".key"), "--public-key", path(name+".pub"))
	}
	original, err := os.ReadFile(path("root.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(original)
	if err := updateCommand([]string{"update-keygen", "--key", path("root.key"), "--public-key", path("other.pub")}); err == nil {
		t.Fatal("overwrote existing key")
	}
	after, _ := os.ReadFile(path("root.key"))
	if !bytes.Equal(original, after) {
		t.Fatal("existing key changed")
	}
	clear(after)
	if err := os.WriteFile(path("installer.exe"), []byte("signed update command fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	keyExpiry := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	expiry := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	run("update-issue-release-key", "--key", path("root.key"), "--public-key", path("release.pub"), "--out", path("key.json"), "--expires", keyExpiry)
	// The statement holds the release key without its file's line break.
	var statement updates.ReleaseKeyStatement
	if raw, err := os.ReadFile(path("key.json")); err != nil || json.Unmarshal(raw, &statement) != nil {
		t.Fatal("unreadable release key statement", err)
	}
	if want, err := updates.PublicKeyFromSecret(readTestFile(t, path("release.key"))); err != nil || statement.PublicKey != want {
		t.Fatal("statement does not hold the canonical release public key", err)
	}
	if _, err := os.Stat(path("key.json") + updates.SignatureSuffix); err != nil {
		t.Fatal("statement signature missing", err)
	}
	secret, err := os.ReadFile(path("release.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	t.Setenv("NETSWITCH_TEST_RELEASE_KEY", string(secret))
	sign := []string{"update-sign-manifest", "--key-env", "NETSWITCH_TEST_RELEASE_KEY", "--root-public-key", path("root.pub"), "--key-statement", path("key.json"), "--installer", path("installer.exe"), "--version", "1.1.0", "--arch", "x64", "--expires", expiry, "--out", path("manifest.json")}
	run(sign...)
	verify := []string{"update-verify-manifest", "--root-public-key", path("root.pub"), "--key-statement", path("key.json"), "--manifest", path("manifest.json"), "--current", "1.0.0", "--arch", "x64", "--installer", path("installer.exe")}
	run(verify...)
	if err := updateCommand(sign); err == nil {
		t.Fatal("overwrote signed manifest")
	}
	if err := os.WriteFile(path("installer.exe"), []byte("modified update command fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := updateCommand(verify); err == nil {
		t.Fatal("accepted tampered installer")
	}
	for _, input := range []struct{ path, env string }{{"", ""}, {path("release.key"), "NETSWITCH_TEST_RELEASE_KEY"}, {"", "NETSWITCH_TEST_MISSING_KEY"}} {
		if key, err := loadUpdateSigningSecret(input.path, input.env); err == nil {
			clear(key)
			t.Fatal("accepted ambiguous/missing key input")
		}
	}
	if err := updateCommand([]string{"update-issue-release-key", "--key-env", "NETSWITCH_TEST_RELEASE_KEY", "--out", path("forbidden.json")}); err == nil {
		t.Fatal("root issuance accepted online environment key")
	}
	// A release secret the root never authorized signs nothing.
	run("update-keygen", "--key", path("stranger.key"), "--public-key", path("stranger.pub"))
	stranger := []string{"update-sign-manifest", "--key", path("stranger.key"), "--root-public-key", path("root.pub"), "--key-statement", path("key.json"), "--installer", path("installer.exe"), "--version", "1.1.0", "--arch", "x64", "--expires", expiry, "--out", path("stranger-manifest.json")}
	if err := updateCommand(stranger); err == nil {
		t.Fatal("signed with a release key the root did not authorize")
	}
	if _, err := os.Stat(path("stranger-manifest.json")); err == nil {
		t.Fatal("an unauthorized key left a manifest behind")
	}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
