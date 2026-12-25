package lifecycle

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Five failures make Control wait for a click. A new version gets its own
// five tries, and finds everything else as Control wrote it.
func TestPackageUpgradeForgetsTheReplacedVersionsFailures(t *testing.T) {
	journal := filepath.Join(t.TempDir(), "control-journal.json")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(journal, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if err := forgetFailures(journal); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"bootId":"b","closures":[],"desired":{"point":18446744073709551615},"failures":[1,2,3,4,5],"wanted":true}`)
	for _, file := range []string{journal, journal + ".bak"} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var got bytes.Buffer
		if err := json.Compact(&got, b); err != nil {
			t.Fatal(err)
		}
		if want := `{"bootId":"b","closures":[],"desired":{"point":18446744073709551615},"wanted":true}`; got.String() != want {
			t.Fatalf("%s holds %s, want %s", file, got.String(), want)
		}
	}

	// Control restores a damaged journal from its backup itself.
	const damaged = `{"failures":`
	write(damaged)
	if b, err := os.ReadFile(journal); err != nil || string(b) != damaged {
		t.Fatalf("a damaged journal was rewritten: %q %v", b, err)
	}
	if err := forgetFailures(filepath.Join(t.TempDir(), "control-journal.json")); err != nil {
		t.Fatal("no journal yet:", err)
	}
}

// 1.2.4 wrote the program's own place into the sign-in entry, and Fedora's
// package has moved the program since.
func TestSignInEntryNamesThePackagesOwnCommand(t *testing.T) {
	dir := t.TempDir()
	program, command, other := filepath.Join(dir, "netswitch-desktop"), filepath.Join(dir, "netswitch"), filepath.Join(dir, "own-build")
	for _, file := range []string{program, other} {
		if err := os.WriteFile(file, nil, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(program, command); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, running, command, want string }{
		{"package", program, command, command},
		{"own build beside a package", other, command, other},
		{"no package", other, filepath.Join(dir, "missing"), other},
	} {
		if got := lastingCommand(tc.running, tc.command); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
