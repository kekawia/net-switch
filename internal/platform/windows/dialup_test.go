package winplatform

import (
	"context"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/platform/worker"
)

// answer is a worker that has said what it has to say.
type answer struct{ io.ReadCloser }

type unread struct{}

func (unread) Write(b []byte) (int, error) { return len(b), nil }
func (unread) Close() error                { return nil }

func (a answer) Input() io.WriteCloser { return unread{} }
func (a answer) Output() io.ReadCloser { return a.ReadCloser }
func (a answer) Errors() io.ReadCloser { return io.NopCloser(strings.NewReader("")) }
func (a answer) Wait() error           { return nil }
func (a answer) Kill() error           { return nil }

const pppoeAndVPN = `{"adapters":[
	{"alias":"Ethernet","index":3,"virtual":false,"ipv4s":[]},
	{"alias":"Broadband Connection","index":40,"virtual":true,"ipv4s":["100.70.1.2"],"gateway":"0.0.0.0"},
	{"alias":"Office","index":41,"virtual":true,"ipv4s":["10.9.0.4"]},
	{"alias":"fortissl","index":42,"virtual":true,"ipv4s":["10.212.134.200"]},
	{"alias":"wg","index":12,"virtual":true,"ipv4s":["10.8.0.2"]}],
	"vpnAdapters":[
	{"alias":"Broadband Connection","index":40,"dialup":true,"hasDefaultRoute":true},
	{"alias":"Office","index":41,"dialup":true,"hasDefaultRoute":false},
	{"alias":"fortissl","index":42,"dialup":true,"hasDefaultRoute":true},
	{"alias":"wg","index":12,"hasDefaultRoute":true}]}`

// The kinds as Windows Server 2025 named them, with a PPPoE connection and one
// of Windows' own VPNs open, and Fortinet's VPN, which is an ISDN channel to it.
func TestADialledInternetConnectionIsNoVPN(t *testing.T) {
	asked, reply := 0, `{"value":{"Broadband Connection":"PPPoE","Office":"VPN","fortissl":"isdn"}}`
	s := System{Workers: worker.Supervisor{Launch: func(_ string, args []string) (worker.Process, error) {
		if !slices.Equal(args, []string{"worker", "query", "dialup-kinds"}) {
			t.Fatalf("asked for %v", args)
		}
		asked++
		return answer{io.NopCloser(strings.NewReader(reply))}, nil
	}}}
	read := func(line string) (dialled, vpns []string) {
		t.Helper()
		var got struct {
			Adapters []struct {
				Alias            string
				Dialled, Virtual bool
			}
			VPNAdapters []struct{ Alias string }
		}
		s.sortedNetwork(context.Background(), func(b []byte) {
			if err := json.Unmarshal(b, &got); err != nil {
				t.Fatal(err)
			}
		})([]byte(line))
		for _, a := range got.Adapters {
			if a.Dialled && !a.Virtual {
				dialled = append(dialled, a.Alias)
			}
		}
		for _, v := range got.VPNAdapters {
			vpns = append(vpns, v.Alias)
		}
		return dialled, vpns
	}
	line := strings.ReplaceAll(pppoeAndVPN, "\n", "")
	for range 3 {
		if dialled, vpns := read(line); !slices.Equal(dialled, []string{"Broadband Connection"}) || !slices.Equal(vpns, []string{"Office", "fortissl", "wg"}) {
			t.Fatalf("dialled %v, VPNs %v", dialled, vpns)
		}
	}
	if asked != 1 {
		t.Fatalf("asked %d times about the same connections", asked)
	}
	// Dialled again, the adapter has another number. Now nobody answers, as on a
	// PC that is too busy, until a minute later.
	answered := reply
	reply = `{"error":"too busy"}`
	line = strings.ReplaceAll(line, `"index":40`, `"index":55`)
	for range 3 {
		if dialled, vpns := read(line); dialled != nil || len(vpns) != 4 {
			t.Fatalf("without an answer: dialled %v, VPNs %v", dialled, vpns)
		}
	}
	if asked != 2 {
		t.Fatalf("asked %d times", asked)
	}
	reply, s.dialups.again = answered, time.Now().Add(-time.Second)
	for range 3 {
		if dialled, _ := read(line); !slices.Equal(dialled, []string{"Broadband Connection"}) {
			t.Fatalf("dialled %v once there is an answer", dialled)
		}
	}
	if asked != 3 {
		t.Fatalf("asked %d times", asked)
	}
	// Other readings are passed on as they are.
	plain := `{"adapters":[],"vpnAdapters":[{"alias":"wg","index":12}]}`
	s.sortedNetwork(context.Background(), func(b []byte) {
		if string(b) != plain {
			t.Fatalf("changed to %s", b)
		}
	})([]byte(plain))
}
