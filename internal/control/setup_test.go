package control

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/kekawia/net-switch/internal/apppath"
	js "github.com/kekawia/net-switch/internal/jsvalue"
	"github.com/kekawia/net-switch/internal/linehealth"
)

// setupCore has a cable as the main line and Wi-Fi, which Windows prefers.
// Every call to the platform goes through answer.
func setupCore(t *testing.T, answer func(name string) (any, error)) (*Core, *[]string) {
	t.Helper()
	c, _, _, _ := testCore(t, map[string]any{"lines": testLines()})
	c.adapters = []map[string]any{
		{"alias": "Ethernet", "kind": "wired", "connected": true, "metric": float64(50), "ipv4s": []any{"192.0.2.10"}},
		{"alias": "Wi-Fi", "kind": "wifi", "connected": true, "metric": float64(25), "ipv4s": []any{"192.0.2.20"}},
	}
	c.policy = float64(1)
	calls := &[]string{}
	c.op.Platform.(*fakePlatform).override = func(name string, _ map[string]any) (any, error, bool) {
		*calls = append(*calls, name)
		v, err := answer(name)
		return v, err, true
	}
	return c, calls
}

func setupState(c *Core) map[string]any { return js.Object(c.State()["setup"]) }

// "Net Switch changed Windows settings" with its Undo stayed for good when
// Windows had refused the change.
func TestRefusedSetupChangeLeavesNothingToUndo(t *testing.T) {
	rows := []any{
		map[string]any{"family": "IPv4", "automatic": true, "metric": float64(25)},
		map[string]any{"family": "IPv6", "automatic": true, "metric": float64(25)},
	}
	for _, tc := range []struct {
		name, action, record, changed string
		refuse                        []string
		calls                         []string
		kept                          bool
	}{
		{name: "keep both", action: "keep-both", record: "policy", changed: "keepBoth",
			refuse: []string{"policy-set"}, calls: []string{"policy", "policy-set"}},
		{name: "make the main line the default", action: "cable-default", record: "metrics", changed: "cableDefault",
			refuse: []string{"metrics-set"}, calls: []string{"metrics", "metrics-set", "metrics-restore"}},
		// IPv4 may be changed and won't go back: Undo has to stay.
		{name: "half changed", action: "cable-default", record: "metrics", changed: "cableDefault",
			refuse: []string{"metrics-set", "metrics-restore"}, calls: []string{"metrics", "metrics-set", "metrics-restore"}, kept: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, calls := setupCore(t, func(name string) (any, error) {
				for _, refused := range tc.refuse {
					if name == refused {
						return nil, errors.New("refused")
					}
				}
				switch name {
				case "policy":
					return float64(1), nil
				case "metrics":
					return rows, nil
				}
				return nil, nil
			})
			if _, err := c.Action(context.Background(), "POST", "/api/setup/"+tc.action, map[string]any{}); err == nil {
				t.Fatal("a refused change was reported as done")
			}
			if !reflect.DeepEqual(*calls, tc.calls) {
				t.Fatalf("platform calls %v, want %v", *calls, tc.calls)
			}
			if got := js.Object(setupState(c)["changed"])[tc.changed]; got != tc.kept {
				t.Fatalf("the window says changed=%v, want %v", got, tc.kept)
			}
			if saved := js.Object(c.op.Undo.Values()[tc.record]); (len(saved) != 0) != tc.kept {
				t.Fatalf("saved undo record %v, want one: %v", saved, tc.kept)
			}
		})
	}
}

// Linux has neither of the two Windows settings, and nothing there may talk
// about Windows.
func TestLinuxLeavesWindowsOut(t *testing.T) {
	c, _ := setupCore(t, func(name string) (any, error) { return nil, errors.New(name + " is not available") })
	if setup := setupState(c); setup["cableNotDefault"] != true || setup["keepBothConnected"] != true || c.State()["system"] != nil {
		t.Fatalf("on Windows both fixes are offered: %v", setup)
	}

	rules := apppath.Linux
	c.op.PathRules = &rules
	// 1.2.4 offered them here too, and a click left this record.
	if _, err := c.op.Undo.Update(map[string]any{"policy": map[string]any{"value": nil}}); err != nil {
		t.Fatal(err)
	}
	c.policy = nil
	want := map[string]any{
		"cableNotDefault": false, "wifiBlocked": false, "keepBothConnected": false,
		"changed": map[string]any{"cableDefault": false, "keepBoth": false},
	}
	if setup := setupState(c); !reflect.DeepEqual(setup, want) || c.State()["system"] != "linux" {
		t.Fatalf("Linux state: system=%v setup=%v", c.State()["system"], setup)
	}

	texts := []string{}
	for _, body := range []map[string]any{{"autostart": true}, {"autostart": "yes"}, {"theme": "blue"}} {
		_, err := c.Action(context.Background(), "POST", "/api/settings", body)
		if err == nil {
			t.Fatalf("%v was accepted", body)
		}
		texts = append(texts, err.Error())
	}
	c.mu.Lock()
	c.lanes["a1"].health = linehealth.Health{
		Up: ptr(true), HadAddress: ptr(true),
		Route: &linehealth.Route{At: c.now()}, RouteMisses: linehealth.RouteMissesToFail,
	}
	c.sampleLinesLocked(c.op.Engine.Snapshot())
	c.op.ServiceMode = true
	for range givesUpAfter {
		c.recordFailureLocked()
	}
	c.mu.Unlock()
	events := fmt.Sprint(c.State()["events"])
	for _, want := range []string{"your PC has no internet route through it", "Your apps use your normal connection now"} {
		if !strings.Contains(events, want) {
			t.Fatalf("no notification says %q: %s", want, events)
		}
	}
	for _, text := range append(texts, events) {
		if strings.Contains(text, "Windows") {
			t.Errorf("on Linux: %s", text)
		}
	}
}
