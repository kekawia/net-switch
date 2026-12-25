package control

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/updates"
)

func TestFailedUpdateCheckKeepsSettingsResponseSuccessful(t *testing.T) {
	c, _, _, files := testCore(t, map[string]any{})
	c.op.CheckUpdate = func(context.Context) (*updates.Offer, error) { return nil, errors.New("offline") }
	for i := 0; i < 2; i++ {
		if _, err := c.Action(context.Background(), "POST", "/api/settings", map[string]any{"checkForUpdates": true}); err != nil {
			t.Fatalf("saved settings failed because an update check failed: %v", err)
		}
	}
	count := 0
	for _, line := range files.logs {
		if strings.Contains(line, "could not check for updates: offline") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected one diagnostic for repeated failure, got %d", count)
	}
}

// Settings said "Up to date" when nobody had looked, when the check had failed
// and when a newer version was hidden with Not now.
func TestStateSaysWhatTheLastUpdateCheckFound(t *testing.T) {
	c, _, clock, _ := testCore(t, map[string]any{"checkForUpdates": true})
	offer, failure := (*updates.Offer)(nil), errors.New("offline")
	c.op.CheckUpdate = func(context.Context) (*updates.Offer, error) { return offer, failure }
	if state := c.State(); state["updateCheck"] != nil || state["skippedUpdate"] != nil {
		t.Fatal("something was found before anybody looked", state["updateCheck"], state["skippedUpdate"])
	}
	check := func(result string) map[string]any {
		t.Helper()
		clock.advance(60000)
		if got, err := c.CheckUpdate(context.Background(), true); got != result || err != nil {
			t.Fatalf("check said %q, %v; want %q", got, err, result)
		}
		state := c.State()
		if got := state["updateCheck"]; got != (updateChecked{At: clock.Now().UnixMilli(), Result: result}) {
			t.Fatalf("the window reads %+v after %q", got, result)
		}
		return state
	}
	check("failed")
	failure = nil
	check("latest")
	offer = &updates.Offer{Version: "9.0.0"}
	if state := check("available"); state["update"] != offer || state["skippedUpdate"] != nil {
		t.Fatal("a new version isn't offered", state["update"], state["skippedUpdate"])
	}
	if err := c.save(map[string]any{"skippedUpdate": "9.0.0"}); err != nil {
		t.Fatal(err)
	}
	if state := c.State(); state["update"] != nil || state["skippedUpdate"] != offer {
		t.Fatal("a version hidden with Not now isn't told", state["update"], state["skippedUpdate"])
	}
	if _, err := c.Action(context.Background(), "POST", "/api/settings", map[string]any{"checkForUpdates": false}); err != nil {
		t.Fatal(err)
	}
	if state := c.State(); state["updateCheck"] != nil || state["skippedUpdate"] != nil {
		t.Fatal("still told after checks were turned off", state["updateCheck"], state["skippedUpdate"])
	}
}

func TestConcurrentUpdateChecksShareOneResult(t *testing.T) {
	c, _, _, _ := testCore(t, map[string]any{"checkForUpdates": true})
	entered, release := make(chan struct{}, 2), make(chan struct{})
	var calls atomic.Int32
	c.op.CheckUpdate = func(context.Context) (*updates.Offer, error) {
		calls.Add(1)
		entered <- struct{}{}
		<-release
		return &updates.Offer{Version: "1.0.0"}, nil
	}
	done := make(chan string, 2)
	go func() { result, _ := c.CheckUpdate(context.Background(), false); done <- result }()
	<-entered
	go func() { result, _ := c.CheckUpdate(context.Background(), true); done <- result }()
	select {
	case <-entered:
		t.Error("overlapping checks started two requests")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	for i := 0; i < 2; i++ {
		if got := <-done; got != "available" {
			t.Errorf("result %q", got)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("network calls %d", calls.Load())
	}
}
