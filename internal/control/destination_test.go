package control

import (
	"context"
	"testing"
)

func TestDestinationSettingsLifecycle(t *testing.T) {
	c, e, _, _ := testCore(t, map[string]any{"lines": testLines()})
	ctx := context.Background()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	rule := map[string]any{"app": `C:\Games\cod.exe`, "line": "b2", "host": "198.51.100.9"}
	submit := func(value any) error {
		_, err := c.Action(ctx, "POST", "/api/settings", map[string]any{"destination": value})
		return err
	}
	if err := submit(rule); err != nil {
		t.Fatal(err)
	}
	applied := e.Snapshot().Policy.Destination
	if applied == nil || applied.Line != "b2" || len(applied.Addresses) != 1 || applied.Addresses[0].String() != "198.51.100.9" {
		t.Fatal(applied)
	}
	rule["host"] = "https://example.org/file"
	if err := submit(rule); err == nil {
		t.Fatal("accepted URL path")
	}
	if err := submit(nil); err != nil {
		t.Fatal(err)
	}
	if e.Snapshot().Policy.Destination != nil {
		t.Fatal("removed rule still active")
	}
}
