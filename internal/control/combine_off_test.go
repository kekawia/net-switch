package control

import (
	"context"
	"testing"

	"github.com/kekawia/net-switch/internal/control/engine"
	js "github.com/kekawia/net-switch/internal/jsvalue"
)

// offEngine answers like the real engine does while routing is off: a change
// waits for the next start, and what it says is loaded stays as it was.
type offEngine struct{ *fakeEngine }

func (e offEngine) Apply(ctx context.Context, r engine.Revision) (engine.Acknowledgement, error) {
	if s := e.Snapshot(); s.Status != "on" {
		return engine.Acknowledgement{Number: r.Number, Hash: r.Hash, Instance: s.Instance}, nil
	}
	return e.fakeEngine.Apply(ctx, r)
}

// After a restart routing is off until you turn it on. The window's switch
// still shows what you chose, and pressing it does something.
func TestCombineSwitchWhileRoutingIsOff(t *testing.T) {
	c, e, _, _ := testCore(t, map[string]any{"lines": testLines(), "combine": true})
	c.op.Engine = offEngine{e}
	shown := func() bool { return js.Object(c.State()["combine"])["on"] == true }
	if !shown() {
		t.Error("you chose to combine lines, and the switch shows it's off")
	}
	for _, on := range []bool{false, true} {
		if _, err := c.Action(context.Background(), "POST", "/api/combine", map[string]any{"on": on}); err != nil {
			t.Fatal(err)
		}
		if shown() != on {
			t.Errorf("after pressing the switch to %t it shows %t", on, shown())
		}
	}
}
