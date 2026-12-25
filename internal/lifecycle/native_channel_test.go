package lifecycle

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/engine/supervisor"
)

func readyHostChannel(t *testing.T, ctx context.Context) (h *nativeHostChannel, child *supervisor.Channel, id string) {
	t.Helper()
	inRead, inWrite := io.Pipe()
	outRead, outWrite := io.Pipe()
	h = nativeHostMessages(&nativeProcess{pid: 77, input: inWrite, output: outRead})
	child = supervisor.NewChannel(inRead, outWrite)
	t.Cleanup(child.Close)
	t.Cleanup(h.Close)
	id = strings.Repeat("a", 32)
	if err := child.Send(ctx, supervisor.Message{Kind: "ready", PID: 77, Instance: id}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-h.ready:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	return h, child, id
}

func TestNativeSupervisorTakesLateStateAndDrainsCompletion(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	h, child, id := readyHostChannel(t, ctx)
	// The watch asks a second question only after it took the first answer,
	// however late that came, so an answer keeps the number it was asked with.
	for number := uint64(1); number <= 2; number++ {
		if err := h.Send(ctx, supervisor.Message{Kind: "state", Seq: number}); err != nil {
			t.Fatal(err)
		}
		var asked supervisor.Message
		select {
		case asked = <-child.Messages():
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if err := child.Send(ctx, supervisor.Message{Kind: "state", Seq: asked.Seq, Instance: id, State: "on", Index: 9, Port: 42}); err != nil {
			t.Fatal(err)
		}
		select {
		case m := <-h.state:
			if m.State != "on" || m.Seq != number {
				t.Fatal("answer lost its question", m)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	// An answer nobody took any more must not hold up the final outcome.
	if err := child.Send(ctx, supervisor.Message{Kind: "state", Seq: 3, Instance: id, State: "stopping"}); err != nil {
		t.Fatal(err)
	}
	if err := child.Flush(ctx, supervisor.Message{Kind: "complete", Instance: id, PID: 77, Code: 3}); err != nil {
		t.Fatal(err)
	}
	child.Close()
	select {
	case <-h.processed:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if m := h.complete.Load(); m == nil || m.Code != 3 {
		t.Fatal("EOF lost final outcome", m)
	}
}

func TestNativeSupervisorRefusesStateNobodyAskedFor(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	h, child, id := readyHostChannel(t, ctx)
	for number := uint64(1); number <= 2; number++ {
		if err := child.Send(ctx, supervisor.Message{Kind: "state", Seq: number, Instance: id, State: "on"}); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case err := <-h.failure:
		if !strings.Contains(err.Error(), "unsolicited") {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("a child that answers twice was believed")
	}
}
