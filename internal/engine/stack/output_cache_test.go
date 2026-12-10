package stack

import (
	"context"
	"runtime"
	"testing"
	"time"
)

func TestOutputCacheSurvivesGCAndEndsWithLink(t *testing.T) {
	l := NewLink()
	defer l.Close()
	var batch [1]OutputPacket
	for _, size := range []int{64, 1500, MTU} {
		data := make([]byte, size)
		data[0] = 73
		if !l.Send(data) || l.ReadOwnedBatch(context.Background(), batch[:]) != 1 {
			t.Fatal("could not establish a real output buffer")
		}
		original := &batch[0].Bytes[0]
		batch[0].Release()
		// sync.Pool's victim cache is dropped by the second collection.
		runtime.GC()
		runtime.GC()
		if !l.Send(data) || l.ReadOwnedBatch(context.Background(), batch[:]) != 1 || &batch[0].Bytes[0] != original {
			t.Fatal("GC discarded reusable output storage")
		}
		batch[0].Release()
	}
	if l.buffers.smallCount != 1 || l.buffers.mediumCount != 1 || l.buffers.largeCount != 1 {
		t.Fatal("all three cached buffer classes must exist before checking cleanup")
	}
	if !l.Send([]byte{91}) || l.ReadOwnedBatch(context.Background(), batch[:]) != 1 {
		t.Fatal("could not keep one writer loan alive across close")
	}
	l.Close()
	if l.buffers.smallCount != 0 || l.buffers.mediumCount != 0 || l.buffers.largeCount != 0 {
		t.Fatal("closing the link retained cached buffers")
	}
	if batch[0].Bytes[0] != 91 {
		t.Fatal("close invalidated a writer's owned packet")
	}
	batch[0].Release()
	if l.buffers.smallCount != 0 {
		t.Fatal("late writer release repopulated the closed cache")
	}
}

// Windows runs its TUN at MaxPacket: packets above MTU get their own class,
// reused like the others and dropped with the link.
func TestOutputCacheHoldsMaxPacketFrames(t *testing.T) {
	l := NewLink()
	defer l.Close()
	l.SetMTU(MaxPacket)
	var batch [1]OutputPacket
	data := make([]byte, MaxPacket)
	data[MaxPacket-1] = 37
	if !l.Send(data) || l.ReadOwnedBatch(context.Background(), batch[:]) != 1 {
		t.Fatal("a MaxPacket frame was not queued")
	}
	if len(batch[0].Bytes) != MaxPacket || batch[0].Bytes[MaxPacket-1] != 37 {
		t.Fatal("a MaxPacket frame lost bytes")
	}
	original := &batch[0].Bytes[0]
	batch[0].Release()
	if !l.Send(data[:MTU+1]) || l.ReadOwnedBatch(context.Background(), batch[:]) != 1 || &batch[0].Bytes[0] != original {
		t.Fatal("frames above MTU did not reuse the MaxPacket buffer")
	}
	batch[0].Release()
	if l.Send(make([]byte, MaxPacket+1)) {
		t.Fatal("a frame above the link MTU was queued")
	}
	l.Close()
	if l.buffers.hugeCount != 0 {
		t.Fatal("closing the link retained MaxPacket buffers")
	}
}

func TestOutputCacheRetentionIsBounded(t *testing.T) {
	l := NewLink()
	defer l.Close()
	loans := make([]OutputPacket, QueuePackets+128)
	data := make([]byte, MTU)
	for i := range loans {
		if !l.Send(data) || l.ReadOwnedBatch(context.Background(), loans[i:i+1]) != 1 {
			t.Fatal("could not borrow output storage")
		}
	}
	for i := range loans {
		loans[i].Release()
	}
	if l.buffers.largeCount != largeCacheLimit {
		t.Fatalf("cached %d large buffers after %d outstanding loans, want %d", l.buffers.largeCount, len(loans), largeCacheLimit)
	}
	medium := make([]byte, 1500)
	for i := range mediumCacheLimit + 32 {
		if !l.Send(medium) || l.ReadOwnedBatch(context.Background(), loans[i:i+1]) != 1 {
			t.Fatal("could not borrow medium output storage")
		}
	}
	for i := range mediumCacheLimit + 32 {
		loans[i].Release()
	}
	if l.buffers.mediumCount != mediumCacheLimit {
		t.Fatalf("cached %d medium buffers, want %d", l.buffers.mediumCount, mediumCacheLimit)
	}
}

func TestOutputBurstLetsTheRunnableWriterDrain(t *testing.T) {
	previous := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previous)
	l := NewLink()
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const total = 32768
	ready, done := make(chan struct{}), make(chan int, 1)
	go func() {
		var batch [64]OutputPacket
		count := 0
		close(ready)
		for count < total {
			n := l.ReadOwnedBatch(ctx, batch[:])
			if n == 0 {
				break
			}
			for i := range n {
				batch[i].Release()
			}
			count += n
		}
		done <- count
	}()
	<-ready
	packet := make([]byte, 64)
	for range total {
		l.Send(packet)
	}
	if l.Dropped.Load() != 0 {
		l.Close()
	}
	if count := <-done; count != total || l.Dropped.Load() != 0 {
		t.Fatalf("runnable writer was starved: read %d/%d, dropped %d", count, total, l.Dropped.Load())
	}
}
