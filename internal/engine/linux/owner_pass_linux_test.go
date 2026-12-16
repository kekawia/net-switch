//go:build linux

package linux

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// reservingLookups stands in for concurrent lookups of the same process. Each
// takes its window from the shared cursor before it reads it, so this context
// moves the cursor to the last window whenever the lookup under test checks
// its deadline. No window it skipped was read.
type reservingLookups struct {
	context.Context
	o    *Owners
	pid  uint32
	last int64
}

func (c reservingLookups) Err() error {
	c.o.mu.Lock()
	window := c.o.windows[c.pid]
	window.next = c.last &^ 63
	c.o.windows[c.pid] = window
	c.o.mu.Unlock()
	return c.Context.Err()
}

// descriptorPassFixture holds 2,048 real sockets in this process, by their
// descriptor, beside lookups that keep reserving all of its windows.
func descriptorPassFixture(t *testing.T) (*Owners, reservingLookups, map[int]socketRow) {
	t.Helper()
	rows := map[int]socketRow{}
	last := 0
	for range 2048 {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		raw, err := conn.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var st unix.Stat_t
		var statErr error
		var fd int
		if err := raw.Control(func(value uintptr) { fd = int(value); statErr = unix.Fstat(fd, &st) }); err != nil || statErr != nil {
			t.Fatalf("socket metadata: %v %v", err, statErr)
		}
		rows[fd] = socketRow{inode: uint32(st.Ino), uid: st.Uid, protocol: unix.IPPROTO_UDP}
		last = max(last, fd)
	}
	o := newTestOwners(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return o, reservingLookups{Context: ctx, o: o, pid: uint32(os.Getpid()), last: int64(last)}, rows
}

// A lookup whose own full pass started in the middle ended at the last
// descriptor and answered "no app", although nobody had read the windows
// before it (CI run 49591073832: one of 2,048 live sockets had no owner).
func TestFullPassReadsWindowsOtherLookupsReserved(t *testing.T) {
	o, ctx, rows := descriptorPassFixture(t)
	// Past the 512 descriptors a first visit reads and below the newest 1,024,
	// so only the rotating windows can reach it.
	const target = 700
	row, ok := rows[target]
	if !ok || ctx.last-1024 <= target {
		t.Fatalf("fixture has no socket at descriptor %d below the newest 1,024 of %d", target, ctx.last)
	}
	owner, err := o.holders(ctx, row)
	if err != nil || owner.PID != ctx.pid {
		t.Fatalf("live socket at descriptor %d of %d: %+v %v", target, ctx.last, owner, err)
	}
}

// The same lookups must not keep a full pass going: once every window is read,
// the answer is "no app", not an expired deadline.
func TestFullPassEndsWhenNoProcessHoldsTheSocket(t *testing.T) {
	o, ctx, _ := descriptorPassFixture(t)
	row := socketRow{inode: 1, uid: uint32(os.Getuid()), protocol: unix.IPPROTO_UDP}
	if _, err := o.holders(ctx, row); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket that no process holds: %v", err)
	}
}

// Wherever other lookups move the shared cursor, a pass reads every window of
// the directory once.
func TestDescriptorPassReadsEachWindowOnce(t *testing.T) {
	const last = 32 * descriptorWindow // the window where the directory ends
	for name, cursor := range map[string]func(turn int64) int64{
		"no other lookup":         func(turn int64) int64 { return turn * descriptorWindow },
		"every second one taken":  func(turn int64) int64 { return 2 * turn * descriptorWindow },
		"all but the last taken":  func(int64) int64 { return last },
		"moved past the last":     func(int64) int64 { return last + 3*descriptorWindow },
		"started again each turn": func(int64) int64 { return 0 },
	} {
		t.Run(name, func(t *testing.T) {
			pass, reads := newDescriptorPass(1), map[int64]int{}
			for turn := int64(0); ; turn++ {
				position, unread := pass.next(cursor(turn))
				if !unread {
					break
				}
				if reads[position]++; reads[position] > 1 {
					t.Fatalf("window %d read again", position)
				}
				if position >= last {
					pass.end = position
				}
				pass.read[position] = true
			}
			for position := int64(0); position <= last; position += descriptorWindow {
				if reads[position] != 1 {
					t.Fatalf("window %d read %d times", position, reads[position])
				}
			}
		})
	}
}
