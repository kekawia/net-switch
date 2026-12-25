package lifecycle

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestBusyIsTheDifferenceBetweenTwoReadings(t *testing.T) {
	reading := func(idle, total uint64) pcLoad { return pcLoad{idle: idle, total: total} }
	for _, test := range []struct {
		name          string
		before, after pcLoad
		want          float64
	}{
		{"all of it", reading(100, 1000), reading(100, 2000), 1},
		{"a quarter", reading(100, 1000), reading(850, 2000), 0.25},
		{"none of it", reading(100, 1000), reading(1100, 2000), 0},
		{"idle time that stepped back", reading(100, 1000), reading(90, 2000), 1},
		{"no time in between", reading(100, 1000), reading(100, 1000), 0},
		{"a reading that failed", reading(100, 1000), pcLoad{}, 0},
	} {
		if got := test.before.busyUntil(test.after); math.Abs(got-test.want) > 1e-9 {
			t.Errorf("%s: %v, want %v", test.name, got, test.want)
		}
	}
}

// The processors or the memory: either is enough to hold an engine up.
func TestOverloadedIsProcessorsOrMemory(t *testing.T) {
	before := pcLoad{at: time.Unix(1000, 0), waiting: time.Hour}
	after := func(seconds, idle uint64, waiting time.Duration) pcLoad {
		return pcLoad{at: before.at.Add(time.Duration(seconds) * time.Second), idle: idle, total: 100, waiting: before.waiting + waiting}
	}
	for _, test := range []struct {
		name  string
		after pcLoad
		want  bool
	}{
		{"processors full", after(10, 5, 0), true},
		{"processors nearly full", after(10, 11, 0), false},
		{"waiting for memory", after(10, 89, 5600*time.Millisecond), true},
		{"swapping a little", after(10, 89, 4*time.Second), false},
		{"nothing", after(10, 100, 0), false},
		{"no time in between", after(0, 100, time.Second), false},
		{"a reading that failed", pcLoad{}, false},
	} {
		if got := before.overloadedUntil(test.after); got != test.want {
			t.Errorf("%s: %t", test.name, got)
		}
	}
}

// The real reading: it moves forward, and a processor kept busy shows.
func TestLoadIsRead(t *testing.T) {
	before := readLoad()
	if before.total == 0 || before.idle > before.total {
		t.Fatalf("%+v", before)
	}
	for until := time.Now().Add(300 * time.Millisecond); time.Now().Before(until); {
	}
	after := readLoad()
	if after.total <= before.total || before.busyUntil(after) == 0 {
		t.Fatalf("no time in use between %+v and %+v", before, after)
	}
	if said := systemLoad(); !strings.HasPrefix(said, "cpu ") || !strings.Contains(said, "memory") {
		t.Fatal(said)
	}
}
