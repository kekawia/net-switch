package lifecycle

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestBusyIsTheDifferenceBetweenTwoReadings(t *testing.T) {
	for _, test := range []struct {
		name          string
		before, after processorTime
		want          float64
	}{
		{"all of it", processorTime{100, 1000}, processorTime{100, 2000}, 1},
		{"a quarter", processorTime{100, 1000}, processorTime{850, 2000}, 0.25},
		{"none of it", processorTime{100, 1000}, processorTime{1100, 2000}, 0},
		{"idle time that stepped back", processorTime{100, 1000}, processorTime{90, 2000}, 1},
		{"no time in between", processorTime{100, 1000}, processorTime{100, 1000}, 0},
		{"a reading that failed", processorTime{100, 1000}, processorTime{}, 0},
	} {
		if got := test.before.busyUntil(test.after); math.Abs(got-test.want) > 1e-9 {
			t.Errorf("%s: %v, want %v", test.name, got, test.want)
		}
	}
}

// The real reading: it moves forward, and a processor kept busy shows.
func TestProcessorTimeIsRead(t *testing.T) {
	before := readProcessorTime()
	if before.total == 0 || before.idle > before.total {
		t.Fatalf("%+v", before)
	}
	for until := time.Now().Add(300 * time.Millisecond); time.Now().Before(until); {
	}
	after := readProcessorTime()
	if after.total <= before.total || before.busyUntil(after) == 0 {
		t.Fatalf("no time in use between %+v and %+v", before, after)
	}
	if said := systemLoad(); !strings.HasPrefix(said, "cpu ") || !strings.Contains(said, "memory") {
		t.Fatal(said)
	}
}
