package lifecycle

import (
	"testing"
	"time"
)

func TestLoadIsReadFromTheKernelsLines(t *testing.T) {
	idle, total := processorTime("cpu  100 20 30 4000 50 6 7 8 9 10\n")
	if idle != 4050 || total != 4221 {
		t.Fatal("processor time", idle, total)
	}
	for line, want := range map[string]time.Duration{
		"some avg10=91.23 avg60=48.11 avg300=13.20 total=42743633\n": 42743633 * time.Microsecond,
		"full avg10=0.00 avg60=0.00 avg300=0.00 total=5\n":           0,
		"": 0, // a kernel without it
	} {
		if got := memoryWait(line); got != want {
			t.Errorf("%q: %s, want %s", line, got, want)
		}
	}
}
