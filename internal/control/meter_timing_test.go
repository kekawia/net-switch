package control

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/usage"
)

func timedMeters(rx int, at int64) []byte {
	return []byte(fmt.Sprintf(`{"adapters":[{"alias":"Ethernet","rx":%d,"tx":0}],"at":%d}`, rx, at))
}

// 2026-11-23: a busy PC delayed meter readings and delivered them back to
// back, so one second of traffic was divided by the 0.2 s floor and the cable
// was stored at 31 MB/s while doing 1.2 MB/s.
func TestMeterRateUsesWhenReadingsWereTaken(t *testing.T) {
	c, _, clock, _ := testCore(t, map[string]any{"lines": testLines()})
	c.HelperLine(timedMeters(0, 5000))
	clock.advance(200) // taken a second apart, arrived 0.2 s apart
	c.HelperLine(timedMeters(1_000_000, 6000))
	if got := c.meters["Ethernet"].rate.Down; got != 1_000_000 {
		t.Fatalf("rate %.0f B/s, want 1000000 from the one second between readings", got)
	}
	clock.advance(1000) // the same reading again: no new interval
	c.HelperLine(timedMeters(1_000_000, 6000))
	if got := c.meters["Ethernet"].rate.Down; got != 1_000_000 {
		t.Fatalf("a repeated reading changed the rate to %.0f", got)
	}
	// Readings without a time (0.3.x helpers, recorded traces) keep the
	// arrival interval and its 0.2 s floor.
	clock.advance(100)
	c.HelperLine([]byte(`{"adapters":[{"alias":"Ethernet","rx":2000000,"tx":0}]}`))
	if got := c.meters["Ethernet"].rate.Down; got != 5_000_000 {
		t.Fatalf("untimed rate %.0f B/s, want the legacy 5000000", got)
	}
}

func TestFirstTimedReadingForgetsArrivalTimedPeaksOnce(t *testing.T) {
	c, _, _, files := testCore(t, map[string]any{"lines": testLines()})
	c.usage.Peaks["a1"], c.usage.Peaks["b2"] = 32388274, 5242090
	c.HelperLine([]byte(`{"adapters":[{"alias":"Ethernet","rx":0,"tx":0}]}`))
	if len(c.usage.Peaks) != 2 {
		t.Fatal("an untimed reading reset the peaks")
	}
	c.HelperLine(timedMeters(0, 5000))
	if len(c.usage.Peaks) != 0 || !c.usage.PeaksTimed {
		t.Fatalf("peaks kept: %v timed=%v", c.usage.Peaks, c.usage.PeaksTimed)
	}
	weights := c.usage.AutoWeights(c.itemsLocked())
	if weights["a1"] != weights["b2"] {
		t.Fatal("Auto shares not equal while the lines learn their speeds again", weights)
	}
	c.usage.Peaks["a1"] = 1_200_000
	c.HelperLine(timedMeters(0, 6000))
	if c.usage.Peaks["a1"] != 1_200_000 {
		t.Fatal("a later timed reading dropped timed peaks")
	}
	forgot := 0
	for _, line := range files.logs {
		if strings.Contains(line, "forgot the lines' top speeds") {
			forgot++
		}
	}
	if forgot != 1 {
		t.Fatalf("reset logged %d times", forgot)
	}
}

// The problem report shows what Auto combining weighs lines by, so a wrong
// top speed is visible without reading an admin-only file.
func TestCombineFactsShowSpeedsAndShares(t *testing.T) {
	c, _, _, _ := testCore(t, map[string]any{"lines": testLines(), "combine": true, "combineMode": "auto"})
	c.adapters = []map[string]any{{"alias": "Ethernet", "ipv4s": []any{"192.0.2.1"}}, {"alias": "Wi-Fi", "ipv4s": []any{"192.0.2.2"}}}
	c.routes = []map[string]any{{"interfaceAddress": "192.0.2.1"}, {"interfaceAddress": "192.0.2.2"}}
	c.routesAt = c.now()
	c.usage.Peaks["a1"] = 31 << 20
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	facts := map[string]string{}
	for _, f := range c.CombineFacts() {
		facts[f[0]] = f[1]
	}
	if facts["Combine"] != "on, auto" || facts["Line top speeds"] != "Ethernet 31.00 MB/s, Wi-Fi not measured yet (readings timed by arrival, which can read high)" || !strings.Contains(facts["New Shared connections split"], "Ethernet ") {
		t.Fatalf("facts: %q", facts)
	}
	c.HelperLine(timedMeters(0, 5000))
	for _, f := range c.CombineFacts() {
		if f[0] == "Line top speeds" && f[1] != "Ethernet not measured yet, Wi-Fi not measured yet (timed readings)" {
			t.Fatalf("after the reset: %q", f[1])
		}
	}
}

func TestUsageMergeNeverMixesArrivalTimedPeaks(t *testing.T) {
	saved := func(peak float64, timed bool) usage.Saved {
		s := emptyUsageSaved()
		s.Peaks["a1"], s.PeaksTimed = peak, timed
		return s
	}
	if got := mergeUsage(saved(32388274, false), saved(1_200_000, true), nil, time.UTC); got.Peaks["a1"] != 1_200_000 || !got.PeaksTimed {
		t.Fatal("the old file brought back a dropped peak", got.Peaks)
	}
	if got := mergeUsage(saved(2_000_000, true), saved(9_000_000, false), nil, time.UTC); got.Peaks["a1"] != 2_000_000 || !got.PeaksTimed {
		t.Fatal("arrival-timed peaks replaced timed ones", got.Peaks)
	}
	if got := mergeUsage(saved(3_000_000, true), saved(1_000_000, true), nil, time.UTC); got.Peaks["a1"] != 3_000_000 {
		t.Fatal("timed peaks no longer merge by the higher one", got.Peaks)
	}
}

// Local LAN transfers cross the hardware adapter without entering Net Switch.
// Peaks must come from sustained routed internet speeds so a 60 MB/s LAN copy
// or a 1-second burst never skews Auto shares or disables download spreading.
func TestPeaksIgnoreLANTrafficBurstsAndResetOnWiFiNetworkChange(t *testing.T) {
	d := startDownload(t, map[string]any{"combineMode": "auto"})

	// A 60 MB/s LAN copy on Ethernet alone (no routed traffic) leaves Peaks empty.
	for i := range 5 {
		d.rx["Ethernet"] += 60_000_000
		d.c.HelperLine(timedMeters(int(d.rx["Ethernet"]), int64(5000+i*1000)))
		d.clock.advance(1000)
		if err := d.c.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if got := d.c.usage.Peaks["a1"]; got != 0 {
		t.Fatalf("LAN copy inflated cable peak to %.0f B/s, want 0", got)
	}

	// A 1-second 20 MB/s routed spike followed by 2 MB/s steady download records
	// only the sustained 2 MB/s rate (not the 1-second spike).
	d.open("a1", 1, 20_000_000)
	d.wait(1)
	d.flows[0].rate = 2_000_000
	d.wait(4)
	if got := d.c.usage.Peaks["a1"]; got < 1_900_000 || got > 2_100_000 {
		t.Fatalf("cable peak after spike + steady 2 MB/s = %.0f B/s, want ~2000000", got)
	}
	// When the line slows down to 500 KB/s sustained, PeakAt stays intact across
	// polls so the stored peak fades toward the new speed instead of freezing.
	beforeFade := d.c.usage.Peaks["a1"]
	d.flows[0].rate = 500_000
	d.wait(30)
	if afterFade := d.c.usage.Peaks["a1"]; afterFade >= beforeFade {
		t.Fatalf("cable peak did not fade after 30s at 500 KB/s: before=%.0f after=%.0f", beforeFade, afterFade)
	}

	// Moving Wi-Fi from a fast home SSID to a slower hotel SSID clears Wi-Fi's
	// stored peak, and mergeUsage never brings back the old SSID's peak.
	d.c.mu.Lock()
	d.c.usage.Peaks["b2"] = 50_000_000
	d.c.mu.Unlock()
	applySSID := func(ssid string) {
		t.Helper()
		network := map[string]any{
			"readAt": float64(d.clock.Now().UnixMilli()),
			"adapters": []any{
				map[string]any{"alias": "Ethernet", "status": "Up", "gateway": "192.0.2.254", "ipv4s": []any{"192.0.2.1"}},
				map[string]any{"alias": "Wi-Fi", "status": "Up", "ssid": ssid, "gateway": "192.0.2.253", "ipv4s": []any{"192.0.2.2"}},
			},
			"defaultRoutes": []any{map[string]any{"interfaceAddress": "192.0.2.1"}, map[string]any{"interfaceAddress": "192.0.2.2"}},
		}
		if err := d.c.ApplyNetwork(context.Background(), network, d.c.generation, d.c.networkIssued.Add(1)); err != nil {
			t.Fatal(err)
		}
	}
	applySSID("HomeWiFi")
	if got := d.c.usage.Peaks["b2"]; got != 50_000_000 {
		t.Fatalf("first SSID observation dropped peak: %.0f", got)
	}
	applySSID("HotelWiFi")
	if got := d.c.usage.Peaks["b2"]; got != 0 || d.c.usage.PeakSSIDs["b2"] != "HotelWiFi" {
		t.Fatalf("SSID change kept stale peak: peak=%.0f ssid=%q", got, d.c.usage.PeakSSIDs["b2"])
	}
	oldSaved := emptyUsageSaved()
	oldSaved.PeaksTimed = true
	oldSaved.Peaks["b2"] = 50_000_000
	oldSaved.PeakSSIDs = map[string]string{"b2": "HomeWiFi"}
	recentSaved := emptyUsageSaved()
	recentSaved.PeaksTimed = true
	recentSaved.Peaks["b2"] = 3_000_000
	recentSaved.PeakSSIDs = map[string]string{"b2": "HotelWiFi"}
	merged := mergeUsage(oldSaved, recentSaved, nil, time.UTC)
	if merged.Peaks["b2"] != 3_000_000 || merged.PeakSSIDs["b2"] != "HotelWiFi" {
		t.Fatalf("mergeUsage mixed peaks across Wi-Fi SSIDs: %+v", merged)
	}
}
