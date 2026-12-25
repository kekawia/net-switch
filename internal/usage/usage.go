package usage

import (
	"math"
	"time"

	"github.com/kekawia/net-switch/internal/lines"
)

const BusyBytesPerSecond = 256 * 1024
const PeakHalfLifeMS = 2 * 60 * 60000

func PeriodStart(cap *lines.Cap, now int64, location *time.Location) int64 {
	date := time.UnixMilli(now).In(location)
	year, month, day := date.Date()
	if cap != nil && cap.Period == "day" {
		return localMidnight(year, month, day, location).UnixMilli()
	}
	reset := 1
	if cap != nil && cap.ResetDay != 0 {
		reset = max(1, min(cap.ResetDay, 28))
	}
	start := localMidnight(year, month, reset, location)
	if start.UnixMilli() > now {
		start = localMidnight(year, month-1, reset, location)
	}
	return start.UnixMilli()
}

// JS Date chooses the earlier instant in a fold and the pre-gap offset in a
// gap. Go time.Date makes no such guarantee. Enumerate the offsets around the
// wall date, keeping the earliest exact match or the first wall time after it.
func localMidnight(year int, month time.Month, day int, loc *time.Location) time.Time {
	wall := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	var exact, after time.Time
	var afterWall time.Time
	for hours := -48; hours <= 48; hours += 6 {
		_, offset := wall.Add(time.Duration(hours) * time.Hour).In(loc).Zone()
		candidate := wall.Add(-time.Duration(offset) * time.Second)
		local := candidate.In(loc)
		y, m, d := local.Date()
		h, min, sec := local.Clock()
		w := time.Date(y, m, d, h, min, sec, 0, time.UTC)
		if w.Equal(wall) && (exact.IsZero() || candidate.Before(exact)) {
			exact = candidate
		}
		if w.After(wall) && (after.IsZero() || w.Before(afterWall)) {
			after, afterWall = candidate, w
		}
	}
	if !exact.IsZero() {
		return exact
	}
	return after
}

type Entry struct {
	Bytes       float64 `json:"bytes"`
	PeriodStart float64 `json:"periodStart"`
}
type Counter struct {
	RX float64 `json:"rx"`
	TX float64 `json:"tx"`
}
type Saved struct {
	// Lines holds what each line used since its cap's period began, or since the
	// first of the month without a cap.
	Lines map[string]Entry `json:"lines"`
	// Days holds each line's bytes per day, by local date, as far back as a
	// period can reach. Lines is summed up from it, so a cap that is changed or
	// switched off and on again still knows what was used before. Android counts
	// its data cycles the same way.
	Days  map[string]map[string]float64 `json:"days,omitempty"`
	Peaks map[string]float64            `json:"peaks"`
	// Routed holds the engine's exact per-app and per-line bytes (spec §5.10).
	// It is absent while the temporary adapter is the engine, so that record
	// keeps its 0.3.x shape. Caps keep counting the whole adapter.
	Routed *Routed `json:"routed,omitempty"`
	// PeaksTimed says Peaks come from readings timed where they were taken
	// (TimePeaks). Absent, as in 0.3.x records, until such a reading arrives.
	PeaksTimed bool `json:"peaksTimed,omitempty"`
	// PeakSSIDs remembers which Wi-Fi network each line's peak was learned on,
	// so moving to a different Wi-Fi network forgets the old network's speed.
	PeakSSIDs map[string]string `json:"peakSsids,omitempty"`
}
type Usage struct {
	Saved
	Counters map[string]Counter
	PeakAt   map[string]int64
	Location *time.Location
}

func New(location *time.Location) *Usage {
	return &Usage{Saved: Saved{Lines: map[string]Entry{}, Peaks: map[string]float64{}}, Counters: map[string]Counter{}, PeakAt: map[string]int64{}, Location: location}
}
func finite(n float64) bool { return !math.IsNaN(n) && !math.IsInf(n, 0) }

// keptDays reaches back over the longest period, a month of 31 days.
const keptDays = 32

func localDate(at int64, location *time.Location) string {
	return time.UnixMilli(at).In(location).Format(time.DateOnly)
}

// DaysOf returns a line's bytes per day, to read and to add to. A record from
// 1.2.4 or before only knows its period's total, which goes on the day that
// period began.
func (s *Saved) DaysOf(id string, location *time.Location) map[string]float64 {
	days := s.Days[id]
	if days == nil {
		days = map[string]float64{}
		if entry := s.Lines[id]; entry.Bytes > 0 {
			days[localDate(int64(entry.PeriodStart), location)] = entry.Bytes
		}
		if s.Days == nil {
			s.Days = map[string]map[string]float64{}
		}
		s.Days[id] = days
	}
	return days
}

func (u *Usage) Load(saved map[string]any) {
	if items, ok := saved["days"].(map[string]any); ok {
		for id, v := range items {
			days, _ := v.(map[string]any)
			for day, v := range days {
				bytes, ok := v.(float64)
				if _, err := time.Parse(time.DateOnly, day); err != nil || !ok || !finite(bytes) || bytes <= 0 {
					continue
				}
				if u.Days == nil {
					u.Days = map[string]map[string]float64{}
				}
				if u.Days[id] == nil {
					u.Days[id] = map[string]float64{}
				}
				u.Days[id][day] = bytes
			}
		}
	}
	if items, ok := saved["lines"].(map[string]any); ok {
		for id, v := range items {
			m, ok := v.(map[string]any)
			if !ok {
				continue
			}
			bytes, b := m["bytes"].(float64)
			start, s := m["periodStart"].(float64)
			if b && s && finite(bytes) && finite(start) {
				u.Lines[id] = Entry{math.Max(0, bytes), start}
			}
		}
	}
	if items, ok := saved["peaks"].(map[string]any); ok {
		for id, v := range items {
			if n, ok := v.(float64); ok && finite(n) && n > 0 {
				u.Peaks[id] = n
			}
		}
	}
	u.PeaksTimed, _ = saved["peaksTimed"].(bool)
	if items, ok := saved["peakSsids"].(map[string]any); ok {
		for id, v := range items {
			if s, ok := v.(string); ok && s != "" {
				if u.PeakSSIDs == nil {
					u.PeakSSIDs = map[string]string{}
				}
				u.PeakSSIDs[id] = s
			}
		}
	}
}

// NoteSSID records the Wi-Fi network name a line is currently on. When the
// line joins a different Wi-Fi network, its stored peak is cleared so Auto
// shares and download spreading learn the new network's speed instead of
// holding on to an older faster network's peak for hours.
func (u *Usage) NoteSSID(id, ssid string) bool {
	if id == "" || ssid == "" {
		return false
	}
	if u.PeakSSIDs == nil {
		u.PeakSSIDs = map[string]string{}
	}
	prev := u.PeakSSIDs[id]
	u.PeakSSIDs[id] = ssid
	if prev == "" || prev == ssid {
		return false
	}
	delete(u.Peaks, id)
	delete(u.PeakAt, id)
	return true
}

// TimePeaks is called when line readings start carrying the time they were
// taken. Peaks recorded before were timed by their arrival, which a busy PC
// delays and bunches, so they can be several times too high (2026-11-23: a
// cable stored at 31 MB/s while doing 1.2 MB/s took Auto's shares to 90/10).
// They are dropped once and learned again. It reports whether any were.
func (u *Usage) TimePeaks() bool {
	if u.PeaksTimed {
		return false
	}
	u.PeaksTimed = true
	dropped := len(u.Peaks) > 0
	u.Peaks, u.PeakAt = map[string]float64{}, map[string]int64{}
	return dropped
}
func (u *Usage) KeepOnly(ids []string) {
	keep := map[string]bool{}
	for _, id := range ids {
		keep[id] = true
	}
	for id := range u.Lines {
		if !keep[id] {
			delete(u.Lines, id)
		}
	}
	for id := range u.Days {
		if !keep[id] {
			delete(u.Days, id)
		}
	}
	for id := range u.Peaks {
		if !keep[id] {
			delete(u.Peaks, id)
		}
	}
	for id := range u.Counters {
		if !keep[id] {
			delete(u.Counters, id)
		}
	}
	for id := range u.PeakAt {
		if !keep[id] {
			delete(u.PeakAt, id)
		}
	}
	for id := range u.PeakSSIDs {
		if !keep[id] {
			delete(u.PeakSSIDs, id)
		}
	}
	if len(u.PeakSSIDs) == 0 {
		u.PeakSSIDs = nil
	}
}
func (u *Usage) Ingest(items []lines.Line, counterOf func(lines.Line) *Counter, rateOf func(lines.Line) *float64, now int64) {
	today := localDate(now, u.Location)
	for _, line := range items {
		days := u.DaysOf(line.ID, u.Location)
		counter := counterOf(line)
		if counter != nil {
			if before, ok := u.Counters[line.ID]; ok {
				rx, tx := counter.RX-before.RX, counter.TX-before.TX
				if rx < 0 {
					rx = counter.RX
				}
				if tx < 0 {
					tx = counter.TX
				}
				if rx+tx > 0 {
					days[today] += rx + tx
				}
			}
			u.Counters[line.ID] = *counter
		}
		start := PeriodStart(line.Cap, now, u.Location)
		first, oldest := localDate(start, u.Location), localDate(now-keptDays*24*60*60000, u.Location)
		entry := Entry{PeriodStart: float64(start)}
		for day, bytes := range days {
			// A day after today comes from a clock that was set back.
			if day >= first && day <= today {
				entry.Bytes += bytes
			} else if day < oldest {
				delete(days, day)
			}
		}
		u.Lines[line.ID] = entry
		if rateOf != nil {
			u.NotePeak(line.ID, rateOf(line), now)
		}
	}
}
func (u *Usage) NotePeak(id string, rate *float64, now int64) {
	if rate == nil || !finite(*rate) || *rate < BusyBytesPerSecond {
		delete(u.PeakAt, id)
		return
	}
	step := int64(0)
	if before, ok := u.PeakAt[id]; ok {
		step = min(now-before, 5000)
	}
	u.PeakAt[id] = now
	u.Peaks[id] = math.Max(*rate, float64(u.Peaks[id]*fade(float64(step)/PeakHalfLifeMS)))
}
func (u *Usage) Used(id string) *Entry {
	v, ok := u.Lines[id]
	if !ok {
		return nil
	}
	return &v
}
func (u *Usage) Exhausted(items []lines.Line, now int64) map[string]bool {
	result := map[string]bool{}
	for _, line := range items {
		if line.Cap == nil {
			continue
		}
		entry, ok := u.Lines[line.ID]
		if ok && entry.PeriodStart == float64(PeriodStart(line.Cap, now, u.Location)) && entry.Bytes >= line.Cap.Bytes {
			result[line.ID] = true
		}
	}
	return result
}
func (u *Usage) AutoWeights(items []lines.Line) map[string]float64 {
	sum, count := 0.0, 0
	for _, line := range items {
		if u.Peaks[line.ID] > 0 {
			sum += u.Peaks[line.ID]
			count++
		}
	}
	fallback := 1.0
	if count > 0 {
		fallback = sum / float64(count)
	}
	result := map[string]float64{}
	for _, line := range items {
		result[line.ID] = fallback
		if u.Peaks[line.ID] > 0 {
			result[line.ID] = u.Peaks[line.ID]
		}
	}
	return result
}
