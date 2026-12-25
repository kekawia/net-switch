package usage_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/lines"
	"github.com/kekawia/net-switch/internal/usage"
)

const gb = 1_000_000_000

// phone is one line whose cap somebody changes while its data is counted.
type phone struct {
	t      *testing.T
	usage  *usage.Usage
	cap    *lines.Cap
	total  float64
	moment time.Time
}

func newPhone(t *testing.T, saved string) *phone {
	paris, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Fatal(err)
	}
	p := &phone{t: t, usage: usage.New(paris)}
	if saved != "" {
		p.load(saved)
	}
	return p
}

func (p *phone) load(saved string) {
	var values map[string]any
	if err := json.Unmarshal([]byte(saved), &values); err != nil {
		p.t.Fatal(err)
	}
	p.usage.Load(values)
}

// on moves the clock to noon of a December day; use counts data then.
func (p *phone) on(day int) *phone {
	p.moment = time.Date(2026, 12, day, 12, 0, 0, 0, p.usage.Location)
	return p
}
func (p *phone) use(bytes float64) {
	p.ingest()
	p.total += bytes
	p.ingest()
}
func (p *phone) ingest() []lines.Line {
	line := []lines.Line{{ID: "a1", Cap: p.cap}}
	p.usage.Ingest(line, func(lines.Line) *usage.Counter { return &usage.Counter{RX: p.total} }, nil, p.moment.UnixMilli())
	return line
}
func (p *phone) want(step string, bytes float64, exhausted bool) {
	p.t.Helper()
	line := p.ingest()
	if got := p.usage.Used("a1").Bytes; got != bytes {
		p.t.Errorf("%s: counted %.1f GB, want %.1f", step, got/gb, bytes/gb)
	}
	if got := p.usage.Exhausted(line, p.moment.UnixMilli())["a1"]; got != exhausted {
		p.t.Errorf("%s: used up = %t", step, got)
	}
}

// Until 1.2.4 a cap that was switched off and on again, or whose start day
// changed, began at zero and gave the line its whole cap once more.
func TestCountSurvivesChangingTheCap(t *testing.T) {
	p := newPhone(t, "")
	from15 := &lines.Cap{Bytes: 4 * gb, Period: "month", ResetDay: 15}
	p.on(10).use(6 * gb)
	p.on(20).use(3 * gb)
	p.on(21).use(1 * gb)
	p.want("no cap", 10*gb, false)
	p.cap = from15
	p.want("first cap, from the 15th", 4*gb, true)
	p.cap = nil
	p.want("cap off", 10*gb, false)
	p.cap = from15
	p.want("the same cap on again", 4*gb, true)
	p.cap = &lines.Cap{Bytes: 20 * gb, Period: "month", ResetDay: 1}
	p.want("from the 1st", 10*gb, false)
	p.cap = &lines.Cap{Bytes: 1 * gb, Period: "day"}
	p.want("per day", 1*gb, true)

	// What was used is still there after a restart, and a new period is new.
	saved, err := json.Marshal(p.usage.Saved)
	if err != nil {
		t.Fatal(err)
	}
	next := newPhone(t, string(saved))
	next.cap = from15
	next.on(22).want("after a restart", 4*gb, true)
	next.moment = time.Date(2027, 1, 14, 23, 59, 0, 0, next.usage.Location)
	next.want("the period's last day", 4*gb, true)
	next.moment = time.Date(2027, 1, 15, 0, 1, 0, 0, next.usage.Location)
	next.want("the next period", 0, false)
	next.moment = time.Date(2027, 1, 25, 12, 0, 0, 0, next.usage.Location)
	next.want("later", 0, false)
	if days := next.usage.Days["a1"]; len(days) != 0 {
		t.Errorf("days no period reaches are kept: %v", days)
	}
}

// 1.2.4 saved one number for the period it was in.
func TestCountFrom124(t *testing.T) {
	from15 := &lines.Cap{Bytes: 4 * gb, Period: "month", ResetDay: 15}
	p := newPhone(t, "")
	start := time.Date(2026, 12, 15, 0, 0, 0, 0, p.usage.Location).UnixMilli()
	saved, _ := json.Marshal(map[string]any{"lines": map[string]any{"a1": map[string]any{"bytes": 5 * gb, "periodStart": start}}})
	p.load(string(saved))
	p.cap = from15
	p.on(20).want("after updating", 5*gb, true)
	p.cap = nil
	p.want("cap off", 5*gb, false)
	p.cap = from15
	p.want("cap on again", 5*gb, true)
}

// Windows corrects its clock by a moment now and then. Right after midnight that
// used to begin the count at zero, twice.
func TestCountSurvivesAClockSetBackOverMidnight(t *testing.T) {
	p := newPhone(t, "")
	p.cap = &lines.Cap{Bytes: 4 * gb, Period: "day"}
	midnight := time.Date(2026, 12, 16, 0, 0, 0, 0, p.usage.Location)
	p.moment = midnight.Add(-time.Second)
	p.use(3 * gb)
	p.moment = midnight.Add(time.Second)
	p.use(1 * gb)
	p.want("the new day", 1*gb, false)
	p.moment = midnight.Add(-100 * time.Millisecond)
	p.use(1 * gb)
	p.want("set back into the old day", 4*gb, true)
	p.moment = midnight.Add(2 * time.Second)
	p.want("the new day again", 1*gb, false)
}

// A clock that was wrong by a month and is put right again counts neither
// month's data in the other.
func TestCountIgnoresDaysAfterToday(t *testing.T) {
	p := newPhone(t, "")
	p.on(20).use(3 * gb)
	p.moment = p.moment.AddDate(0, -1, 0)
	p.want("clock set back", 0, false)
	p.on(20).want("clock put right", 3*gb, false)
}
