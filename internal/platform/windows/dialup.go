package winplatform

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	js "github.com/kekawia/net-switch/internal/jsvalue"
)

// dialups keeps what kind of connection each open dial-up connection is, by
// its name, which is also its adapter's.
type dialups struct {
	mu    sync.Mutex
	open  []string
	kinds map[string]any
	again time.Time // when to ask once more after no answer
}

// sortDialups tells PPPoE, an internet connection that the PC dials itself,
// from VPNs over another connection. The network reader takes both for VPNs:
// only Windows' dial-up service knows, and its library doesn't load with the
// reader's few rights. So another worker asks it, once for each connection.
// Every other kind stays a VPN, and so does one without an answer: taking a VPN
// for an ordinary line could let apps out next to it.
func (s *System) sortDialups(ctx context.Context, reading map[string]any) {
	vpns := arrayValue(reading["vpnAdapters"])
	var open []string
	for _, v := range vpns {
		if a := js.Object(v); a["dialup"] == true {
			open = append(open, fmt.Sprintf("%v %v", a["alias"], a["index"]))
		}
	}
	if len(open) == 0 {
		return
	}
	s.dialups.mu.Lock()
	defer s.dialups.mu.Unlock()
	if again := s.dialups.again; !slices.Equal(open, s.dialups.open) || !again.IsZero() && time.Now().After(again) {
		kinds, err := s.Workers.Once(ctx, "dialup-kinds", nil)
		s.dialups.open, s.dialups.kinds, s.dialups.again = open, js.Object(kinds), time.Time{}
		if err != nil {
			s.dialups.again = time.Now().Add(time.Minute)
			if s.Workers.Log != nil {
				s.Workers.Log(fmt.Errorf("dial-up connections count as VPNs for now: %w", err))
			}
		}
	}
	pppoe := map[any]bool{}
	reading["vpnAdapters"] = slices.DeleteFunc(vpns, func(v any) bool {
		a := js.Object(v)
		if a["dialup"] == true && strings.EqualFold(js.Text(s.dialups.kinds[js.Text(a["alias"])]), "PPPoE") {
			pppoe[a["alias"]] = true
		}
		return pppoe[a["alias"]]
	})
	for _, v := range arrayValue(reading["adapters"]) {
		if a := js.Object(v); pppoe[a["alias"]] {
			a["dialled"], a["virtual"] = true, false
		}
	}
}

// sortedNetwork is emit for the network reader's lines, with their dial-up
// connections sorted.
func (s *System) sortedNetwork(ctx context.Context, emit func([]byte)) func([]byte) {
	return func(line []byte) {
		var reading map[string]any
		if bytes.Contains(line, []byte(`"dialup":true`)) && json.Unmarshal(line, &reading) == nil {
			s.sortDialups(ctx, reading)
			if sorted, err := json.Marshal(reading); err == nil {
				line = sorted
			}
		}
		emit(line)
	}
}
