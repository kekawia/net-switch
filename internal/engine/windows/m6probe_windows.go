//go:build windows

package winengine

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"github.com/kekawia/net-switch/internal/engine/tcp"
)

// m6Probe logs the TUN ring, the output link and every open TCP flow once a
// second. Diagnostic for the ARM64 download freeze; probe branch only.
func m6Probe(ctx context.Context, r *Runtime) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		s, ok := r.Engine.Stats().(map[string]any)
		if !ok {
			continue
		}
		out := map[string]any{"wintun": r.routes.TunStats()}
		for _, k := range []string{"tunDropped", "tunDropped.tcpData", "tunDropped.tcpControl", "tunQueued", "tunPeakQueued",
			"tcpSegmentsSent", "tcpRetransmits", "tcpRTOs", "tcpSACKRecoveries", "tcpSpuriousRTOs", "transportDropped",
			"tcpRelayBytes", "tcpFlowsOmitted"} {
			if v, ok := s[k]; ok {
				out[k] = v
			}
		}
		if flows, ok := s["tcpFlows"].([]tcp.Diagnostic); ok {
			var live []map[string]any
			for _, f := range flows {
				if f.State == "TIME-WAIT" || f.State == "CLOSED" {
					continue
				}
				live = append(live, map[string]any{"src": f.Source, "dst": f.Destination, "st": f.State, "down": f.Down, "up": f.Up,
					"rttUs": f.RTT / 1e3, "rtoMs": f.RTO / 1e6, "retx": f.Retransmits, "fast": f.FastRetransmits, "rtos": f.RTOs,
					"cc": f.CongestionState, "cwnd": f.CongestionWindow, "sndBuf": f.SendBytes, "rcvBuf": f.ReceiveBytes,
					"sndGrant": f.SendGrant, "zeroWnd": f.ZeroReceiveWindow, "sendFail": f.SendFailures, "relayClosed": f.RelayClosed,
					"segIn": f.SegmentsReceived, "segOut": f.SegmentsSent, "wnd": f.PeerWindow, "mss": f.MSS, "inflight": f.Inflight,
					"outst": f.Outstanding, "wscale": f.PeerScale})
			}
			out["flows"] = live
		}
		if b, err := json.Marshal(out); err == nil {
			log.Printf("M6PROBE %s", b)
		}
	}
}
