package flows

import (
	"context"
	"errors"
	"net"

	"github.com/kekawia/net-switch/internal/engine/proxy"
)

// dialFault is what a failed dial says about the line it used.
type dialFault uint8

const (
	// faultLine: the line itself failed, like a missing route or a proxy that
	// doesn't answer.
	faultLine dialFault = iota
	// faultTimeout: nothing answered. The line may be down, or only that server.
	faultTimeout
	// faultUnreachable: the destination has no route or isn't allowed, at once. A
	// router far away or a security program says so about one server, and this PC
	// says so about a line that was lost.
	faultUnreachable
	// faultNone: the destination answered, so the line works.
	faultNone
)

// classifyDialFault separates a line's own failures from those of one
// destination. Torrent apps dial many peers that went offline long ago, and
// those failures say nothing about the line.
func classifyDialFault(err error) dialFault {
	// A proxy error already tells the proxy's own failures from its
	// destinations', and dialing the proxy is dialing the line.
	var pe *proxy.Error
	if errors.As(err, &pe) {
		return faultLine
	}
	for _, refused := range errnoRefused {
		if errors.Is(err, refused) {
			return faultNone
		}
	}
	for _, unreachable := range errnoUnreachable {
		if errors.Is(err, unreachable) {
			return faultUnreachable
		}
	}
	for _, timeout := range errnoTimeout {
		if errors.Is(err, timeout) {
			return faultTimeout
		}
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
		return faultTimeout
	}
	return faultLine
}
