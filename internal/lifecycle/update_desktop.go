package lifecycle

import (
	"context"
	"errors"
	"time"

	"github.com/kekawia/net-switch/internal/localipc"
)

// updateDesktopWait is how long an updater works on starting the owner's
// desktop again. A desktop that lost Control during a slow update can be in
// its longest pause, so this outlasts it. It stays under the 45 s an uninstall
// waits for the update lock, which the updater holds meanwhile.
const updateDesktopWait = desktopRetryMax + 10*time.Second

func requestUpdateDesktopRestart(_ context.Context, operation string) error {
	ctx, cancel := context.WithTimeout(context.Background(), updateDesktopWait)
	defer cancel()
	// Control closes the updater's connection after 10 quiet seconds, so the
	// waiting is done here, in short calls.
	if err := waitUpdateDesktop(ctx, 0); err != nil {
		return err
	}
	var reply struct {
		PreviousPID uint32 `json:"previousPID"`
	}
	if err := callControl(ctx, map[string]any{"method": "desktop-restart", "key": operation}, &reply); err != nil {
		return err
	}
	return waitUpdateDesktop(ctx, reply.PreviousPID)
}

// waitUpdateDesktop returns once a desktop other than previous is connected.
func waitUpdateDesktop(ctx context.Context, previous uint32) error {
	for {
		var status struct {
			DesktopPID uint32 `json:"desktopPID"`
		}
		if err := callControl(ctx, map[string]any{"method": "status"}, &status); err != nil {
			return err
		}
		if status.DesktopPID != 0 && status.DesktopPID != previous {
			return nil
		}
		if localipc.Pause(ctx, 100*time.Millisecond) != nil {
			return errors.New("the desktop did not connect")
		}
	}
}

func callControl(ctx context.Context, request map[string]any, reply any) error {
	rpc, err := ConnectStatus(ctx)
	if err != nil {
		return err
	}
	defer rpc.Close()
	return rpc.Call(ctx, request, reply)
}
