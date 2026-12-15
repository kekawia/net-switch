//go:build windows

package host

import (
	"bytes"
	"context"
	"image"
	"image/png"
	"sync"
	"time"

	"github.com/kekawia/net-switch/internal/desktop"
)

// iconRetry is how long an app keeps its letter after its icon failed to load.
const iconRetry = 30 * time.Second

// appIcons keeps the apps' own pictures for the tray panel. Each is fetched
// from Net Switch once, when the app first shows, one at a time.
type appIcons struct {
	fetch func(ctx context.Context, key string) ([]byte, error)
	// landed runs after a picture arrived, outside the lock.
	landed func()

	mu     sync.Mutex
	images map[string]image.Image
	failed map[string]time.Time
	busy   bool
}

func newAppIcons(fetch func(context.Context, string) ([]byte, error), landed func()) *appIcons {
	return &appIcons{
		fetch:  fetch,
		landed: landed,
		images: map[string]image.Image{},
		failed: map[string]time.Time{},
	}
}

// attach gives the apps the pictures there are and starts fetching one that
// is missing. The next attach goes on with the one after it.
func (a *appIcons) attach(apps []desktop.FlyoutApp) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range apps {
		key := apps[i].Key
		if !apps[i].HasIcon {
			continue
		}
		if img, ok := a.images[key]; ok {
			apps[i].Icon = img
		} else if !a.busy && time.Since(a.failed[key]) > iconRetry {
			a.busy = true
			go a.load(key)
		}
	}
}

func (a *appIcons) load(key string) {
	raw, err := a.fetch(context.Background(), key)
	var img image.Image
	if err == nil {
		img, err = png.Decode(bytes.NewReader(raw))
	}
	a.mu.Lock()
	a.busy = false
	if err != nil {
		a.failed[key] = time.Now()
	} else {
		a.images[key] = img
	}
	a.mu.Unlock()
	if err == nil {
		a.landed()
	}
}
