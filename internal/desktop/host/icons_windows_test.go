//go:build windows

package host

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/png"
	"slices"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/desktop"
)

// The panel's pictures come one at a time, once each; one that can't be
// loaded doesn't hold up the others and isn't asked for again right away.
func TestAppIcons(t *testing.T) {
	var raw bytes.Buffer
	if err := png.Encode(&raw, image.NewNRGBA(image.Rect(0, 0, 32, 32))); err != nil {
		t.Fatal(err)
	}
	asked := make(chan string, 8)
	landed := make(chan struct{}, 8)
	icons := newAppIcons(func(_ context.Context, key string) ([]byte, error) {
		asked <- key
		switch key {
		case "gone":
			return nil, errors.New("HTTP 404: Not found")
		case "broken":
			return []byte("not a picture"), nil
		}
		return raw.Bytes(), nil
	}, func() { landed <- struct{}{} })

	apps := func() []desktop.FlyoutApp {
		return []desktop.FlyoutApp{
			{Name: "Plain", Key: "plain"},
			{Name: "Gone", Key: "gone", HasIcon: true},
			{Name: "Broken", Key: "broken", HasIcon: true},
			{Name: "Steam", Key: "steam", HasIcon: true},
		}
	}
	// The panel gets a new view every second; each starts the next fetch.
	deadline := time.Now().Add(5 * time.Second)
	for len(landed) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no icon arrived")
		}
		icons.attach(apps())
		time.Sleep(time.Millisecond)
	}
	shown := apps()
	for range 3 {
		icons.attach(shown)
	}
	if shown[0].Icon != nil || shown[1].Icon != nil || shown[2].Icon != nil || shown[3].Icon == nil {
		t.Errorf("icons shown: %v", shown)
	}
	close(asked)
	var order []string
	for key := range asked {
		order = append(order, key)
	}
	if want := []string{"gone", "broken", "steam"}; !slices.Equal(order, want) {
		t.Errorf("asked for %q, want %q", order, want)
	}
}
