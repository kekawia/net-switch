//go:build linux

// Package linuxui implements the Linux desktop tray icon, D-Bus notifications,
// and Chromium-app pairing window launcher for Net Switch.
package linuxui

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

// CanConnectSessionBus reports whether a user D-Bus session bus is reachable.
// Uses a private non-shared connection so headless sessions without D-Bus
// degrade cleanly without polluting godbus's package-level singleton.
func CanConnectSessionBus(ctx context.Context) bool {
	if strings.TrimSpace(os.Getenv("DBUS_SESSION_BUS_ADDRESS")) == "" {
		return false
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	bus, err := dbus.ConnectSessionBus(dbus.WithContext(cctx))
	if err != nil {
		return false
	}
	_ = bus.Close()
	return true
}

// HasStatusNotifierWatcher reports whether KDE/Freedesktop StatusNotifierWatcher
// is registered on the session bus.
func HasStatusNotifierWatcher(ctx context.Context) bool {
	if strings.TrimSpace(os.Getenv("DBUS_SESSION_BUS_ADDRESS")) == "" {
		return false
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	bus, err := dbus.ConnectSessionBus(dbus.WithContext(cctx))
	if err != nil {
		return false
	}
	defer bus.Close()

	for _, name := range []string{"org.kde.StatusNotifierWatcher", "org.freedesktop.StatusNotifierWatcher"} {
		var owned bool
		if err := bus.BusObject().CallWithContext(cctx, "org.freedesktop.DBus.NameHasOwner", 0, name).Store(&owned); err == nil && owned {
			return true
		}
	}
	return false
}

const notificationService = "org.freedesktop.Notifications"

// SendNotification delivers a transient freedesktop desktop notification on a
// private session D-Bus connection. If clicked is set, a click calls it.
func SendNotification(ctx context.Context, title, body string, timeoutMS int32, clicked func()) error {
	if strings.TrimSpace(os.Getenv("DBUS_SESSION_BUS_ADDRESS")) == "" {
		return fmt.Errorf("session D-Bus is unavailable")
	}
	// Desktops that ignore the timeout still say when the notification is gone.
	shown, gone := context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond+time.Minute)
	listening := false
	defer func() {
		if !listening {
			gone() // closes the connection
		}
	}()
	bus, err := dbus.ConnectSessionBus(dbus.WithContext(shown))
	if err != nil {
		return fmt.Errorf("connect session D-Bus: %w", err)
	}
	cctx, cancel := context.WithTimeout(shown, 5*time.Second)
	defer cancel()
	actions := []string{}
	signals := make(chan *dbus.Signal, 16)
	if clicked != nil {
		actions = []string{"default", "Open Net Switch"}
		bus.Signal(signals)
		if err := bus.AddMatchSignalContext(cctx, dbus.WithMatchInterface(notificationService)); err != nil {
			return fmt.Errorf("listen for a click on the notification: %w", err)
		}
	}

	var id uint32
	err = bus.Object(notificationService, "/org/freedesktop/Notifications").
		CallWithContext(
			cctx,
			notificationService+".Notify",
			0,
			"Net Switch",
			uint32(0),
			"network-workgroup",
			title,
			body,
			actions,
			map[string]dbus.Variant{"transient": dbus.MakeVariant(true)},
			timeoutMS,
		).Store(&id)
	if err != nil {
		return fmt.Errorf("send desktop notification: %w", err)
	}
	if clicked != nil {
		listening = true
		go func() {
			defer gone()
			awaitClick(signals, id, clicked)
		}()
	}
	return nil
}

// awaitClick waits until the notification is clicked or gone. The channel
// closes with the connection.
func awaitClick(signals <-chan *dbus.Signal, id uint32, clicked func()) {
	for signal := range signals {
		if len(signal.Body) == 0 || signal.Body[0] != id {
			continue
		}
		switch signal.Name {
		case notificationService + ".ActionInvoked":
			clicked()
			return
		case notificationService + ".NotificationClosed":
			return
		}
	}
}
