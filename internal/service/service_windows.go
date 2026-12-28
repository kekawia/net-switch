package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

type handler struct {
	name  string
	run   Program
	err   error
	power func(*EventQueue) (func(), error)
	warn  func(string, error)
}

func ReportError(name string, err error) {
	log, openErr := eventlog.Open(name)
	if openErr == nil {
		defer log.Close()
		_ = log.Error(1, err.Error())
	}
	fmt.Fprintln(os.Stderr, name+":", err)
}

func reportWarning(name string, err error) {
	log, openErr := eventlog.Open(name)
	if openErr == nil {
		defer log.Close()
		_ = log.Warning(2, err.Error())
	}
	fmt.Fprintln(os.Stderr, name+":", err)
}

// ReportChange notes something that was changed about Windows itself, where
// whoever looks after the PC would look for it.
func ReportChange(name, what string) {
	log, err := eventlog.Open(name)
	if err != nil {
		return
	}
	defer log.Close()
	_ = log.Info(3, what)
}

func (h *handler) Execute(_ []string, requests <-chan svc.ChangeRequest, updates chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	ctx, events := eventContext(ctx)
	if h.power != nil {
		// The callback adds Modern Standby transitions. Without it the
		// service manager's power events still arrive, so routing is not
		// worth losing over the missing subscription.
		if unregister, err := h.power(events); err != nil {
			if h.warn != nil {
				h.warn(h.name, fmt.Errorf("power notification subscription failed; using service manager power events only: %w", err))
			}
		} else {
			defer unregister()
		}
	}
	status := svc.Status{State: svc.StartPending, WaitHint: 30000}
	updates <- status
	ready := make(chan struct{})
	result := make(chan error, 1)
	var once sync.Once
	go func() { result <- h.run(ctx, func() { once.Do(func() { close(ready) }) }) }()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var overrun <-chan time.Time
	restart := false
	stopping := func(cause error) {
		status = svc.Status{State: svc.StopPending, WaitHint: 30000}
		updates <- status
		cancel(cause)
		restart = restart || cause == ErrRestart
		if overrun == nil {
			overrun = time.After(stopOverrun)
		}
	}
	for {
		select {
		case <-ready:
			ready = nil
			status = svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPowerEvent | svc.AcceptSessionChange}
			updates <- status
		case <-overrun:
			reportStopOverrun(h.name, h.warn)
			h.err = fmt.Errorf("service stop overran %s", stopOverrun)
			// Both services restart on any failed exit (Install). A
			// requested stop (an update, an uninstall, a shutdown) must stay
			// stopped, so it ends clean; an overrun restart ends failed, so the
			// service manager still restarts it.
			if restart {
				return true, 1
			}
			return false, 0
		case request := <-requests:
			switch request.Cmd {
			case svc.Stop:
				stopping(nil)
			case svc.Shutdown:
				stopping(ErrSystemShutdown)
			case svc.Cmd(128):
				stopping(ErrRestart)
			case svc.PowerEvent:
				publishPowerEvent(events, request.EventType)
			case svc.SessionChange:
				// EventData belongs to a callback that has already returned.
				events.Publish(Event{SessionChanged: true, Logoff: request.EventType == 6})
			case svc.Interrogate:
				updates <- status
			}
		case <-ticker.C:
			if status.State == svc.StartPending || status.State == svc.StopPending {
				status.CheckPoint++
				updates <- status
			}
		case h.err = <-result:
			if h.err != nil {
				return true, uint32(ExitCode(h.err))
			}
			return false, 0
		}
	}
}

// stopOverrun bounds a stop. While stopping, Execute reports progress every
// second, so the service manager never gives up on its own: a program that
// never returned kept an update, an uninstall or a shutdown waiting forever.
// Twice on 2026-11-27 CI's ARM64 installer test waited 90 minutes on Control,
// whose own shutdown steps are bounded at 25 seconds. Past this bound the
// goroutines go to the program's log and the event log, and the process
// exits, which Control and the engine already survive as a crash.
var stopOverrun = 60 * time.Second

func reportStopOverrun(name string, warn func(string, error)) {
	message := fmt.Sprintf("service stop overran %s; exiting. Goroutines:\n%s", stopOverrun, goroutineDump())
	// The program's log can be held by the very goroutine that is stuck, so it
	// gets a few seconds and never delays the exit further.
	if report := stopOverrunReport.Load(); report != nil {
		written := make(chan struct{})
		go func() { (*report)(message); close(written) }()
		select {
		case <-written:
		case <-time.After(5 * time.Second):
		}
	}
	if warn != nil {
		// The event log keeps a bounded message; the program's log has it all.
		warn(name, errors.New(message[:min(len(message), 16<<10)]))
	}
}

// goroutineDump is every goroutine's stack, at most 8 MiB of it.
func goroutineDump() string {
	for size := 1 << 20; ; size *= 2 {
		buf := make([]byte, size)
		if n := runtime.Stack(buf, true); n < size || size >= 8<<20 {
			return string(buf[:n])
		}
	}
}

func RequestRestart(ctx context.Context, name string) error {
	s, err := open(name, windows.SERVICE_USER_DEFINED_CONTROL)
	if err != nil {
		return err
	}
	defer s.Close()
	_, err = s.Control(svc.Cmd(128))
	return err
}
func Run(name string, program Program) error {
	ok, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("service mode must be started by the Windows service manager")
	}
	h := &handler{name: name, run: program, power: registerPowerEvents, warn: reportWarning}
	if err := svc.Run(name, h); err != nil {
		return err
	}
	return h.err
}
func open(name string, rights uint32) (*mgr.Service, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(m)
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := windows.OpenService(m, n, rights)
	if err != nil {
		return nil, err
	}
	return &mgr.Service{Name: name, Handle: h}, nil
}
func Query(name string) (Status, error) {
	s, err := open(name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return Status{}, err
	}
	defer s.Close()
	state, err := s.Query()
	out := Status{PID: state.ProcessId, Running: state.State == svc.Running, Stopped: state.State == svc.Stopped}
	if out.Stopped {
		if state.Win32ExitCode == uint32(windows.ERROR_SERVICE_SPECIFIC_ERROR) {
			out.ExitCode, out.ExitKnown = state.ServiceSpecificExitCode, true
		} else if state.Win32ExitCode == 0 {
			out.ExitKnown = true
		} else if state.Win32ExitCode == uint32(windows.ERROR_SERVICE_NEVER_STARTED) {
			out.ManagerNeverRan = true
		}
	}
	return nativeOutcome(name, out), err
}
func Start(ctx context.Context, name string) error {
	return startService(ctx, name, false)
}

type serviceStarter interface {
	Query() (svc.Status, error)
	Start(...string) error
}

func startService(ctx context.Context, name string, settleStarting bool) error {
	s, err := open(name, windows.SERVICE_START|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer s.Close()
	return startServiceHandle(ctx, name, s, settleStarting)
}

func startServiceHandle(ctx context.Context, name string, s serviceStarter, settleStarting bool) error {
	for {
		state, err := s.Query()
		if err != nil {
			return err
		}
		if settleStarting && state.State == svc.Stopped && state.Win32ExitCode != 0 {
			return fmt.Errorf("%s stopped during startup (exit %d)", name, state.Win32ExitCode)
		}
		if state.State != svc.StopPending && (!settleStarting || state.State != svc.StartPending) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	began := time.Now()
	err := s.Start()
	if errors.Is(err, windows.ERROR_SERVICE_REQUEST_TIMEOUT) && time.Since(began) < 10*time.Second {
		// Windows gives a program 30 seconds to answer, and says the same at
		// once about one that ended or was blocked.
		return fmt.Errorf("%s ended as soon as it was started", name)
	}
	if err != nil && err != windows.ERROR_SERVICE_ALREADY_RUNNING {
		return err
	}
	for {
		state, err := s.Query()
		if err != nil {
			return err
		}
		if state.State == svc.Running {
			return nil
		}
		if state.State == svc.Stopped {
			return fmt.Errorf("%s stopped during startup (exit %d)", name, state.Win32ExitCode)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
func Activate(ctx context.Context) error { return Start(ctx, Control) }

// StillStarting reports whether a failed start only ran out of time. A busy PC
// takes long to start a service.
func StillStarting(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, windows.ERROR_SERVICE_REQUEST_TIMEOUT)
}

// ClearRestartDelay has nothing to do on Windows: the service manager resets
// the failure count itself after the 600-second reset period set at install.
func ClearRestartDelay(context.Context, string) (int, error) { return 0, nil }

// Stop returns once the service has stopped. One that is just starting doesn't
// accept a stop yet: a desktop may have activated Control while the update
// startup guard exits, and Windows keeps restarting a Control that can't run.
// So wait for its state instead of reporting that ordinary moment as a failure.
func Stop(ctx context.Context, name string) error {
	s, err := open(name, windows.SERVICE_STOP|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer s.Close()
	for {
		state, err := s.Query()
		if err != nil {
			return err
		}
		if state.State == svc.Stopped {
			return nil
		}
		if state.State == svc.Running {
			if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) && !errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
				// A new StartPending instance does not yet accept controls.
				// Only tolerate that race after observing the transition.
				if !errors.Is(err, windows.ERROR_INVALID_SERVICE_CONTROL) {
					return err
				}
				current, queryErr := s.Query()
				if queryErr != nil {
					return queryErr
				}
				if current.State == svc.Running {
					return err
				}
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s did not stop: %w", name, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}
func SetOwner(owner string) error {
	if owner != "" {
		if _, err := windows.StringToSid(owner); err != nil {
			return err
		}
	}
	s, err := open(Control, windows.WRITE_DAC)
	if err != nil {
		return err
	}
	defer s.Close()
	dacl := "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;LC;;;AU)"
	if owner != "" {
		dacl += "(A;;LCRPLO;;;" + owner + ")"
	}
	return setDACL(s.Handle, dacl)
}
func setDACL(handle windows.Handle, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}
func Install(c Config) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	for _, entry := range []struct{ name, file string }{{Engine, "netswitch-engine.exe"}, {Control, "netswitch.exe"}} {
		path := filepath.Join(c.Directory, entry.file)
		if _, err := os.Stat(path); err != nil {
			return err
		}
		s, err := m.CreateService(entry.name, path, mgr.Config{StartType: mgr.StartManual, ErrorControl: mgr.ErrorNormal, DisplayName: entry.name, Description: "Net Switch routing service", ServiceStartName: "LocalSystem"}, "service", "--data", c.Data)
		if err == windows.ERROR_SERVICE_EXISTS {
			return fmt.Errorf("%s already installed; use the migration/update transaction to replace it", entry.name)
		}
		if err != nil {
			return err
		}
		if entry.name == Engine {
			if c.Native {
				if err := setNativeState(c.Data); err != nil {
					s.Close()
					return err
				}
			}
			// Administrators retain configuration/deletion for the installer,
			// but only SYSTEM receives start/stop rights.
			err = setDACL(s.Handle, "D:P(A;;GA;;;SY)(A;;0xF0007;;;BA)(A;;LC;;;AU)")
			if err == nil {
				err = s.SetRecoveryCommand(windows.ComposeCommandLine([]string{filepath.Join(c.Directory, "netswitchctl.exe"), "recover", "--engine", "--data", c.Data}))
			}
			if err == nil {
				err = s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.RunCommand, Delay: 0}}, 600)
			}
		} else {
			err = s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: time.Second}, {Type: mgr.ServiceRestart, Delay: 2 * time.Second}, {Type: mgr.ServiceRestart, Delay: 5 * time.Second}}, 600)
		}
		if err == nil {
			err = s.SetRecoveryActionsOnNonCrashFailures(true)
		}
		if err == nil {
			// Keep the small set required by worker token creation and native
			// reads. Only Control reads owner sessions (WTSQueryUserToken needs
			// SeTcbPrivilege); only Engine can load the signed TUN driver.
			// MULTI_SZ needs embedded zeroes; build it explicitly.
			var names []uint16
			privileges := []string{"SeChangeNotifyPrivilege", "SeImpersonatePrivilege", "SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege"}
			if entry.name == Engine {
				privileges = append(privileges, "SeLoadDriverPrivilege")
			} else {
				privileges = append(privileges, "SeTcbPrivilege")
			}
			for _, name := range privileges {
				part, _ := windows.UTF16FromString(name)
				names = append(names, part...)
			}
			names = append(names, 0)
			ptr := &names[0]
			err = windows.ChangeServiceConfig2(s.Handle, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, (*byte)(unsafe.Pointer(&ptr)))
		}
		s.Close()
		if err != nil {
			return err
		}
	}
	return SetOwner(c.Owner)
}
func InstallOrReplace(ctx context.Context, c Config) error {
	if err := Uninstall(ctx); err != nil {
		return err
	}
	for {
		err := Install(c)
		if !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("replace service while previous deletion completes: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}
func Uninstall(ctx context.Context) error {
	if err := Stop(ctx, Control); err != nil && !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return err
	}
	// Control's clean stop asks Engine to exit through IPC; if Control was not
	// attached, Engine's lease expires within ~10s. Wait for Stopped before Delete.
	for _, name := range []string{Engine, Control} {
		s, err := open(name, windows.DELETE|windows.SERVICE_QUERY_STATUS)
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			continue
		}
		if err != nil {
			return err
		}
		for {
			status, qErr := s.Query()
			if qErr != nil {
				err = qErr
				break
			}
			if status.State == svc.Stopped {
				break
			}
			select {
			case <-ctx.Done():
				err = fmt.Errorf("%s is still stopping: %w", name, ctx.Err())
			case <-time.After(50 * time.Millisecond):
				continue
			}
			break
		}
		if err == nil {
			if delErr := s.Delete(); delErr != nil && !errors.Is(delErr, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
				err = delErr
			}
		}
		s.Close()
		if err != nil {
			return err
		}
		for {
			check, openErr := open(name, windows.SERVICE_QUERY_STATUS)
			if errors.Is(openErr, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
				break
			}
			if openErr == nil {
				check.Close()
			}
			select {
			case <-ctx.Done():
				return fmt.Errorf("wait for %s deletion: %w", name, ctx.Err())
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	return nil
}
