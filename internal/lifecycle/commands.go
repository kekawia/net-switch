package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/kekawia/net-switch/internal/buildinfo"
	"github.com/kekawia/net-switch/internal/platform/worker"
	"github.com/kekawia/net-switch/internal/service"
)

// serviceFailed starts the line in which a service logs why it gave up.
const serviceFailed = "service failed: "

// uninstallServices removes both services and what their workers ran from. What
// can't be removed is only named: it does no harm, and uninstalling goes on.
func uninstallServices(ctx context.Context) error {
	if err := service.Uninstall(ctx); err != nil {
		return err
	}
	short, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	if err := worker.RemoveImages(short); err != nil {
		fmt.Fprintln(os.Stderr, "remove the workers' folders:", err)
	}
	return nil
}

func ServiceCommand(name string, args []string) error {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	data := flags.String("data", DefaultData(), "protected machine store")
	if err := flags.Parse(args); err != nil {
		return err
	}
	// Before anything else: on a busy PC it once took the engine ten seconds, at
	// normal priority, to get as far as its log (2026-12-24).
	priority, priorityErr := raiseServicePriority()
	return service.Run(name, func(ctx context.Context, ready func()) error {
		if name == service.Control {
			stopped, err := deferControlForUpdate(ctx, *data, func(message string) { service.ReportError(name, errors.New(message)) })
			if err != nil || stopped {
				return err
			}
		}
		c, err := LoadConfig(*data)
		if err != nil {
			service.ReportError(name, err)
			return err
		}
		log := Log(c.Data, name)
		service.SetStopOverrunReport(log)
		if priorityErr != nil {
			log("process priority remains normal: " + priorityErr.Error())
		} else if priority != "" {
			log(priority)
		}
		run := ControlService
		if name == service.Engine {
			run = nativeEngineService
		}
		err = run(ctx, ready, c, log)
		if err != nil {
			log(serviceFailed + err.Error())
			service.ReportError(name, err)
		}
		return err
	})
}
func Ctl(args []string) (resultErr error) {
	if len(args) == 0 {
		return errors.New("usage: netswitchctl status|enroll|start|stop|diagnostics|journal|install|cleanup|recover|uninstall|check-folder|fix-folder|migration-check|migrate-profiles|migrate|restore-windows|cleanup-machine-data|whoami|version|update|update-keygen|update-issue-release-key|update-sign-manifest|update-verify-manifest|update-check-root")
	}
	command := args[0]
	if command == "install" || command == "uninstall" {
		if err := checkManualInstall(); err != nil {
			return err
		}
	}
	switch command {
	case "package":
		return packageCommand(args[1:])
	case "update", "update-keygen", "update-issue-release-key", "update-sign-manifest", "update-verify-manifest", "update-check-root", "update-keep":
		return updateCommand(args)
	}
	if command == "version" {
		fmt.Println("netswitchctl", buildinfo.String())
		return nil
	}
	flags := flag.NewFlagSet("netswitchctl "+command, flag.ContinueOnError)
	data := flags.String("data", DefaultData(), "protected machine store")
	machineData := flags.String("machine-data", "", "protected machine store alias")
	dir := flags.String("directory", "", "directory containing the service executables")
	appDir := flags.String("app-dir", "", "root versioned installation directory")
	stageDir := flags.String("stage-dir", "", "temporary stage directory to copy and verify")
	versionFlag := flags.String("version", "", "target semantic version for versioned layout")
	installerSource := flags.String("installer", "", "explicit installer to keep for offline recovery")
	updateOperation := flags.String("update-operation", "", "accepted signed update operation")
	profileFlag := flags.String("profile", "", "selected Windows user profile SID for migration")
	outPath := flags.String("out", "", "optional JSON output file path")
	wizardOutPath := flags.String("wizard-out", "", "optional line-formatted wizard output file path")
	sidOutPath := flags.String("sid-out", "", "optional SID text output file path")
	errorOutPath := flags.String("error-out", "", "optional installer error text output file path")
	adapter := flags.String("adapter", "", "retired stand-in flag (rejected by install)")
	mode := flags.String("mode", "tun", "tun or proxy")
	ownerBackend := flags.String("owner-backend", "", "Linux attribution backend (auto, ebpf, or proc-fallback)")
	ownerName := flags.String("owner", "", "interactive owner to enroll; omit to leave pending")
	engine := flags.Bool("engine", false, "engine recovery")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	defer func() { WriteInstallerError(*errorOutPath, resultErr) }()
	if *machineData != "" {
		*data = *machineData
	}
	switch command {
	case "install", "status", "start", "stop", "diagnostics", "whoami", "check-folder", "fix-folder", "migrate-profiles", "migrate", "restore-windows", "cleanup-machine-data", "harden-root", "uninstall":
	default:
		resolved, err := ResolveStore(*data)
		if err != nil {
			return err
		}
		*data = resolved
	}
	ctxTimeout := 45 * time.Second
	if command == "migrate" || (command == "install" && *appDir != "") {
		ctxTimeout = 180 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), ctxTimeout)
	defer cancel()
	if command == "uninstall" || command == "restore-windows" {
		defer uninstalling()()
	}
	if runtime.GOOS == "windows" && (command == "enroll" || command == "enrol" || command == "uninstall") {
		if resolved, err := ResolveStore(*data); err == nil && CheckDirectory(resolved) == nil {
			release, err := (Lock{Data: resolved, Name: "update"}).Acquire(ctx)
			if err != nil {
				return err
			}
			defer release()
		}
	}
	printJSON := func(value any, err error) error {
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(value)
	}
	switch command {
	case "whoami":
		owner, err := WhoamiCommand(*outPath, *sidOutPath)
		return printJSON(owner, err)
	case "check-folder":
		return CheckFolder(*appDir, *data, *wizardOutPath)
	case "fix-folder":
		return FixFolder(*appDir, *data)
	case "migrate-profiles":
		res, err := MigrateProfiles(*appDir, *ownerName, *outPath, *wizardOutPath)
		return printJSON(res, err)
	case "migrate":
		err := Migrate(ctx, MigrateOptions{
			AppDir:          *appDir,
			StageDir:        *stageDir,
			Version:         *versionFlag,
			Owner:           *ownerName,
			Profile:         *profileFlag,
			DataDir:         *data,
			OutPath:         *outPath,
			InstallerSource: *installerSource,
		})
		WriteInstallerError(*errorOutPath, err)
		return err
	case "harden-root":
		return HardenInstallRootCommand(*appDir)
	case "restore-windows":
		return RestoreWindows(*data)
	case "cleanup-machine-data":
		return CleanupMachineDataCommand(*data)
	case "status", "start", "stop":
		if command != "status" {
			if err := service.Activate(ctx); err != nil {
				return err
			}
		}
		var rpc *RPC
		var err error
		if command == "status" {
			rpc, err = ConnectStatus(ctx)
		} else {
			rpc, err = ConnectDesktop(ctx, false)
		}
		if err != nil {
			return err
		}
		defer rpc.Close()
		request := map[string]any{"method": "status"}
		if command != "status" {
			request = map[string]any{"method": "routing", "on": command == "start"}
		}
		var result any
		err = rpc.Call(ctx, request, &result)
		return printJSON(result, err)
	case "diagnostics":
		return DiagnosticsCommand(ctx, *data, *outPath)
	case "journal", "migration-check":
		value, err := Inspect(*data)
		return printJSON(value, err)
	case "enroll", "enrol":
		if !Administrator() {
			return errors.New("enrollment requires an administrator")
		}
		name := *ownerName
		if flags.NArg() == 1 {
			name = flags.Arg(0)
		}
		// A changed owner replaces Control and revokes every browser token,
		// while preserving the engine and the durable routing intent.
		owner, err := Enroll(ctx, *data, name)
		if err != nil {
			return err
		}
		if err := settleOwner(ctx, owner.User, installedOwnerServices()); err != nil {
			return err
		}
		return printJSON(owner, nil)
	case "install":
		if !Administrator() {
			return errors.New("install requires an administrator")
		}
		if *appDir != "" || *versionFlag != "" {
			if *appDir == "" || *versionFlag == "" {
				return errors.New("--app-dir and --version are required together")
			}
			if *adapter != "" {
				return errors.New("native service qualification requires tun mode and no adapter")
			}
			err := InstallVersioned(ctx, InstallVersionedOptions{
				AppDir:          *appDir,
				StageDir:        *stageDir,
				Version:         *versionFlag,
				Owner:           *ownerName,
				DataDir:         *data,
				Mode:            *mode,
				OwnerBackend:    *ownerBackend,
				InstallerSource: *installerSource,
				UpdateOperation: *updateOperation,
			})
			WriteInstallerError(*errorOutPath, err)
			return err
		}
		if *dir == "" {
			return errors.New("--directory is required")
		}
		var err error
		*dir, err = filepath.Abs(*dir)
		if err != nil {
			return err
		}
		*data, err = filepath.Abs(*data)
		if err != nil {
			return err
		}
		if *mode != "tun" && *mode != "proxy" {
			return errors.New("mode must be tun or proxy")
		}
		if *adapter != "" || *mode != "tun" {
			return errors.New("native service qualification requires tun mode and no adapter")
		}
		if *ownerBackend != "" && *ownerBackend != "auto" && *ownerBackend != "proc-fallback" && *ownerBackend != "ebpf" {
			return errors.New("owner-backend must be auto, ebpf, or proc-fallback")
		}
		if err := service.CheckInstallation(*dir); err != nil {
			return err
		}
		*data, err = PrepareStore(*data)
		if err != nil {
			return err
		}
		if err := refuseStandInStore(*data); err != nil {
			return err
		}
		c := Config{Directory: *dir, Data: *data, Mode: *mode, OwnerBackend: *ownerBackend}
		if err := Save(filepath.Join(*data, "service-config.json"), c); err != nil {
			return err
		}
		var owner Owner
		if *ownerName != "" {
			owner, err = Enroll(ctx, *data, *ownerName)
			if err != nil {
				return err
			}
		}
		return service.Install(service.Config{Directory: *dir, Data: *data, Owner: owner.User, Native: true})
	case "cleanup", "recover":
		if !Administrator() {
			return errors.New("cleanup requires an administrator")
		}
		if !*engine {
			return errors.New("specify --engine")
		}
		if err := CheckDirectory(*data); err != nil {
			return err
		}
		// Control starts the engine again only once this is done, and it has
		// two seconds, on a busy PC too.
		_, _ = raiseServicePriority()
		short, stop := context.WithTimeout(ctx, 2*time.Second)
		defer stop()
		return Cleanup(short, *data)
	case "uninstall":
		if !Administrator() {
			return errors.New("uninstall requires an administrator")
		}
		resolved, rErr := ResolveStore(*data)
		appRoot := *appDir
		if rErr == nil && CheckDirectory(resolved) == nil {
			if owner, oErr := LoadOwner(resolved); oErr == nil && owner.User != "" {
				stopOpeningAtSignIn(resolved, owner.User)
			}
			var rawCfg Config
			if Read(filepath.Join(resolved, "service-config.json"), &rawCfg) == nil && rawCfg.Directory != "" {
				if appRoot == "" && isVersionedAppSubdir(filepath.Base(rawCfg.Directory)) {
					appRoot = filepath.Dir(rawCfg.Directory)
				}
			}
		}
		if appRoot != "" {
			_ = StopInstalledDesktopProcesses(appRoot)
		}
		if err := uninstallServices(ctx); err != nil {
			return err
		}
		if rErr != nil {
			return nil
		}
		if _, statErr := os.Lstat(resolved); errors.Is(statErr, os.ErrNotExist) {
			return nil
		}
		return Cleanup(ctx, resolved)
	default:
		return fmt.Errorf("unknown command %q (%s)", command, runtime.GOOS)
	}
}
