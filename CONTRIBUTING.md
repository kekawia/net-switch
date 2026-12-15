# Contributing

Thanks for wanting to help. A bug report with a
[problem report](docs/user-guide.md#problem-reports) and a clear description of
your setup is just as useful as code.

## What's where

Net Switch 1.0 is written in Go. On Windows it runs as two services and a
window in the notification area:

- `cmd/netswitch`: the Net Switch service. It keeps your settings, decides
  which line each app uses, and checks for updates.
- `cmd/netswitch-engine`: the routing engine service. It runs the virtual
  network adapter and carries the connections.
- `cmd/netswitch-worker`: the network watcher. It reads adapters, line speeds
  and app connections for the service.
- `cmd/netswitch-desktop`: the window and the tray icon. The window itself is
  `ui/`, shown with WebView2.
- `cmd/netswitchctl`: setup, repair, problem reports and the update signing
  tools.
- `internal/` holds the packages behind them, `packaging/` the installer
  script, the pinned tool versions and the update keys' public halves,
  `scripts/` the builds and CI helpers, and `tests/` the acceptance harnesses
  for Windows and Linux.
- `server.mjs`, `lib/`, `tray.ps1`, `launch.ps1` and `helper/` are Net Switch
  0.3, the Node.js app 1.0 replaces. They stay as the reference the Go code is
  checked against (`tests/oracle`, `tests/differential`), so change them only
  to fix a test.

## What you need

- Windows 10 or 11 on x64, or Windows 11 on ARM64.
- Git, PowerShell 7 (`pwsh`) and Node.js 22 or newer.

Nothing else gets installed. The build downloads the Go toolchain, Wintun, the
WebView2 loader and Inno Setup at the versions pinned in
`packaging\versions.json`, checks their hashes, and keeps them in
`dist\cache`. To share that folder between clones, set `NETSWITCH_CACHE` to an
absolute path first.

## Build an installer

```powershell
pwsh -NoProfile -File scripts/build-windows-installer.ps1 -Arch x64 -Version 0.99.1 -AllowLocalCompilerInstall
```

This builds the five programs, each stamped with its name and version, stages
them with their pinned parts, checks every file, and writes
`dist\NetSwitch-Setup-0.99.1-x64.exe`. `-Arch arm64` builds the ARM64 installer
on the same PC. `-AllowLocalCompilerInstall` lets the script unpack the pinned
Inno Setup into `dist\cache`. Without it, the script stops after staging and
says so. `-SkipInstaller` stops there on purpose.

The version must be three plain numbers. For a build you only want to try, use
one below the next release, like 0.99.1, so the app can still update itself to
that release later.

## Try it

Net Switch routes every app's internet, so install a test build on a PC whose
connection you can afford to lose for a moment. The installer replaces an
installed copy, and uninstalling restores Windows' network settings. The
window keeps running the version it started with until you sign out and back
in.

## Tests

Use the Go toolchain the build downloaded:

```powershell
$go = "dist\cache\go-$((Get-Content -Raw packaging\versions.json | ConvertFrom-Json).go.version)\go\bin\go.exe"
& $go vet ./internal/... ./cmd/... ./tests/...
& $go test ./internal/updates ./internal/control   # the packages you changed
```

Name the folders as above rather than `./...`: `dist\` holds whole Go
toolchains, and `./...` would walk into them. Modules come from `vendor/`.

Some tests need what an everyday PC can't give: administrator rights, a
second internet line, or a throwaway machine. Those skip and say why. GitHub's
Windows and Linux runners run them. A pull request, and its merge to `main`,
run a lighter set chosen from the files they change. The full set is the
"Nightly" workflow: it runs on a night when `main` has a commit no earlier
nightly passed, and by hand on any branch from its Run workflow button. Tag a
release only on a commit the full set passed. Before a tag, also run "Installed
performance" by hand on that commit, on both architectures. A
pull request tests on x64 only and checks that every Go tree still vets and
builds for ARM64. The Wintun session suite and the OS port limit case of
Windows acceptance run only in the full set; the service lifecycle, native
service and Linux package suites run on a pull request or merge only when it
changes their own tests or workflow. A pull request starts from the Go code
`main` last compiled and the Ubuntu packages it downloaded, so it rebuilds only
what changed; every test still runs.

"Wintun integrity" checks every byte through our packet session for over two
hours. It runs on a merge that changes `internal/wintun`, its test tools or the
pinned driver and Go, and by hand; start it by hand on your branch before
merging a risky change there.

`npm test` runs the tests of the 0.3 reference. To compare its logic with the
Go code:

```powershell
& $go build -o bin\differential.exe ./tests/differential/runner
node tests/differential/run.mjs bin\differential.exe
```

Tests can't plug and unplug network cables. If you change routing, failover or
the code that changes Windows settings, also check by hand, and say in the
pull request what you tried:

- unplug the cable, then the second connection, and plug them back in;
- turn off the phone's mobile data (or the second router's internet) while the
  Wi-Fi stays connected;
- sign out and back in, restart the PC, and put it to sleep and wake it.

## Dependencies

Go modules are vendored. After changing `go.mod`, run `go mod vendor` in a
clean clone, since `dist\` holds toolchains it would trip over. CI checks
`vendor/` byte for byte.

`third_party/gvisor` is generated by `node scripts/generate-gvisor.mjs` from
the pinned upstream files and the patches next to it. Edit a patch, never the
tree. CI checks each patch byte for byte against its canonical form:
`node scripts/generate-gvisor.mjs --save <patch>` rewrites one in that form
(`--diff` prints it), then the generator without arguments rebuilds the tree.

## Linux

Linux packages and their tests are described in
[docs/linux-packages.md](docs/linux-packages.md).

## Releases

Maintainers set the version in `package.json`, add a `## [version]` section to
`CHANGELOG.md`, and push the tag `v<version>`. The release workflow refuses to
publish unless all of these hold:

- the changelog section exists;
- every Linux acceptance gate is written;
- the production update root is in place.

It then builds the installers and Linux packages, signs each update manifest
with the release key, and checks it against the root built into the app
before anything is published.

## Style

- Go code is laid out by `gofmt` and passes `go vet`.
- Comments explain why, in plain sentences.
- Text in the window says what is happening and what to do next, in words a
  non-technical person understands.
