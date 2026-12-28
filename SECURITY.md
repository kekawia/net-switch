# Security

Net Switch changes how your PC routes traffic and runs part of itself as a
system service, so security reports are taken seriously.

## Reporting a problem

Please don't open a public issue for a security problem. Use GitHub's private
reporting instead: the **Security** tab of this repository, then
**Report a vulnerability**. I'll reply within a week, and sooner if it's serious.

Only the latest release gets security fixes.

## What runs with which rights (Windows)

- **The Net Switch service** (`NetSwitch`, `netswitch.exe`) keeps your
  settings, decides which line each app uses, watches your lines, makes the two
  Windows changes described below, and checks for and installs updates. It runs
  as LocalSystem with only the privileges it needs: change notify, impersonate,
  assign primary token, increase quota, and act as part of the operating system
  (to see which user is signed in).
- **The routing engine service** (`NetSwitchEngine`, `netswitch-engine.exe`)
  runs the virtual network adapter (the signed Wintun driver) and carries the
  routed connections. It runs as LocalSystem with the same privileges, plus
  loading drivers instead of acting as part of the operating system. Only the
  Net Switch service starts it. If that service stops answering for 30
  seconds, the engine stops on its own and removes its adapter, so your
  normal internet comes back.
- **Workers** are short-lived programs the service starts for one job each,
  in a job object that ends them with the service.
  - Those that only read (adapters, connections, Wi-Fi, installed apps) run
    with a restricted token at medium integrity and can't open internet
    connections. The exception is the worker that checks your lines.
  - Those that make the Windows changes below, or turn on Windows' byte counts
    for connections that go around routing, keep administrator rights with
    their privileges removed.
- **The window and the tray icon** (`netswitch-desktop.exe`) run as you, not
  as administrator.
- **`netswitchctl`** runs as administrator only when the installer, an update
  or you run it.

Both services start on demand. Opening Net Switch starts the Net Switch
service; nothing else in your account can stop or reconfigure it.

## Who can control it

The person who installed Net Switch is its owner.

- **Your Windows account.** The Net Switch service lets SYSTEM and
  administrators do anything. The owner may check and start it, but not stop
  or change it. Other users can only see that it is running. Only SYSTEM may
  start or stop the engine service.
- **Pipes.** The window talks to the service over local pipes under
  `\\.\pipe\ProtectedPrefix\Administrators\NetSwitch\`. They refuse remote
  clients, and only SYSTEM can create one. The service checks which account is
  connecting, and only the owner can change routing. Other accounts get
  read-only status. The engine's pipe is SYSTEM only.
- **The window.** The window is a local page served by the service on
  `127.0.0.1` (port 47821, or another free one). It works only with a key the
  service hands to the owner's window over the pipe, and that key is replaced
  before it expires.

Net Switch is meant for a single-user PC. A program running as the owner can
control Net Switch, the same way it could click the window.

## Linux

The same two services are systemd units, `netswitch.service` and
`netswitch-engine.service`. They run as root with `NoNewPrivileges`,
`ProtectSystem=strict`, a read-only home, a narrowed set of capabilities, and
write access only to their data folder (`/var/lib/netswitch`) and
`/run/netswitch`. The packages bring no SELinux rules of their own: on Fedora
the services run as any program without them does (`unconfined_service_t`), and
the limits above still hold. The window reaches the service through
`/run/netswitch/desktop.sock`. Anyone may connect to it, but the service checks
the caller's user ID: only the enrolled owner (set with
`sudo netswitchctl enroll`) can control routing, and everyone else gets
read-only status.
Updates come from your package manager.

## What it changes on your PC

- **Two services**, `NetSwitch` and `NetSwitchEngine`, from install to
  uninstall.
- **A virtual network adapter**, `NetSwitch`, while routing is on.
- **Start with Windows**, when you turn it on: an entry in your own
  `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run`. It starts
  the window in the tray when you sign in, and that turns routing on. Turning
  it off, or uninstalling, removes it.
- **Only when you press the buttons that offer them:**
  - the priority (interface metric) of your other lines, so Windows keeps
    using the main line when Net Switch is off;
  - the `fMinimizeConnections` policy, so Windows keeps Wi-Fi connected while
    a cable is plugged in.

  Before changing either one, Net Switch saves how it was in
  `%ProgramData%\Net Switch\windows-undo.json`. **Undo** in the window puts it
  back, and so does uninstalling, which asks first.
- **Only when you press Fix it for me in the installer:** who owns the C: drive,
  `C:\ProgramData` or `C:\Program Files`, and who may delete or take over that one
  folder. It offers this when another program or person changed them (see
  [When the C: drive was opened up](docs/user-guide.md#when-the-c-drive-was-opened-up)).
  Nothing inside the folder changes. How it was before is noted in Windows' event
  log (**Application**, source `NetSwitch`, event 3), and neither **Undo** nor
  uninstalling goes back to it.

`%ProgramData%\Net Switch` holds your routing settings, usage, the undo
record, the services' logs and update records. Only administrators and SYSTEM
can open it.

## Updates

A minute after it starts, then twice a day, the service asks GitHub's API for
this project's latest release
(`api.github.com/repositories/1418987447/releases/latest`). The request says
which Net Switch version is asking, and GitHub sees your public address, as
with any request. If there's a newer version, Net Switch on Windows also
downloads the four small signed files that describe it. The update itself is
only downloaded when you press **Update now**.

Then the service downloads the update's files from GitHub's release hosts only
and checks them before running anything:

1. The release key statement must be signed by the root key built into Net
   Switch.
2. The update's manifest must be signed by that release key, name a newer
   version for your PC's architecture, and still be valid.
3. The installer must match the manifest's size and SHA-256.

Each signature is two signatures that must both verify: ML-DSA-87 (a
post-quantum algorithm, FIPS 204) and ECDSA P-384. The root's secret key is
kept offline. An installer that fails any check is never run.

Turn off the automatic checks with **Check for updates** in the window's
settings.

## What it sends over the network

No telemetry. Besides update checks, Net Switch makes one kind of request on
its own: **line checks**, while routing is on with two lines or more.

About every 15 seconds, each line connects to a test address, and every 5
seconds while a line is in doubt. While your apps wait on a line that doesn't
answer, up to three full checks run on it, two seconds apart. The addresses
take turns:

- `1.1.1.1` (Cloudflare);
- `8.8.8.8` (Google);
- `9.9.9.9` (Quad9).

A quick check only opens a connection. A full check, which brings a line back
after a problem, makes an HTTPS request; Google and Quad9 are asked for the
address of `example.com`. A line that's carrying your own traffic only gets a
quick check about once a minute, and a line that has reached its data cap gets
none. The checks carry nothing about you, though like any request they show
those companies your public addresses. You can change the addresses in the
window's settings.

On Windows, the window is shown by Microsoft Edge WebView2, which reports to
Microsoft on its own. [PRIVACY.md](PRIVACY.md) has more on that, on what Net
Switch keeps on your PC, and links to these services' own policies.

## Bug reports and logs

A [problem report](docs/user-guide.md#problem-reports) holds the newest lines
of the two services' logs. Your user and computer names, email addresses,
public IP addresses, hardware addresses and IDs are replaced with labels, but
it can still contain program paths and network names, so read it before
attaching it to an issue. Proxy logins aren't in the logs or the report.
They're kept in `%ProgramData%\Net Switch\proxy-secrets.json`, encrypted with
Windows' DPAPI for the service account. Net Switch never sees a VPN's password.

On Windows, WireGuard's own packets can come to Net Switch while it routes. To
let them out next to the VPN they carry, the engine asks WireGuard's driver for
the addresses of its servers. The driver's answer also holds the tunnel's keys:
the engine reads only the addresses and clears the rest from memory. The keys
are never written to a file or a log.
