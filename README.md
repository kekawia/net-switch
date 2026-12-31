# Net Switch: per-app internet for Windows

Choose which internet connection each Windows app uses.

![The Net Switch window: a card per line with live speeds, the Combine lines switch, and a list of apps, each with its line and a button that cuts it off](docs/images/window.png)

I have two internet connections at home: a cable that is slow but steady, and a
USB Wi-Fi stick on a second router. Windows kept sending everything through the
cable. When something big was downloading, everything else crawled while the
second line sat there doing nothing.

Net Switch lists the apps using your internet, sorted by speed, and lets you
send each one to the line you choose. A line is any connection Windows has: a
cable, built-in Wi-Fi, a USB Wi-Fi adapter, or a phone with USB tethering. Use
two, or as many as you have.

## What it does

- **Pick a line per app.** Put the game download on one line and keep your
  browser and calls on another. You can choose a line for an app before it has
  even started, and the choice stays when the app updates itself.
- **Send some sites on another line.** Keep a game on the cable and let its
  downloads use the Wi-Fi: give the app a site, an address or a port, and
  pick the line those connections take.
- **Cut an app off.** One button stops an app from using the internet until you
  turn it back on.
- **Limit an app's speed.** Keep a download from slowing down your game or call:
  click the app's speed and type the most it may use.
- **Combine your lines.** New connections from the apps you haven't placed are
  spread across your lines. Downloads that open several connections at once
  (Steam, browsers, speed tests, download managers) can use all of them. **Auto**
  gives each line a share that follows its measured speed; **Manual** lets you
  set the split yourself. Apps that should stay on one line, like calls or a
  picky website, can be kept there.
- **Fail over.** If a line drops, or stays connected but stops reaching the
  internet, its apps move to the next line that works, in the order you set.
  When it comes back, new connections go back to it, and a big download over
  several lines uses it again.
- **Use a VPN or proxy for some apps only.** They can be lines too: send one app
  over your VPN and keep the rest on your normal internet, or the other way
  around. When the VPN goes off, the apps on it are blocked instead of going out
  without it.
- **Phone data under control.** Mark a line as metered to count what it uses,
  keep it for the apps you choose only, and give it a daily or monthly cap.
  Once the cap is reached, its apps use your other lines until the cap resets.
- **Start with Windows.** Turn it on once and Net Switch starts when you sign
  in, without asking for administrator permission each time.
- **Live traffic meters.** Line speeds come from Windows, per-app speeds from
  the routing engine, so you can see a switch worked instead of guessing.
- **Tray controls.** The tray icon shows your lines at a glance, tells you when
  one goes down or comes back, and a click opens a small panel for the common
  switches.

<img src="docs/images/tray.png" alt="The tray panel: each line's speed, the Combine lines switch, the busiest apps with their line, and Turn off" width="372">

## Download

Get the installer for your PC from the
[latest release](https://github.com/kekawia/net-switch/releases/latest):

- **Intel or AMD, Windows 10 or 11:** `NetSwitch-Setup-<version>-x64.exe`.
- **ARM64, Windows 11:** `NetSwitch-Setup-<version>-arm64.exe`.

Run it to install Net Switch. The window uses Microsoft Edge WebView2, which
comes with Windows 11 and most Windows 10 PCs; without it, the window opens in
your browser instead.

Or let Windows get the right one for you, with this line in a terminal:

```
winget install kekawia.NetSwitch -s winget
```

A new release can take a day or two to show up there. Net Switch offers you the
update itself.

On Linux, see [Linux packages](docs/linux-packages.md).

The installer isn't code-signed yet (see the
[code signing policy](#code-signing-policy)), so Windows SmartScreen may warn
you about it. Choose **More info**, then **Run anyway**. Some Windows 11 PCs have
**Smart App Control** on, which blocks unsigned programs it doesn't know and
offers no **Run anyway**. Net Switch can't be installed there until its installer
is signed, unless you turn that protection off in **Windows Security → App &
browser control**.

If you'd like to check the file first, each release lists its SHA-256 hashes in
`SHA256SUMS.txt`, and you can verify it was built from this repository by GitHub
Actions:

```
gh attestation verify NetSwitch-Setup-<version>-x64.exe -R kekawia/net-switch
gh attestation verify NetSwitch-Setup-<version>-arm64.exe -R kekawia/net-switch
```

## Before you install

- **Installing needs administrator permission, once.** Net Switch routes
  traffic through its own virtual network adapter and sees which app owns each
  connection, so it runs as two Windows services. After that, opening it
  doesn't ask again. The window and tray icon run as you.
- **One connection still uses one line.** Combining spreads *connections* across
  your lines; it doesn't split a single connection. A big file downloaded over
  one connection gets one line's speed. That would need a bonding server on the
  internet (like Speedify or OpenMPTCProuter), which Net Switch doesn't use.
- **While combining, websites can see different addresses.** Most don't care. If
  one keeps signing you out, put that browser on one line.
- **IPv6 is routed only while every line has it.** Otherwise Net Switch keeps
  apps on IPv4, so a line without IPv6 can still stand in for one with it.
- **Watch your data plan on a phone.** If your other lines drop, their apps
  move to the phone unless you keep it for chosen apps or give it a cap. While
  routing is on with two lines or more, Net Switch checks each line's internet
  with a tiny connection every 15 seconds (about 2 MB a day per line), and a
  bigger test only when a check fails.
- **It's young.** It's been used daily on Windows 11 with an Ethernet cable and
  a USB Wi-Fi adapter. Other setups (Windows 10, VPNs other than WireGuard, phone
  tethering, non-English Windows) should work but haven't been tested much.
  [Bug reports](https://github.com/kekawia/net-switch/issues) are welcome.

## First run

1. Open **Net Switch** from the Start menu. The connection Windows uses for the
   internet becomes your main line.
2. **Add a line** names the other connections it found, like "Wi-Fi (HomeNet) is
   ready to add". Press it and add the ones you want.
3. Press **Turn on** to start routing.
4. In the app list, pick a line for an app to send it there. The app moves at
   once: its connections on other lines close, and it opens new ones on its new
   line. A running download may start again.
5. Turn on **Combine lines** if you want the apps you haven't placed to use all
   your lines. Each app then offers **Shared** and every line, so you can keep
   some apps on one.

Click a line to rename it, make it the main line, mark it as metered, keep it
for chosen apps, give it a data cap, or remove it.

Closing the window keeps routing on, and the tray icon brings it back. **Quit
Net Switch**, in the window's **Settings**, turns routing off, and every app
goes back to Windows' normal connection. Routing stays off until you turn it on
again, or until you sign in with **Start with Windows** on (also in
**Settings**).

Net Switch may offer two Windows changes, each with its own button: keeping the
main line as the default when Net Switch is off, and keeping Wi-Fi connected
while a cable is plugged in. It saves how things were before changing them, and
**Undo** puts them back.

The [user guide](docs/user-guide.md) explains failover, combining, data caps and
the tray in more detail.

## Updating

When a newer version is out, Net Switch says so in its window (and in the tray
icon's right-click menu). Press **Update now**: it downloads the update,
checks its signature, installs it and reopens Net Switch with your settings.
Routing reconnects during the installation. You can also download the latest
installer from the
[releases page](https://github.com/kekawia/net-switch/releases/latest) and
run it over your current copy.

> **Updating from 0.3.x:** Because the GitHub repository moved to
> `kekawia/net-switch`, copies up to 0.3.2 won't show later releases on their
> own. Download the latest installer once from the
> [releases page](https://github.com/kekawia/net-switch/releases/latest) and run
> it over your existing copy — your lines, app rules and usage carry over.

Net Switch asks GitHub about new versions twice a day; turn that off with
**Check for updates** in its settings, or press **Check now** there to look
right away.

## Uninstalling

Use **Settings → Apps → Installed apps → Net Switch → Uninstall**. It asks
whether to undo the Windows settings Net Switch changed (yes is the default) and
whether to delete your lines, app choices and usage too (no is the default, so
installing it again goes on where you left off). Then it removes its services
and the entry that starts Net Switch with Windows. Your tray preferences stay in
`%LOCALAPPDATA%\Net Switch`; delete that folder if you don't plan to reinstall.

## How it works

Net Switch has its own routing engine, written in Go on
[gVisor](https://gvisor.dev)'s network stack, behind a virtual network adapter
([Wintun](https://www.wintun.net)). The engine sees which program opened each
new connection and sends it out through the line you chose. A second service
keeps the rules up to date, watches every line, and serves the window as a
page on `127.0.0.1`. Both run as Windows services; the window and tray icon run
as you.

Your traffic goes straight out through your own connections; nothing is relayed
through a server of mine, and there's no telemetry. [SECURITY.md](SECURITY.md)
lists what runs as administrator, what Net Switch changes in Windows, and the
only network requests it makes on its own.

## Building from source

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io),
certificate by [SignPath Foundation](https://signpath.org). We've applied;
until it's approved, the installers are unsigned.

- **What's signed:** the Windows installers on the
  [releases page](https://github.com/kekawia/net-switch/releases) and Net
  Switch's own programs inside them. GitHub Actions builds them from this
  repository ([release workflow](.github/workflows/release.yml)); nothing built
  on a personal computer is signed.
- **Team:** one maintainer, [kekawia](https://github.com/kekawia), who is the
  committer, reviewer and approver. Pull requests from anyone else are reviewed
  before they're merged, and every release is approved by hand before it's
  signed.
- **Not ours:** the installer also carries components we don't build, each
  unmodified and listed with its license in
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), such as the Wintun driver,
  which WireGuard LLC signs.
- **Privacy:** Net Switch has no telemetry of its own and sends nothing about
  you or your apps to anyone. On its own, it only checks each line's internet
  with small requests to Cloudflare (1.1.1.1), Google (8.8.8.8) or Quad9
  (9.9.9.9) and asks GitHub about new versions. [PRIVACY.md](PRIVACY.md) is the
  privacy policy: what it keeps on your PC, what it sends, what Microsoft's part
  of the window sends, and how to delete everything.

## License

Net Switch's code is under the [MIT license](LICENSE). The installer also
includes the Wintun driver, Microsoft's WebView2 loader, gVisor and other
components under their own licenses; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
