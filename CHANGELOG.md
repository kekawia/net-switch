# Changelog

All notable changes to Net Switch are listed here. Versions follow
[Semantic Versioning](https://semver.org/); before 1.0, minor versions may
change behavior.

## [1.5.1] - 2027-01-02

Your speed is now easy to read on the Windows taskbar. Upload and download have a place of their own, in the same size as the clock. Turn it on in **Settings** with **Show speed on the taskbar**.

It replaces **Show speed as numbers**, so if you had that on, the new one is on already. When your apps need the space next to the clock, the speeds move to the other end of the taskbar. Click them to open the panel.

**Show line notifications** is in **Settings** now, too.

Torrents no longer push your other apps onto one line. With **Combine lines** on **Auto**, Net Switch took torrent users who had gone offline for a broken line. Now it can tell the difference.

Thanks to nilanjanku, who made both changes.

To update, choose **Update now** in Net Switch, or download the installer below: **x64** for Intel and AMD PCs, **arm64** for Windows 11 on ARM.

## [1.5.0] - 2026-12-31

You can now see your internet speed right on the Windows taskbar. Right-click the Net Switch icon and choose **Show speed as numbers**: ▲ is your upload, ▼ your download, for all your lines together.

Point at the icon and a small card shows the speed of every line, or what is wrong with it.

To update, choose **Update now** in Net Switch, or download the installer below: **x64** for Intel and AMD PCs, **arm64** for Windows 11 on ARM.

## [1.4.0] - 2026-12-29

Press **Ctrl+F** to find an app by name or program file. If it isn’t in the list, you can continue the same search in the Start menu or the applications menu on Linux.

Point at an app and click the crossed-out eye to hide it. The app keeps its line, speed limit and other settings. Open **Hidden apps** at the bottom to bring it back, even when it’s closed.

That row shows how much the hidden apps download and upload together, and how much goes through your metered lines. The Windows tray shows the three busiest apps you haven’t hidden.

On Windows, choose **Update now** in Net Switch or download the installer below. Use **x64** for Intel and AMD PCs or **arm64** for Windows 11 on ARM. If you run the installer while Net Switch is open, the window and tray icon change over the next time you sign in.

## [1.3.1] - 2026-12-28

If the installer stopped because any program can change your C: drive or a
Windows folder, try this one: it can now fix that for you.

To update, use **Update now** in Net Switch, or download the installer below
and run it: `x64` for Intel and AMD PCs, `arm64` for ARM64 PCs on Windows 11.
If Net Switch is open while you run the installer, its window and tray icon
change over the next time you sign in to Windows.

- **The installer can fix a Windows folder for you.** On some PCs, the C: drive,
  `C:\ProgramData` or `C:\Program Files` belongs to a person's account or is open
  to every program, because another installer, a tool or a guide changed it. Net
  Switch can't be installed there safely, and until now you had to type in six
  commands or pick another folder. Now there's a **Fix it for me** button, which
  takes a moment and leaves everything in the folder as it is.
- **It helps when that happens later, too.** Net Switch won't open while one of
  these folders is open to every program. Its message now sends you to the
  installer, which fixes the folder and keeps your settings, unless other
  programs could change them as well.
- **Update now says when such a folder is in the way.** It only told you to try
  again, which never helped.

Nothing changes on Linux in this version.

The installers still aren't code-signed (see the
[code signing policy](README.md#code-signing-policy)), so Windows SmartScreen
may warn you: choose **More info**, then **Run anyway**. Windows 11's **Smart App
Control** has no such choice; the [README](README.md#download) says what to do
there.

## [1.3.0] - 2026-12-26

Net Switch now works where it didn't before: in new time zones, on busy PCs, next
to VPNs with a kill switch, and on Fedora.

To update, use **Update now** in Net Switch, or download the installer below
and run it: `x64` for Intel and AMD PCs, `arm64` for ARM64 PCs on Windows 11.
If Net Switch is open while you run the installer, its window and tray icon
change over the next time you sign in to Windows.

### Starting, and staying on

- **Net Switch starts in every time zone.** Windows got new time zones for
  British Columbia, Alberta and Manitoba this autumn. On a PC set to one of
  them, Net Switch didn't start at all.
- **It tells you when it can't start.** When its background service couldn't
  start, clicking Net Switch did nothing. Now a message says why, and how to
  repair it.
- **It stays on when your PC is busy.** On a PC at 100%, Net Switch could end its
  own engine because its answers came a few seconds late, and every connection
  was cut. Now it waits for them, and the engine goes ahead of the programs that
  hold it up, so your apps' internet stays quick too. Turning routing on is no
  longer given up seconds before it works, and you can turn it off while it's
  still starting.
- **You hear about it when Net Switch gives up on routing.** After five failed
  starts it stops trying, and your apps use Windows' normal connection, without
  your limits and caps. You now get a notification, and the window keeps saying so.

### VPNs and other connections

- **Net Switch comes back by itself after your VPN's kill switch.** A kill switch
  blocks every program that doesn't go through the VPN, Net Switch too, so it
  steps aside while your VPN is on. It used to give up after five tries and stay
  off. Now it waits, and starts again once the VPN is off, usually within half a
  minute.
- **WireGuard works with a long list of allowed IPs.** People paste one to keep
  their home network out of the VPN. Net Switch took that for a VPN to a few
  places, and on Windows WireGuard couldn't connect once your apps followed it.
  Now your apps follow it like any VPN that takes all your internet. If Net
  Switch had already added yours, turn off **Only apps I choose** on its line.
- **You're told why your apps lost their internet.** When a VPN or proxy goes
  off, Net Switch blocks the apps on it so nothing leaks. The notification now
  says so, and which line you can use instead.
- **Only a VPN that takes all your internet adds itself as a line.** Tailscale,
  ZeroTier and a company's VPN did too, though they only lead to certain places,
  and you got a notification each time one went off. You now find them under
  **Add a line**. The lines you have stay.
- **PPPoE works like any other line.** Net Switch took a connection that your PC
  dials with a user name and password for a VPN. It can now be your main line,
  combine with others and take over when one drops.
- **Smaller things.** A SIM card in your PC is called **Mobile** instead of Wi-Fi,
  and starts out metered. **Turn on** also works when your PC goes online through
  a virtual switch, such as Hyper-V's, and when a VPN was connected before Net
  Switch.

The guide now explains [VPN and proxy lines](docs/user-guide.md#vpn-and-proxy-lines).

### Linux

- **Net Switch works on Fedora.** Fedora's security rules (SELinux) kept it from
  routing at all, because our programs were in a folder Fedora keeps for
  libraries. Update with `sudo dnf upgrade netswitch`, then open Net Switch and
  press **Turn on** if it isn't on by itself. Your settings stay.
- **Apps have their names on btrfs disks.** Fedora and openSUSE use btrfs by
  default, and so do many Arch PCs. Every app there showed as "Unknown app" and
  couldn't be put on a line.
- **Running out of memory rarely turns routing off now.** A PC that moves memory
  to a slow disk made the engine look stuck. It gets more time now, and if
  routing stops anyway, it comes back by itself.
- **The window leaves Windows out of it.** It offered to change two Windows
  settings, which can't work on Linux, and said "Windows" where it meant your PC.

### Installing and uninstalling

- **Uninstalling asks before it deletes your settings.** It used to delete your
  lines, app choices and usage. Now it keeps them unless you say otherwise, so
  you can install Net Switch again and go on where you left off. Choose to
  delete them and nothing stays in `C:\ProgramData`.
- **Net Switch keeps running until you've said yes to uninstalling.** It was
  already stopped when the uninstaller asked "Are you sure?", and after **No** it
  only worked again once you had run the installer.
- **Removing Net Switch quietly no longer waits for a click.** winget and some
  tools that manage PCs uninstall programs with a quiet command that Windows
  keeps. The uninstaller still asked a question there and waited for the answer.
- **An installation that fails cleans up after itself.** If Net Switch couldn't
  start on a PC that never had it, its services and files stayed behind, and it
  wasn't in the list of installed apps to remove it.
- **The installer leaves other files alone.** If you installed Net Switch in a
  folder with other files, only administrators could change those from then on.
  It now offers you another folder.

### The window

- **It names the connection that's ready.** With a cable and Wi-Fi both
  connected, it asked new people to plug in a Wi-Fi stick or another cable. Now it
  says "Wi-Fi (HomeNet) is ready to add".
- **A used-up data cap says what really happens.** When your main line has used
  its cap and no other line can take over, it stays in use, or your whole internet
  would stop. The window and the notification said its apps use other lines.
- **Changing a data cap keeps the count.** Switching a daily cap off and on, or
  moving the day a monthly one starts over, set the count back to zero. (What you
  used before this update still drops out if you move that day to later this
  month.)
- **Smaller things.** Two apps with the same name show their folders. Messages
  about Windows settings can be closed and stay in **Settings**. **Settings** says
  when it last looked for updates instead of "Up to date" without knowing.
  **Change** in the tray panel opens that app. **Add an app** finds programs you
  installed since Net Switch started. **Combine lines** shows what you chose while
  routing is off too. When routing fails you read a sentence first, with the
  technical words under **Details**. A change that Windows refused no longer
  offers an **Undo**.
- **There's a [privacy page](PRIVACY.md).** It says what Net Switch keeps on your
  PC, what it sends, and how to delete everything.

The installers still aren't code-signed (see the
[code signing policy](README.md#code-signing-policy)), so Windows SmartScreen
may warn you: choose **More info**, then **Run anyway**. Windows 11's **Smart App
Control** has no such choice; the [README](README.md#download) says what to do
there.

## [1.2.4] - 2026-12-24

To update, use **Update now** in Net Switch, or download the installer below
and run it: `x64` for Intel and AMD PCs, `arm64` for ARM64 PCs on Windows 11.

- **You can install Net Switch on a second drive.** On Windows 10 and 11 the
  installer refused every folder there, even `D:\Net Switch`, because of a
  permission that does no harm on a drive itself. It also refused the usual
  folder on PCs whose C: drive has that same permission. If you still have 0.3
  in a folder like `D:\Net Switch`, you can now upgrade it.
- **The installer helps when a folder isn't safe.** It used to stop at the end
  with "installation is writable or replaceable by a non-administrator". Now it
  tells you what's wrong as soon as you pick the folder, and offers one that
  works.
- **You no longer get stuck when a tool opened up your C: drive.** Net Switch
  can't run safely while every program on your PC has full control over that
  drive. It used to stay closed without a word, and you couldn't repair or
  uninstall it. From this version on you can uninstall it, and opening it shows
  you
  [how to close the drive again](docs/user-guide.md#when-the-c-drive-was-opened-up).
  If an older version is stuck like that on your PC, close the drive first.
- **Running the installer again repairs Net Switch.** It puts back damaged and
  deleted files and changed permissions. Before, the installer of the same
  version refused to, and after an update that failed and couldn't go back, no
  installer helped. Your settings stay, unless other programs could change them
  too: then Net Switch starts with new ones.
- **On Linux, turning routing off no longer fails now and then.** When a packet
  arrived at that very moment, or just as Net Switch paused for your VPN's kill
  switch, its engine quit with an error instead of stopping cleanly.

The installers still aren't code-signed (see the
[code signing policy](README.md#code-signing-policy)), so Windows SmartScreen
may warn you: choose **More info**, then **Run anyway**.

## [1.2.3] - 2026-12-22

To update, use **Update now** in Net Switch, or download the installer below
and run it: `x64` for Intel and AMD PCs, `arm64` for ARM64 PCs on Windows 11.

- **A short hiccup no longer cuts your connections.** When a line stopped
  answering for about ten seconds, Net Switch could call it down after it was
  already working again, and close everything your apps had open on it. It now
  checks once more first, and a line that still brings one of your apps data
  counts as working. The cost: when a line really stops working, your apps move
  about 3 seconds later than before, after about 20 seconds.
- **A dead line is noticed while your apps upload.** With several apps
  uploading, Net Switch could keep using a line that had stopped working for a
  minute or longer. Now your apps move to a working line after about 20
  seconds.
- **Manual sharing follows the shares you set again.** In 1.2.2 the first
  connection of every app on **Shared** went to the same line, so with 50/50,
  apps with only one connection all used one of your two lines.
- **Apps no longer stay stuck after both lines were out.** What they opened
  while neither line worked now moves as soon as one of them works again.
- **Problem reports say more about a line that went down:** what it was
  carrying, whether apps were waiting for it, and how its last tests ended.

The installers still aren't code-signed (see the
[code signing policy](README.md#code-signing-policy)), so Windows SmartScreen
may warn you: choose **More info**, then **Run anyway**.

## [1.2.2] - 2026-12-20

To update, use **Update now** in Net Switch, or download the installer below
and run it: `x64` for Intel and AMD PCs, `arm64` for ARM64 PCs on Windows 11.

- **Apps stay on the line you choose.** Switching an app to another line now
  moves even connections opened right as you clicked. Apps pinned to a line (and
  unpinned apps when **Combine** is off) move back on their own once their line
  recovers from a drop, pre-routing connections opened before Net Switch starts
  or during an update move onto your chosen line automatically, and apps using
  another line show a clear badge.
- **Lines that lose internet fail over right away.** When a line loses internet
  while staying connected to your router, open connections on that dead line
  close immediately so chats, downloads, and streams switch to a working line
  instead of stalling. Long-running downloads and streams also count as proof
  that a busy line is working, preventing unnecessary timeout warnings.
- **Shared downloads use all sharing lines.** Choosing **Shared** or turning
  **Combine** on spreads active multi-connection downloads (including QUIC/HTTP3)
  across your sharing lines right away. Under **Manual** sharing, each Shared
  app keeps its own turn counter so background apps cannot push another app's
  download onto a single line.
- **Line changes, site rules, and VPN mode take effect right away.** Turning
  **Combine** off, reordering or removing a line, switching a line to **Only
  chosen apps**, or adding, editing, or removing a site rule now moves matching
  existing connections immediately. Moving an app that has a site rule on one
  line moves its other connections while keeping the site rule in place, and
  unpinned apps move cleanly onto a VPN carrying all apps.

The installers still aren't code-signed (see the
[code signing policy](README.md#code-signing-policy)), so Windows SmartScreen
may warn you: choose **More info**, then **Run anyway**.

## [1.2.1] - 2026-12-19

To update, use **Update now** in Net Switch, or download the installer below
and run it: `x64` for Intel and AMD PCs, `arm64` for ARM64 PCs on Windows 11.

- **Busy, uploading, or spiky lines stay up.** Active downloads and uploads no
  longer trigger extra internet tests or false drops when latency spikes or an
  upload slows down the line. When every line is struggling, apps stay on a
  connected line instead of moving back onto an unplugged one.
- **Lines that come back are noticed sooner.** When apps are already reaching
  sites over a returning line while an old internet check is still timing out,
  Net Switch runs a fresh check right away and brings the line back on the
  first pass. A brief blip on one line also no longer cancels download
  spreading on another.
- **Remote proxies and proxy DNS work properly.** SOCKS5, HTTP, and HTTPS
  proxies sent through a physical or VPN line now connect and pass tests on
  Windows. Turning off **Only apps I choose** on a proxy line now sends DNS
  lookups over your normal connection as promised.
- **Combine (Auto) and download spreading stay accurate.** Line top speeds are
  learned from sustained internet traffic instead of local network copies or
  short bursts, Wi-Fi top speeds reset when you join a different Wi-Fi network,
  and download spreading keeps going even when older connections finish while
  new ones open.
- **The tray panel waits for routing and Quit.** Clicking the routing switch or
  **Quit** in the tray panel no longer flashes "Net Switch isn't responding."
  when starting or stopping takes more than a couple of seconds.
- **Paused app speed limits stay in the app list.** Pausing an app's speed
  limit keeps the app visible (marked **Limit paused**) when it goes idle, so
  you can turn the saved limit back on or clear it anytime.
- **Smaller fixes.** Cut-off apps with site rules stop immediately instead of
  waiting 300 ms, struggling lines that are still uploading show their upload
  speed, failed update checks retry sooner instead of waiting 12 hours,
  multiple VPNs discovered at once are all checked, Linux allows local-only
  proxy routing without a physical line, and problem reports leave out repeated
  routine health lines.

The installers still aren't code-signed (see the
[code signing policy](README.md#code-signing-policy)), so Windows SmartScreen
may warn you: choose **More info**, then **Run anyway**.

## [1.2.0] - 2026-12-17

To update, use **Update now** in Net Switch, or download the installer below
and run it: `x64` for Intel and AMD PCs, `arm64` for ARM64 PCs on Windows 11.

- **Limit an app's speed.** When a download makes your game lag or your call
  break up, click the app's speed, type the most it may use and press
  **Save**. It slows down at once and the download goes on. You can limit
  downloads, uploads or both, and turn the limit off and on again later
  without typing the number. It works while routing is on.
- **Upload speeds are back.** In 1.1.0, the line cards and the app list showed
  only downloads. Every line and every app now shows both, in the window and
  in the tray panel: the plain number is the download, the one after ↑ the
  upload.
- **A download uses both lines again after one dropped.** If a line dropped
  during a download over two lines and came back, the open connections stayed
  on the other line and the download ran at the speed of one. Now Net Switch
  closes a few of them, and the app opens them again on the line that is back.
  Putting an app on **Shared** does the same for a download that is running.
- **A Wi-Fi line that disconnects is noticed sooner.** Windows keeps listing
  its address for a while, so Net Switch could take half a minute to see that
  the line was gone, and missed short drops altogether. Now it takes about two
  seconds.
- **One slow app no longer freezes the others.** On a PC where Microsoft
  Defender is off, one app that was slow to pick up its data could stop every
  other connection for one to four seconds, on lines faster than about
  30 Mbps. Now the others carry on.
- **Long line names no longer hide app names.** A line called something like
  "Wi-Fi stick on the upstairs network" pushed the names out of the app list.
  Now the line's name is shortened instead; point at it to read it in full.
- **An app you cut off stays cut off when you turn routing on.** What it had
  opened while routing was off used to stay open until the app closed it. Now
  Net Switch closes it.
- **Games and calls start on the line you picked.** When the PC was busy,
  finding out which app had opened a connection could take a moment too long.
  Net Switch then treated it as an unknown app, so a game or call could stay
  on the main line until it ended. It now uses the app's name when it comes a
  little late.
- **Linux: apps with many open files keep their line.** On systems where Net
  Switch can't use eBPF, it could, rarely, miss the app behind a new
  connection while looking up several at once.

The installers still aren't code-signed (see the
[code signing policy](README.md#code-signing-policy)), so Windows SmartScreen
may warn you: choose **More info**, then **Run anyway**.

## [1.1.0] - 2026-12-15

To update, use **Update now** in Net Switch, or download the installer below
and run it: `x64` for Intel and AMD PCs, `arm64` for ARM64 PCs on Windows 11.

- **A new look.** The window and the tray panel are redrawn: one card per
  line with its speed and ping, one row per app, larger text, and small
  movements that show what a click changed. If Windows' **Animation effects**
  are off, nothing slides.
- **Dark, light or like Windows.** Choose in **Settings → Theme**. The tray
  panel follows it.
- **Picking a line moves the app at once.** Net Switch closes the app's
  connections on other lines, so the app opens them again on its new line.
  There's no **Reconnect** to press anymore. A running download may start
  again, and a call drops for a moment, so pick the line first.
- **Cut an app off from the internet** with the button at the end of its row.
  Press it again to turn the app's internet back on. It works while routing
  is on, and the app can still reach your own network, like a printer.
- **Type an exact share.** When you combine lines with **Manual**, click a
  percentage and type it, or drag the slider.
- **Small fixes.** Net Switch's taskbar button shows its logo. Hover texts in
  the tray panel appear, and its clicks no longer get lost. A window opened
  from the tray takes the keyboard. One slow check no longer leaves a wrong
  ping on a busy line. On some networks the window stayed empty for about 20
  seconds; it opens right away now.

The installers still aren't code-signed (see the
[code signing policy](README.md#code-signing-policy)), so Windows SmartScreen
may warn you: choose **More info**, then **Run anyway**.

## [1.0.2] - 2026-12-12

To update, use **Update now** in Net Switch, or download the installer below
and run it: `x64` for Intel and AMD PCs, `arm64` for ARM64 PCs on Windows 11.

- **Places on another line.** An app can now send some of the sites it uses
  to another line while everything else stays on its own line: keep a game on
  the cable and let its downloads use the Wi-Fi, for example. Click the app's
  name, type a site, an address or a port, and pick a line. A site also
  covers the names under it, so `callofduty.com` covers `dl.callofduty.com`.
  Net Switch reads the site from each new connection itself, so a place keeps
  working when a download service hands out new addresses. Thanks to
  AmirHsnii, who started this feature.
- **Linux: games and calls keep their connection** when many other
  connections close at the same moment. Net Switch could, rarely, take a live
  one for a closed one and end it.

The installers still aren't code-signed (see the
[code signing policy](README.md#code-signing-policy)), so Windows SmartScreen
may warn you: choose **More info**, then **Run anyway**.

## [1.0.1] - 2026-12-11

To update, use **Update now** in Net Switch, or download the installer below
and run it: `x64` for Intel and AMD PCs, `arm64` for ARM64 PCs on Windows 11.

- **Security update.** Net Switch is now built with Go 1.27.5, which fixes
  security flaws in the web code its line checks use.
- **Faster switching.** When a line stops answering while your apps use it,
  they move to another line in about 16 seconds instead of about 40.
- **Lighter on your PC.** Downloads take about a quarter less CPU. While your
  PC is idle, Net Switch uses about a third less CPU, and Windows' firewall
  service no longer does work for it every second.
- **The tray panel opens at once,** even when every core of your PC is busy.
- **The tray icon keeps updating.** After the taskbar restarted or was busy,
  the icon and its tooltip could stop changing until you quit Net Switch.
- **The tray icon stays where you put it.** Each update used to move it under
  the ^ menu next to the clock.
- **Installing by hand finishes.** Running a newer installer while Net Switch
  was open could sometimes wait 35 seconds and then put the previous version
  back.

The installers still aren't code-signed (see the
[code signing policy](README.md#code-signing-policy)), so Windows SmartScreen
may warn you: choose **More info**, then **Run anyway**.

## [1.0.0] - 2026-12-09

Net Switch 1.0 is rebuilt from the ground up. Its own routing engine and two
Windows services, written in Go, replace the Node.js server, the bundled
routing engine and the PowerShell scripts. It does the same job, faster and
with less work for your PC, and it can now update itself.

**Updating from 0.3.x:** the GitHub repository moved to `kekawia/net-switch`,
so 0.3.x won't offer this update by itself. Download the installer below once
(`x64` for Intel and AMD PCs, `arm64` for ARM64 PCs on Windows 11) and run it
over your current copy. Your lines, app rules, usage and **Start with
Windows** setting carry over.

- **No more permission prompt.** Net Switch is installed once with
  administrator permission and then runs as Windows services. Opening it no
  longer asks for permission.
- **Faster and lighter.** In tests that ran 0.3.2 and 1.0 on the same
  machines, downloads were 7 to 26% faster with about a third to a half of
  the CPU, and new connections opened 17 to 38% sooner.
- **Updates in one click.** When a newer version is out, **Update now**
  downloads it, checks its signature, installs it and reopens Net Switch with
  your settings. If installing fails, Net Switch tries to put the previous
  version back and tells you whether that worked. Updates are signed with
  post-quantum keys (ML-DSA-87 together with ECDSA P-384), and an installer
  that fails the check is never run.
- **Its own window.** The window opens as an app instead of a browser tab.
- **Linux.** Packages for Debian and Ubuntu (`.deb`), Fedora (a signed RPM
  repository) and Arch (the `netswitch-bin` recipe), for amd64 and arm64. See
  [Linux packages](docs/linux-packages.md).
- **Problem reports.** One command makes a text file with Net Switch's newest
  log lines, with your user and computer names, addresses and hardware IDs
  replaced, ready to attach to a bug report. See
  [Problem reports](docs/user-guide.md#problem-reports).
- **Routing starts when you sign in.** With **Start with Windows** on, routing
  turns on when you sign in. Opening Net Switch no longer turns routing on by
  itself: if you turned it off or quit, it stays off until you turn it on.
- **Line checks** now also use Quad9 (`9.9.9.9`), besides Cloudflare and
  Google.

The installers still aren't code-signed (see the
[code signing policy](README.md#code-signing-policy)), so Windows SmartScreen
may warn you: choose **More info**, then **Run anyway**.

## [0.3.2] - 2026-10-22

To update, use the update offer in Net Switch or download the installer below
and run it: `x64` for Intel and AMD PCs, `arm64` for ARM64 PCs on Windows 11.

- **Security update for the built-in Node.js.** Net Switch's service now runs
  on Node.js 24.22.1 instead of 24.21.0, which fixes a flaw in how Node.js
  unpacks compressed web responses. Another program on your PC could have used
  it to attack the Net Switch service, which runs with administrator rights.
  Nothing else changed.

## [0.3.1] - 2026-10-18

To update, use the update offer in Net Switch or download the installer below
and run it: `x64` for Intel and AMD PCs, `arm64` for ARM64 PCs on Windows 11.

- **No console window at sign-in.** With **Start with Windows** on, 0.3.0
  showed a black window for the Net Switch service after you signed in, and
  closing it turned Net Switch off. The service now starts without a window.
  Updating fixes an existing startup setting by itself; there's nothing to
  turn off and on again.
- **Check now.** Settings has a button to look for a newer version right away,
  with a download button when one is out. It works even with the automatic
  checks turned off.

## [0.3.0] - 2026-10-17

To update, use the update offer in Net Switch or download the installer below
and run it: `x64` for Intel and AMD PCs, `arm64` for ARM64 PCs on Windows 11.
It updates Net Switch in place and keeps your settings.

- **Any number of lines, and any adapter as the main one.** A line can be a
  cable, built-in Wi-Fi, a USB Wi-Fi adapter or a tethered phone, and the
  main line no longer has to be a cable. Add, rename, reorder and remove lines
  in the window. Your cable and second connection from 0.2.0 become your first
  two lines, and every app keeps its line.
- **Combining by speed or by hand.** **Auto** gives each line a share of new
  connections that follows its measured speed; **Manual** lets you set the
  split with sliders.
- **Gentle failback.** When a line comes back, new connections go back to it,
  and nothing that is working gets cut off. Connections that moved while it was
  down stay until they end, and **Reconnect** moves an app's back at once. A
  line whose address comes back now has to pass an internet test before it's
  trusted again, and a line that is busy uploading no longer counts as dead
  when it misses a test.
- **Phone data control.** Mark a line as metered to count what it uses, keep it
  for the apps you choose, and give it a daily or monthly cap (from the day
  your plan renews). Once the cap is reached, its apps use your other lines
  until it starts over.
- **Add an app** chooses a line for an app from the Start menu before it has
  ever run, and an app's line now stays when it updates itself into a new
  version folder (Discord, Slack, JetBrains IDEs, Store apps).
- **Start with Windows**, in the window's new **Settings**, starts Net Switch
  when you sign in, and stops the administrator prompt each time it starts.
  **Check for updates** moved there too, along with the test sites for the
  line checks.
- IPv6 is now routed while every line has it; otherwise apps keep using IPv4
  as before.
- Line checks are lighter: a tiny connection every 15 seconds, and a full
  HTTPS test only when that fails.
- ARM64 PCs (Windows 11) now get a native build. An x64 copy running on an
  ARM64 PC is offered it at its next update.
- The tray icon is now a small program of its own instead of a PowerShell
  script compiled at every start: it appears in under a second instead of
  about four, and uses about half the memory (around 45 MB instead of 97 MB).
  Windows sees it as a new icon, so if it shows up under the ^ arrow after
  updating, drag it back onto the taskbar.
- Net Switch now hears about network changes from Windows instead of asking
  every few seconds, through its native helper. That took its steady
  background CPU use from about 0.4 of a core to almost nothing, and the
  scans that sometimes hung for 20 seconds are gone.
- The tray shows any number of lines: a row of the icon for each of the first
  three, and in its panel each line's speed, health, Main and Metered marks,
  and where a down line's apps went. Apps get a line choice right in the
  panel when there are up to three choices, and a **Change** link otherwise.
- Line notifications: Windows tells you when a line goes down, comes back,
  uses up its data cap or can be used again. A flapping line notifies at most
  every 30 seconds. Turn them off with **Show line notifications** in the
  tray icon's right-click menu.

## [0.2.0] - 2026-10-17

To update from 0.1.0, download the installer below and run it: it updates
Net Switch in place and keeps your settings. From this version on, Net Switch
tells you itself when a newer one is out.

- While combining, an app can be kept on the cable: each app now offers
  **Both lines**, **Cable** and the second connection. Useful for calls, games
  and websites that sign you out when your address changes. If the cable drops,
  those apps still move to the second connection until it's back.
- Fewer false failovers. A line that was busy with a download could miss its
  internet test and get marked as down for a few seconds, which moved apps and
  then cut their new connections. Now a failed test doesn't count while
  internet traffic is still arriving through that line, the test waits up to
  10 seconds instead of 5, and after a failed test both test sites are asked
  at once.
- Update notice: Net Switch checks GitHub twice a day for a newer release and
  offers it in the window and the tray menu. The installer downloads in your
  browser and updates Net Switch in place; nothing is installed by itself.
  Turn the checks off with **Check for updates** at the bottom of the window.
- The window shows which version you're running.
- The faintest text is a little brighter, so it's readable for everyone
  (WCAG AA contrast).
- The line speeds and the check for connections that go around routing now
  come from a small native helper instead of two PowerShell processes running
  in the background. They used over 200 MB of memory and a steady bit of CPU;
  the helper uses under 20 MB and almost no CPU.

## [0.1.0] - 2026-10-15

First public release.

- Choose, per app, whether it uses the cable or a second connection (a USB
  Wi-Fi adapter or a phone with USB tethering).
- Combine both lines: new connections from apps on the cable are spread across
  both lines, so downloads and pages that open several connections get both
  speeds. A single connection still uses one line.
- Failover both ways: apps on the second connection use the cable while it is
  down, and everything else uses the second connection while the cable is down.
  Each line's internet is tested every 30 seconds, so a line that is connected
  but reaches nothing (a phone with mobile data off) counts as down.
- Routing restarts by itself after a crash or a failed start, and Turn off
  always wins.
- Tray icon with a quick panel: routing and combining toggles, both lines'
  speeds, and the busiest apps.
- Windows installer that bundles Node.js and sing-box, and offers to undo
  Net Switch's Windows setting changes when you uninstall.

[Unreleased]: https://github.com/kekawia/net-switch/compare/v0.3.1...HEAD
[0.3.1]: https://github.com/kekawia/net-switch/releases/tag/v0.3.1
[0.3.0]: https://github.com/kekawia/net-switch/releases/tag/v0.3.0
[0.2.0]: https://github.com/kekawia/net-switch/releases/tag/v0.2.0
[0.1.0]: https://github.com/kekawia/net-switch/releases/tag/v0.1.0
