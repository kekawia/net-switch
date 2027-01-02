# Net Switch user guide

The README covers installing. This page explains what Net Switch does in each
situation, for when you want to know why an app ended up on a line.

- [Starting and quitting](#starting-and-quitting)
- [The window](#the-window)
- [Lines](#lines)
- [Choosing a line for an app](#choosing-a-line-for-an-app)
- [Cutting an app off](#cutting-an-app-off)
- [Limiting an app's speed](#limiting-an-apps-speed)
- [Combining your lines](#combining-your-lines)
- [When a line drops](#when-a-line-drops)
- [Phone data and caps](#phone-data-and-caps)
- [The tray icon](#the-tray-icon)
- [Windows settings Net Switch can change](#windows-settings-net-switch-can-change)
- [Where Net Switch can be installed](#where-net-switch-can-be-installed)
- [Where Net Switch keeps its files](#where-net-switch-keeps-its-files)
- [Updates](#updates)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)

## Starting and quitting

Open **Net Switch** from the Start menu. It doesn't ask for administrator
permission: installing gave its two Windows services the rights they need to
move app traffic. Press **Turn on** to start routing.

**Start with Windows**, in the window's **Settings**, starts Net Switch when you
sign in, with its tray icon and without the window, and turns routing on.
Turning it off removes that sign-in entry, and so does uninstalling.

Otherwise routing stays as you left it until Windows restarts: opening Net
Switch again doesn't turn it on by itself. After a restart, routing is off
until you sign in with **Start with Windows** on, or turn it on yourself.

Closing the window keeps routing on, and the icon stays in the taskbar corner.
To get the window back, open Net Switch again from the Start menu, or click the
icon and press the window button at the top of its panel.

**Quit Net Switch** (at the end of the window's **Settings**, or in the icon's
right-click menu) turns routing off and stops Net Switch. Every app then uses
Windows' normal connection again. The window only says it has closed once
routing has really stopped.

## The window

The top shows a card per line with its real speed, read from Windows, so it
includes everything on that line. The plain number is the download, the one
after ↑ the upload; the app list and the tray panel show speeds the same way.
Each card also shows:

- its health: the round trip of its last internet check, **Online** before the
  first check (or while routing is off), or what's wrong: **No internet**,
  **No address**, **No route**, **Disconnected** for a VPN or proxy that is off,
  **Cap reached**, or **Checking…** while a line that just came back waits for a
  check to pass;
- which line its apps are using while it is down;
- **Main** on the main line, **Metered** on a line that costs data, and the
  data it has used.

Click a card for that line's number of connections and its settings.

The list below shows each app that is using the internet, busiest first, with
its speeds and its line. The order holds still while your mouse is over the
list, so a row never moves away as you reach for it.

Point at an app's name to see where its file is. When two apps have the same
name, their folders are shown under it.

**Search** beside **Apps** finds apps by name or program file, including hidden
apps. Press **Ctrl+F** to start typing and **Esc** to clear the search. If
nothing matches, you can look in the Start menu (the applications menu on
Linux) with the same search.

To **hide an app**, point at its row and click the crossed-out eye, or click
its name and turn on **Hide from the list**. Its line, speed limit and other
choices stay the same. Click the eye again to undo it.

Open **Hidden apps** at the bottom to change a hidden app's settings or bring
it back, even after it closes. The group shows the apps' combined download
and upload speeds. When they use a metered line, its name and speed show how
much of that traffic goes through it, both ways together. With several
metered lines, **Metered** shows their total.

"App" means one program file: all of Chrome, not one tab. Windows background
services share one program, so they show as one row. You can give that row a
line, but its open connections stay where they are, and it can't be cut off,
because closing them would interrupt Windows itself.

**Theme**, in **Settings**, makes the window and the tray panel **Dark**,
**Light** or **Like Windows**, which follows your Windows setting.

## Lines

A line is one internet connection, bound to one network adapter: a cable,
built-in Wi-Fi, a USB Wi-Fi adapter, a phone with USB tethering, a SIM card in
the PC, or a connection Windows dials with a user name and password (PPPoE). A
VPN or a proxy can be a line too (see [VPN and proxy
lines](#vpn-and-proxy-lines)).

- **The main line** is the first one. Apps you haven't given a line use it. On
  the first run it is the connection Windows uses for the internet, cable or
  not.
- **Add a line** says which other connections are ready, like "Wi-Fi (HomeNet)
  is ready to add". Press it to add one. You can add and remove lines, and choose
  another main line, while routing is on.
- **Click a line** to rename it, make it the main line, mark it as metered,
  keep it for the apps you choose, give it a data cap once it's metered, or
  remove it. Removing a line puts its apps back on the main line, or on
  **Shared** while combining.

The order of your lines matters when one drops: its apps move to the next line
in that order that works (see [When a line drops](#when-a-line-drops)). The line
you last made the main one comes first, then the one before it, then the others
as you added them. To put a line second, make it the main line, then make your
old main line the main one again.

If Windows renames an adapter (after a driver update, or a USB adapter in
another port), Net Switch follows it. A line whose adapter is missing may just
be unplugged, so it is kept until the adapter comes back. A wired main line
whose adapter is gone for good moves to the wired adapter Windows uses now.

## Choosing a line for an app

Each app's row offers your lines. Pick one to send the app there. An app you
never gave a line uses the main line, or **Shared** while combining. **Add an
app** lets you choose a line for an app from the Start menu before it has ever
started.

The choice is kept by the app's program file, and it stays when the app
updates itself into a new version folder (Discord, Slack and other apps do
that).

While routing is on, the app moves at once. A running connection can't be
moved, only replaced, so Net Switch closes the app's connections on other
lines and the app opens new ones on its new line. A download may start again
or need you to press resume, and a call drops for a moment, so pick the line
before you start something you don't want interrupted. Switching an app to
**Shared** leaves its connections open, because any line may carry them. Only
a big download that fills one line while another has nothing to do loses a few
of them, so it can use both (see "Combining your lines").

Downloads that were already running when routing started show up too, and move
the same way.

A red dot on an app's line means that line can't carry it right now. Point at
the line to see which one the app uses instead.

### Places on another line

An app can send some of the places it connects to on another line while the
rest stays on its own: a game on the cable with its downloads on the Wi-Fi,
for example. Click the app's name to open its panel. Under **Places on another
line**, type a site (`callofduty.com`), an address (`203.0.113.7`) or a range
(`203.0.113.0/24`), and a port or port range if you want only those. Pick a
line and press **Add**. A port with no site covers every site on that port. A
link copied from your browser works too: Net Switch keeps the site and the
port.

A site also covers the names under it: `callofduty.com` covers
`dl.callofduty.com`. When two places fit a connection, the more specific one
wins, so their order doesn't matter. The app's row shows how many places it
has and on which lines.

Net Switch reads the site from each new connection itself, so a place keeps
working when a download service hands out new addresses. To read it, Net
Switch waits for the app's first message before it picks the line. Most apps
send it at once; on the rare connection where the server speaks first (mail,
SSH), the wait is a third of a second. Apps without places never wait.

A place moves new connections only, and it moves to your next line when its
line drops. An app can have up to 50 places, and up to 200 for all apps
together.

## Cutting an app off

The last button in an app's row cuts its internet access. Net Switch closes
its connections and refuses new ones, its places included. The row then says
**Blocked**, and moves to the bottom of the list once your mouse leaves the
list. Pick a line or **Shared**, or press the button again, to turn its
internet back on. Net Switch remembers the choice until you change it. **Add an
app** has the same button, for an app that isn't running.

This works while routing is on: with routing off, the app uses Windows' normal
connection like every other app. Turn routing on again and Net Switch closes
what the app opened meanwhile. Only the internet is cut, not your own network,
so the app can still reach a printer or another PC at home. Windows background
services don't have the button, because Windows itself needs them.

## Limiting an app's speed

A big download can slow down everything else on the line: a game starts to
lag, a call breaks up. Click the app's speed in the list, type the most it may
use and press **Save**. The first time, the download starts at half of what
the app uses at that moment. Leave a box empty for no limit that way.

The limit takes hold at once, and the running download goes on. It covers all
of the app's connections together, on every line, so combining your lines
doesn't get it past the limit. The app's row, and the tray panel, say what it
is limited to.

Only a download that was already running when you turned routing on is
interrupted: it doesn't pass through Net Switch yet, so Net Switch closes its
connections and the app opens them again. It may start again or need you to
press resume.

Turn **Speed limit** off in the app's panel to let it go at full speed again.
Net Switch remembers the number for the next time. The lowest limit is
10 KB/s; to stop an app completely, cut its internet access.

Like cutting an app off, this works while routing is on, and it covers the
internet, not your own network. Windows background services share one limit,
Windows Update included. Looking up the address of a site is never held back,
so a limit there doesn't slow your browsing.

## Combining your lines

**Combine lines**, above the app list, spreads new connections from every app
you haven't given a line across your lines. Anything that opens several
connections at once gets the speed of several lines: speed tests, Steam,
browsers loading a page, download managers that download in parts.

Each line gets a share of the new connections:

- **Auto** sends each new connection to the line with the most free speed
  right now, so all your sharing lines can run full out. A line that only
  carries a little traffic still counts as free. A line counts as busy when
  it's carrying a lot, or when new connections on it take much longer than
  usual to start, which happens when something like a big upload chokes it.
  It gets new connections again within seconds of that passing.
- **Manual** lets you set fixed shares. Drag a slider, or click a percentage and
  type it. The other lines share the rest.

A line kept for chosen apps, or one that has reached its data cap, takes no
share.

A single connection still uses one line. A large file downloaded over one
connection, which many installers and update tools do, gets one line's speed.
To use several lines for one big file, download it with a tool that splits it
into parts, such as `aria2c -x 8 <url>`.

A download in parts that is already running can end up on one line: after the
other line dropped and came back, or after you had put the app on a line of
its own. Net Switch then closes a few of its connections, and the app opens
them again on the line that has nothing to do, while the others go on. It does
this when you put the app on **Shared**, and by itself when a line has been
back for half a minute. By itself it only does so for apps that were using the
line when it dropped, and only for downloads with at least four busy
connections. An app that doesn't open a closed connection again can lose the
part it was downloading, so Net Switch stops after the first few for such an
app. Most calls and games use UDP, which it never closes for this.

Combining is not bonding. Bonding a single connection across lines needs a
server on the internet to put the pieces back together (Speedify and
OpenMPTCProuter work that way). Net Switch doesn't relay your traffic through
a server like that; each connection goes straight out through one of your
lines.

While combining, each app offers **Shared** and every line. **Shared** is where
every app starts. An app on a line stays on that line, and combining leaves it
alone; that includes the main line, which is how you keep an app off the other
lines.

While combining, websites can see your lines' different public addresses. If a
site keeps signing you out or a download fails, put that browser or app on one
line, or stop combining. Calls and games are often happier on one line too.

## When a line drops

- A line's apps move to the next line in your order that works, skipping lines
  kept for chosen apps and lines that have reached their cap.
- The main line's apps only move when another line works.
- If no other line works, apps stay where they are, and whichever line comes
  back first takes over as above.

When a line stops reaching the internet and another one works, its open
connections close, so apps open them again on the working line at once instead
of waiting for an answer that won't come.

When a line comes back, new connections go back to it. About five seconds
later, apps with that line of their own (and, when you're not combining, every
app without a line of its own) move back too: their connections on the other
line close and open again on theirs. Apps on **Shared** keep the connections
they have. Only a big download moves a few of its connections back, so it uses
both lines again.

A line counts as down when it is disconnected, or its address or default route
is missing, two checks in a row (about two seconds), so one bad reading from
Windows doesn't move anything.

While routing is on with two lines or more, Net Switch also checks each line's
internet through that line. Every 15 seconds it opens a connection to `1.1.1.1`,
`8.8.8.8` or `9.9.9.9`, in turns, and closes it again, a few hundred bytes. Only
when that fails does it run a small HTTPS test (about 6 KB) to confirm, every 5
seconds until the line passes. A line that is connected but reaches nothing (a phone with mobile
data off, a router whose own internet is down) counts as down after three
failed tests in a row, and as back after two passes. A line whose address has
just come back counts as back only once a test passes: a phone or router often
needs a moment before its internet works.

When your apps' connections on a line have waited a second and a half for
their servers, with none answering since, Net Switch doesn't wait for the next
check: it runs the three HTTPS tests side by side, two seconds apart. If the
line stays silent through all three, it gets one last test of up to three
seconds, because it may work again by then. Only when that fails too do your
apps move to another line, about 20 seconds after it went quiet instead of
about 40. A line that stays connected, goes quiet for a few seconds and answers
again stays in use.

A line that's busy with a big transfer can be too slow to answer a test in
time. A failed test doesn't count while traffic is still crossing that line,
in either direction: the line is busy, not dead. The same goes for a line that
still brings an app data from the internet, however slowly.

The checks use addresses rather than names, so a check never depends on
looking up a name through another line. If those addresses are blocked where
you are, change them under **Settings → Advanced → Test sites**.

If routing stops by itself or can't start, Net Switch starts it again after 1
second, then 2, 5 and 30. After five failures in ten minutes it stops trying and
shows a notification: your apps use Windows' normal connection, without your
limits and data caps, until you press **Turn on**. **Turn off** always wins: nothing
restarts routing you turned off.

## Phone data and caps

Three settings on a line help with a phone's data plan:

- **Metered** marks the line as costing data. Net Switch counts what the
  adapter sends and receives, and the line's card shows it. On its own it
  changes nothing about routing. A phone line, and one with a SIM card, starts
  out metered.
- **Only apps I choose** keeps the line for the apps you put on it. It never
  takes over for another line and never takes part in combining. If it drops,
  its own apps use your other lines. It isn't offered for the main line, which
  carries every app without a line of its own.
- **Data cap** sets an amount per day or per month. A day starts at midnight; a
  month starts on the day you choose. Once the cap is reached, the line is left
  alone until the next period: connections still using it are closed, its apps
  use your other lines, and its checks stop so they use no more of it. If no
  other line can take its apps, their new connections are refused until the
  cap resets. The main line is the exception: with no other line up it keeps
  working, since refusing it would cut your whole internet, and the window says
  that it's still in use. The count includes everything on that adapter, not only
  Net Switch's traffic. You can change the cap, or switch it off and on again,
  without losing the count: Net Switch keeps how much each line used per day for
  the last month.

## VPN and proxy lines

A VPN or a proxy can be a line like any other. You can send one app over it
while the rest stays on your normal internet, or the other way around.

### When a VPN is on

- **A VPN that takes all your internet** becomes a line by itself when it
  connects. Apps without a line of their own follow it, as they would without
  Net Switch, and an app you put on another line skips the VPN. Combining
  pauses while the VPN carries your apps. In WireGuard, a long list of allowed
  IPs that leaves out your home network or the VPN's server counts as all your
  internet too.
- **A VPN that only leads to certain places**, such as your office, Tailscale
  or ZeroTier, isn't added by itself. What belongs to it still goes there, past
  Net Switch. You can add it yourself under **Add a line**.

**To use a VPN for chosen apps only**, click its line and turn on **Only apps I
choose**. Everything else goes back to your normal lines. Then pick the VPN's
line in the row of each app that should use it.

### When a VPN goes off

The apps that use it have no internet until it is back, so nothing goes out
next to the VPN without you knowing. A notification and the window say so, and
**Use Cable** in the window, with your line's name, moves them to that line. It
turns off **Block apps if it drops** in the VPN line's settings, so from then on
those apps use another line whenever this VPN is off. Turn it back on there to
have them blocked again. A VPN line that no app uses blocks nothing and stays
quiet.

### If your VPN has a kill switch

A kill switch blocks every program on the PC that doesn't go through the VPN,
and Net Switch is one of them. So Net Switch steps aside while it's on: your PC
uses the VPN as if Net Switch were off, and the VPN doesn't become a line. Net
Switch starts again by itself once the VPN is off, usually within half a minute.

To use both at once, turn off the VPN's kill switch. In WireGuard, edit the
tunnel and untick **Block untunneled traffic (kill-switch)**.

### Proxies

**Add a line → Add proxy…** takes a SOCKS5, HTTP or HTTPS proxy: its address and
port, and a user name and password if it needs them. **Test** tries it before
you add it, and **Send through** picks the line it's reached over. Put the apps
on it that should use it; the others stay where they are. When the proxy stops
working, its apps are blocked in the same way as with a VPN.

HTTP and HTTPS proxies can't carry everything. Games and calls often use UDP,
which Net Switch then refuses rather than send it around the proxy. The names of
websites are still looked up over your normal connection.

## The tray icon

The icon shows a row of cells for each of your first three lines, in the
lines' colors: the main line on top (amber), the next one below (cyan), then a
third (violet). More lit cells mean more traffic on that line. A line that is
down stays faint, and all the cells turn gray while routing is off.

- **Point at it** to see each line's speeds, or what is wrong with it. On Windows
  they open in a small card, with all your lines together on top.
- **Click it** for a small panel:
  - your first three lines (four with a VPN or proxy line), each with its
    speeds and health, and where its apps went while it is down; with more lines,
    **+1 more line** opens the window;
  - the **Combine lines** switch;
  - the three busiest apps you haven't hidden. With up to four choices, pick an app's line right
    there; with more, **Change** opens that app in the window;
  - **Turn on** or **Turn off** for routing, and **Quit**.

  Click the icon again, press Esc or click elsewhere to close it. The window
  button at the top opens the full window.
- **Right-click it** for **Open Net Switch**, **Settings** and **Quit Net
  Switch**. On Linux the menu has **Notifications** instead of **Settings**.

On Windows, **Show speed on the taskbar**, in the window's **Settings**, puts two
speeds on the taskbar, for all your lines together: ↑ is the upload, ↓ the
download, in KB/s and from about 1 MB/s in MB/s. A VPN or proxy line isn't added,
because its traffic already counts on the line it goes over. The speeds are gray
while routing is off, and dashes while there is nothing to show. Click them for
the panel, or right-click them for the icon's menu.

They are beside the icons next to the clock. When your apps need that space, they
move to the other end of the taskbar, and if that is full too, they come back once
there is room. They are only on the main screen's taskbar, and a narrow taskbar at
the left or right edge has no room for them.

When a line goes down, comes back, uses up its data cap or can be used again,
when a VPN or proxy that is off blocks your apps, or when Net Switch gives up on
routing after five failures, Windows shows a notification. Clicking it opens Net
Switch. A line that keeps dropping and coming back notifies at most every 30
seconds, with its latest news. To stop them, turn off **Show line notifications**
in the window's **Settings**, or **Notifications** in the icon's menu on Linux.

Both switches are only in Net Switch's own window. Where it opens in your browser
instead, Windows' own settings can turn its notifications off.

If the icon first appears under the ^ arrow, drag it onto the taskbar once.

## Windows settings Net Switch can change

Net Switch may offer two changes, each with its own button:

- **Make the Cable the default**, with your main line's name. Gives your other
  lines a lower priority, so Windows keeps using the main line while Net Switch
  is off.
- **Keep both connected.** Sets a Windows policy so Wi-Fi stays connected while
  a cable is plugged in. Without it, Windows may drop the Wi-Fi adapter. If
  Windows is already set to block Wi-Fi with a cable, the button says **Allow
  Wi-Fi with the cable**.

Close the message if you don't want the change now. It stays in **Settings**,
under **Windows settings**, and so does **Undo**.

Before changing anything, Net Switch saves how it was. **Undo** in the window
puts it back. So does uninstalling, which asks first (see
[Where Net Switch keeps its files](#where-net-switch-keeps-its-files)). If an adapter isn't
connected when you undo, Net Switch keeps that part of the record and tells
you to connect it and press Undo again.

## Where Net Switch can be installed

`C:\Program Files\Net Switch`, the folder the installer suggests, is right for
almost everybody. A second drive works too, in a folder right on that drive,
like `D:\Net Switch`.

Part of Net Switch runs with full rights over your PC, so its files must be in
a place that only administrators can change. If you pick a folder that isn't,
the installer says so and offers one that is:

- **A folder inside another folder on a second drive**, like
  `D:\Games\Net Switch`. Windows lets any program move or delete `D:\Games`,
  with everything in it.
- **A drive formatted as exFAT or FAT32.** It can't limit who changes its
  files.
- **A folder that is really a link** to another place.
- **A folder with other files in it**, like `D:\Games`. After installing there,
  only administrators could change those files too.

<!-- The installer and the window open the page at this heading: keep its name. -->
### When the C: drive was opened up

Windows keeps the C: drive itself closed to ordinary programs, and the folders
`C:\ProgramData` and `C:\Program Files` too. Some tools and guides open them to
everybody, or give them to your own account ("take ownership", "full control").
From then on, any program can swap the files of other programs, so Net Switch
can't be installed, and if it already was, it won't open. You can still
uninstall it, but with versions 1.0 to 1.2.3 you have to close the drive first.

Since version 1.3.1, the installer can fix this for you. Download the
[newest one](https://github.com/kekawia/net-switch/releases/latest), run it and
press **Fix it for me**. It changes back the drive or folder it names, which
takes a moment, and leaves everything in it as it is. When other programs could
change Net Switch's settings too, it says so, and Net Switch starts with new
ones.

If it doesn't show that button, or you'd rather do it yourself, close the drive
like this:

1. Right-click the Start button and choose **Terminal (Admin)** on Windows 11,
   or **Windows PowerShell (Admin)** on Windows 10. Answer **Yes** when Windows
   asks.
2. Copy these lines, paste them there and press **Enter**. If you're asked
   about pasting several lines, choose **Paste anyway**.

   ```powershell
   icacls C:\ /grant "*S-1-5-32-544:(OI)(CI)(F)" "*S-1-5-18:(OI)(CI)(F)"
   icacls C:\ /grant:r "*S-1-5-32-545:(OI)(CI)(RX)"
   icacls C:\ /remove:g "*S-1-5-11" "*S-1-1-0"
   icacls C:\ /grant "*S-1-5-11:(OI)(CI)(IO)(M)" "*S-1-5-11:(AD)"
   icacls C:\ /remove:g "$env:USERNAME"
   icacls C:\ /setowner "*S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
   ```

3. Wait until all six lines are done and you can type again. That can take
   several minutes. It changes who may change things on the drive, not what's
   in your files.
4. Open Net Switch, or run its installer, again.

The lines follow
[Microsoft's own](https://support.microsoft.com/en-us/topic/recovery-steps-samsung-galaxy-connect-or-samsung-continuity-service-might-cause-loss-of-access-to-the-c-drive-48c242aa-242a-4ddd-a9ad-98ea25fc04c1)
for PCs that a Samsung app locked out of their C: drive in March 2026. They
also take back what was given to every user and to your own account. If you
can't open the C: drive at all, follow Microsoft's page instead. On a work PC,
ask your IT department first.

**If the message still names the C: drive**, run `icacls C:\`. If it lists a
person's account, take that back with `icacls C:\ /remove:g "name"`, using the
name exactly as it's shown.

**If the message names `C:\ProgramData`**, the folders on the drive were opened
up as well. Paste these lines the same way, then run the Net Switch installer
again:

```powershell
icacls C:\ProgramData /grant "*S-1-5-32-544:(OI)(CI)(F)" "*S-1-5-18:(OI)(CI)(F)" "*S-1-3-0:(OI)(CI)(IO)(F)"
icacls C:\ProgramData /grant:r "*S-1-5-32-545:(OI)(CI)(RX)"
icacls C:\ProgramData /grant "*S-1-5-32-545:(CI)(WD,AD,WEA,WA)"
icacls C:\ProgramData /remove:g "*S-1-5-11" "*S-1-1-0"
icacls C:\ProgramData /remove:g "$env:USERNAME"
icacls C:\ProgramData /setowner "*S-1-5-18"
```

Net Switch keeps its settings in there. If other programs could change those
too, Net Switch starts with new ones.

**If the message names `C:\Program Files`, or another folder or drive**, and Net
Switch is installed there, it was opened up afterwards. Uninstall Net Switch and
keep your settings, then install it in the folder the installer suggests.

## Where Net Switch keeps its files

An installed copy uses four places:

| Folder | What's in it |
| --- | --- |
| `C:\Program Files\Net Switch` | The installed versions, desktop launcher and protected update files |
| `%LOCALAPPDATA%\Net Switch` | Your tray preferences (`tray-settings.json`), the window's own files (`WebView2`) and settings retained from older installations |
| `%ProgramData%\Net Switch` | Routing settings, usage, Windows undo records, service logs (see [Problem reports](#problem-reports)) and update recovery records (administrators only) |
| `%ProgramData%\Net Switch Engine Ownership` | The routing engine's lock and its notes about Net Switch's own network adapter (administrators only) |

While it runs, there are also two folders called `NetSwitchWorker-…` in
`%ProgramData%`: small parts of Net Switch that read your network with fewer
rights run from there. Uninstalling removes them.

Settings from older versions, with a cable and a second connection, become two
lines the first time a newer version starts, with every app keeping its line.

If `settings.json` is damaged, Net Switch keeps a copy as
`settings.json.corrupt-…` and starts from the backup, or from the defaults if
the backup is damaged too. A single setting with an impossible value goes back
to its default on its own.

Uninstalling removes the program folder and the entry that starts Net Switch
with Windows. It asks two things first: whether to undo the Windows settings Net
Switch changed, and whether to delete your lines, app choices and usage as well.

- **No** to deleting keeps the two folders in `%ProgramData%`. Install Net
  Switch again, press **Turn on**, and everything is as you left it. An uninstall
  that asks nothing, like `winget uninstall`, keeps them too.
- **Yes** deletes both folders. If undoing the Windows settings fails, they stay
  anyway, so that installing Net Switch again can still undo them.

The Wintun network driver stays in Windows, because other VPN programs may use it
too.

Versions up to 1.2.4 delete the first folder without asking. Your per-user files
in `%LOCALAPPDATA%\Net Switch` always stay. Delete that folder if you don't want
them.

## Updates

A minute after it starts, and then twice a day, Net Switch asks GitHub whether
a newer version is out. If one is, the window shows a notice with three
buttons:

- **Update now** downloads and checks the signed installer, then installs it
  and reopens Net Switch with your settings. Routing reconnects during the
  installation. If you turn routing off, it stays off.
- **What's new** opens the release notes.
- **Not now** hides that version. You'll hear about the next one.

The Windows tray icon's right-click menu offers the same update. On Linux,
use your package manager; the notice links to the release notes.

An installer that fails its signature check is never run. If installation
fails, Net Switch tries to restore the previous version and your saved
settings, and tells you whether that worked. If Windows needs a restart,
you can restart it when convenient.

To check right away, press **Check now** in the window's **Settings**. It works
even with the automatic checks turned off, and it also brings back a version
you said **Not now** to.

Net Switch downloads and installs an update only when you choose **Update
now**. To stop the automatic checks, turn off **Check for updates** in the
window's **Settings**.

## Limitations

- IPv6 is routed only while every line has an IPv6 address on the internet,
  apart from VPN and proxy lines no app uses.
  Otherwise Net Switch turns IPv6 connections away and apps use IPv4
  instead. To always keep apps on IPv4, set
  `"ipv6": "off"` in `settings.json` while Net Switch is closed.
- One connection always uses one line (see [Combining](#combining-your-lines)).
- Traffic to devices on your own networks (router pages, printers, other PCs)
  isn't routed or listed per app. The line meters include it.
- Virtual machines, WSL and Docker can't have a line of their own. Windows
  doesn't tell Net Switch which program their traffic belongs to, so it shows up
  as **Unknown app** and goes where apps without a line go.
- Speeds are sampled once a second, so very short connections are undercounted.
- A speed meter that adds up all network adapters counts your traffic twice
  while routing is on: once in Net Switch's own adapter, **NetSwitch Tunnel**,
  and once on your line.
- Net Switch is built and tested on Windows 11 x64 with one Ethernet adapter and
  one USB Wi-Fi adapter. Other setups (Windows 10, VPNs other than WireGuard,
  phone tethering, three lines or more, non-English Windows) should work but
  haven't been tested much yet. Reports are welcome.

## Troubleshooting

- **The window says routing stopped.** Press **Details** in the message to see
  why. Net Switch also tries again by itself, up to five times (see
  [When a line drops](#when-a-line-drops)). If it keeps failing, make a
  [problem report](#problem-reports).
- **A message says any program can change the C: drive**, or a folder on it. See
  [When the C: drive was opened up](#when-the-c-drive-was-opened-up).
- **Nothing opens when I start Net Switch.** Its background service may still
  be starting; the window opens by itself once it answers. If the service can't
  start, a message says so after about 15 seconds (versions up to 1.2.4 say
  nothing). Download the newest installer then and run it, which repairs the
  service. Your settings stay, unless other programs could change them too:
  then Net Switch starts with new ones. If that doesn't help, make a
  [problem report](#problem-reports) from a PowerShell window opened as
  administrator.
- **The internet stopped working and Net Switch won't open.** Open PowerShell
  as administrator and run:

  ```powershell
  Stop-Service NetSwitch
  ```

  Routing stops and every app uses Windows' normal connection again. Net Switch
  stays off until you open it again and press **Turn on**.
- **A website keeps signing me out.** Stop combining, or put that browser on one
  line.
- **A line shows Checking… for a long time.** Its address came back but its
  internet tests keep failing. Check the phone's mobile data or the router.

### Problem reports

A problem report is a text file with Net Switch's newest log lines, made for
attaching to a [bug report](https://github.com/kekawia/net-switch/issues/new/choose).
Before you see it, Net Switch replaces personal details: user and computer
names, email addresses, public IP addresses, hardware addresses and IDs. Each
one gets its own label, so `[user-1]` is the same account everywhere in the
file. Your own network's addresses, like `192.168.1.20`, stay: they show which
line something happened on. Nothing is sent anywhere. Read the file before you
share it.

On Windows, run this in PowerShell. While Net Switch is running, you don't
need to be an administrator:

```powershell
& "$env:ProgramFiles\Net Switch\$(Get-Content "$env:ProgramFiles\Net Switch\current")\netswitchctl.exe" diagnostics --out "$HOME\Desktop\netswitch-report.txt"
```

On Linux:

```sh
netswitchctl diagnostics --out ~/netswitch-report.txt
```

If Net Switch isn't running, run the same command as administrator (with
`sudo` on Linux) and it reads the logs itself.

The logs are `NetSwitch.log` (the service) and `NetSwitchEngine.log` (the
routing engine) in `%ProgramData%\Net Switch`, or `/var/lib/netswitch` on Linux.
Only administrators can open them.
