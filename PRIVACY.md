# Privacy

Net Switch has no account, no ads and no telemetry of its own. I don't run a
server for it, and Net Switch itself sends nothing about you or your apps to me
or to anyone else. On Windows, Microsoft made the part that shows the window, and
that part [reports to Microsoft](#the-window).

This page covers Net Switch 1.0 and later, on Windows and Linux.

## What it keeps on your PC

On Windows this is all in `%ProgramData%\Net Switch`, which only administrators
can open. On Linux it's in `/var/lib/netswitch`, which only root can open.

- **Settings:** your lines, with the names and data caps you gave them; proxies
  you added and VPNs it found; what you chose for each app; the sites and
  addresses you send on another line; and which account on the PC controls Net
  Switch.
- **Usage:** how much data was used by each line, and by every app that went
  online while routing was on. These are totals, without times or sites. For data
  caps it also keeps how much each line used per day, for the last month. An app is
  listed by the path of its file and stays until you [delete it](#how-to-delete-it).
  On Windows, the name of the Wi-Fi network a line was last on is kept too.
- **Logs:** what its services did, when, and what went wrong. They can contain
  the names of your account and your PC, program paths, the names of your lines
  and networks, and IP addresses. Each log file starts over at 5 MB, and only the
  one before it is kept. On Linux the log also goes to the system's journal. On
  Windows a service's errors also go to Windows' event log. If you press **Fix it
  for me** in the installer, that log also says who could change the folder before,
  by the ID of each account.
- **Proxy logins:** the user name and password of proxies you added. On Windows
  they're encrypted. On Linux they aren't, but only root can read the file. Net
  Switch never sees a VPN's password. On Windows, when WireGuard tells it the
  address of a VPN's server, that VPN's keys come along. Net Switch clears them
  from memory right away, and never saves or sends them.
- **Undo and update records**, on Windows: how Windows was set before Net Switch
  changed it, what the last update did, and a copy of your settings, usage and
  proxy logins from before that update.

Net Switch doesn't keep a list of the sites your apps visit. If you send some of
an app's sites on another line, it reads the site's name at the start of that
app's new connections. That happens on your PC, and it forgets the name soon after
the connection ends.

## What it sends

Your apps' own traffic goes straight out through your own connections, never
through a server of mine. On its own, Net Switch makes two kinds of requests.
They say nothing about you or your apps. Like any request, they show the public
internet address of the line they use.

- **Line checks**, while routing is on with two lines or more (a VPN or proxy
  counts as a line): about every 15 seconds for each line, a small request to
  Cloudflare (1.1.1.1), Google (8.8.8.8) or Quad9 (9.9.9.9), to see whether the
  line works. You can use other addresses under **Settings → Advanced → Test
  sites**. When you press **Test** on a proxy, one such request goes through that
  proxy.
- **Update checks**, a minute after it starts and then twice a day: it asks GitHub
  for the newest version and says which version is asking. You can turn this off
  with **Check for updates** in the settings. On Windows, the update itself is only
  downloaded when you press **Update now**. On Linux it comes from your package
  manager.

[SECURITY.md](SECURITY.md#what-it-sends-over-the-network) has the details. These
companies' own policies:
[Cloudflare](https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/),
[Google](https://developers.google.com/speed/public-dns/privacy),
[Quad9](https://quad9.net/privacy/policy/) and
[GitHub](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement).

A [problem report](docs/user-guide.md#problem-reports) is a file you make
yourself. Net Switch doesn't send it anywhere.

### The window

On Windows, the window is shown by Microsoft Edge WebView2, a part made by
Microsoft that includes Microsoft Defender SmartScreen. It collects information,
crash reports included, and sends it to Microsoft, as described in
[Microsoft's privacy statement](https://aka.ms/privacy) and
[its page about SmartScreen](https://learn.microsoft.com/en-us/legal/microsoft-edge/privacy#smartscreen).
You can turn off the optional part under **Diagnostics & feedback** in Windows'
privacy settings.

On Linux, and on Windows without WebView2, the window opens in your browser, where
your browser's own rules apply.

## How to delete it

- **Windows:** uninstall Net Switch and answer **Yes** when it asks whether to
  delete your lines, app choices and usage too. That deletes
  `%ProgramData%\Net Switch` with everything listed above, and
  `%ProgramData%\Net Switch Engine Ownership`, which holds nothing about you. An
  uninstall that asks nothing, like `winget uninstall`, keeps both, so delete
  those folders yourself. Versions up to 1.2.4 delete the first one without
  asking and leave the second.

  Your tray preferences, the window's own files and anything from a version
  before 1.0 stay in `%LOCALAPPDATA%\Net Switch`. Delete that folder if you don't
  want them.
- **Linux:** removing the package keeps your data for a later install. To delete
  it, remove `/var/lib/netswitch`, `~/.config/netswitch` and
  `~/.config/autostart/netswitch.desktop`.

## Questions

[Open an issue](https://github.com/kekawia/net-switch/issues). Everybody can read
it, so leave out anything private. Every change to this page is in its
[history](https://github.com/kekawia/net-switch/commits/main/PRIVACY.md).
