# Third-party software

Net Switch's own code is under the MIT license (see `LICENSE`). The Windows
installer and the Linux packages also include the components below, each under
its own license. "MIT" applies to Net Switch's code only, not to the installer
or packages as a whole. On Windows, the installed copy keeps each license text
in its `licenses` folder.

## Shipped as their own files (Windows)

### Wintun 0.14.1

- What it does here: the Windows driver behind the virtual network adapter,
  from the official
  [wintun-0.14.1.zip](https://www.wintun.net/builds/wintun-0.14.1.zip) build.
- Copyright (C) WireGuard LLC. Distributed under the Wintun prebuilt-binaries
  license, which allows shipping it unmodified with other software:
  `licenses\wintun-LICENSE.txt`.

### Microsoft Edge WebView2 Loader

- What it does here: `WebView2Loader.dll`
  v1.0.4314.35, from
  [Microsoft.Web.WebView2](https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.4314.35),
  lets the Net Switch window show itself in the Edge WebView2 control.
- License text: `licenses\webview2-LICENSE.txt`.

## Compiled into Net Switch's own programs

### Go runtime and Go modules

Net Switch's programs are written in Go, so the Go runtime and standard
library (Go 1.27.5) are compiled into them, unmodified, together with these
modules:

- [golang.org/x/sys](https://pkg.go.dev/golang.org/x/sys),
  [golang.org/x/time](https://pkg.go.dev/golang.org/x/time) and
  [golang.org/x/exp](https://pkg.go.dev/golang.org/x/exp): copyright The Go
  Authors, BSD-3-Clause, the same text as Go's own: `licenses\go-LICENSE.txt`.
- [google/btree](https://github.com/google/btree) v1.1.2: Apache License 2.0,
  `licenses\btree-LICENSE.txt`.
- [gVisor](https://gvisor.dev)'s network stack: copyright The gVisor Authors,
  Apache License 2.0, `licenses\gvisor-LICENSE.txt` and
  `licenses\gvisor-AUTHORS.txt`. Net Switch modifies eleven of its files, each
  with a modification notice (see below).

The Linux packages also include:

- [wireguard-go](https://git.zx2c4.com/wireguard-go), unmodified, for Linux
  TUN I/O;
- [cilium/ebpf](https://github.com/cilium/ebpf), unmodified, for loading eBPF
  programs and maps;
- [netlink](https://github.com/vishvananda/netlink) and
  [netns](https://github.com/vishvananda/netns), unmodified, for Linux routing
  and network namespaces;
- [godbus/dbus](https://github.com/godbus/dbus) v5.2.4 (BSD-2-Clause), to show
  pairing codes through the owner's session bus;
- [fyne.io/systray](https://github.com/fyne-io/systray) v1.12.2 (Apache License
  2.0), for the Linux tray menu.

Their license texts are kept in this repository's `vendor` folder.

### gVisor changes

The generator (`scripts/generate-gvisor.mjs`) applies these patches, in
filename order, to the pinned upstream files:

- `third_party/gvisor-local-close.patch` adds the opt-in local-app close
  admission, TIME_WAIT handling, the retained-buffer budget and buffer
  accounting hooks in five files. It also adds `dispatcher_netswitch_test.go`,
  marked "Net Switch addition, not upstream".
- `third_party/gvisor-provenance.patch` carries packet provenance across
  packet clones, conservative IPv4/IPv6 fragment reassembly and TCP forwarder
  requests in three files (`packet_buffer.go`, `reassembler.go` and
  `forwarder.go`). It also adds `provenance_netswitch_test.go`, marked "Net
  Switch addition, not upstream".
- `third_party/gvisor-rto-recovery.patch` changes `rack.go` and `snd.go` to
  keep TCP timeout recovery going until its flight drains.
- `third_party/gvisor-sack-cache.patch` shares a bounded SACK node cache in
  `sack_scoreboard.go`, so idle connections need no private node free list.
- `third_party/gvisor-tcp-retry-limit.patch` changes `snd.go` so only
  retransmission timeouts count against a connection's retry limit, not fast
  or RACK resends.
- `third_party/gvisor-tlp-recovery.patch` changes `rack.go` to align RACK
  tail-loss probe scheduling and episode completion with RFC 8985.
- `third_party/gvisor-window-bound.patch` changes `snd.go` to bound new
  segments to a quarter of the largest window the receiver has offered, so a
  small window still holds two or more segments. It also adds
  `window_netswitch_test.go`, marked "Net Switch addition, not upstream".

The license and authors are kept in the generated source and vendor trees.

## Lucide icons

- What it does here: the shapes of several icons in the window and tray.
- ISC license (with some icons from Feather under MIT): see
  `licenses\lucide-ISC.txt`.

## Modules in the Linux engine

The list below is generated from the compiled Linux production binary by
`scripts/engine-notices.mjs` and checked in CI. A new compiled module needs a
license review before it can be added.

<!-- engine-modules:start -->
Go 1.27.5 runtime and standard library: BSD-3-Clause (the toolchain's LICENSE and PATENTS).

- github.com/cilium/ebpf `v0.22.0`, MIT; license: `vendor/github.com/cilium/ebpf/LICENSE`.
- github.com/godbus/dbus/v5 `v5.2.4`, BSD-2-Clause; license: `vendor/github.com/godbus/dbus/v5/LICENSE`.
- github.com/google/btree `v1.1.2`, Apache-2.0; license: `vendor/github.com/google/btree/LICENSE`.
- github.com/vishvananda/netlink `v1.3.1`, Apache-2.0; license: `vendor/github.com/vishvananda/netlink/LICENSE`.
- github.com/vishvananda/netns `v0.0.5`, Apache-2.0; license: `vendor/github.com/vishvananda/netns/LICENSE`.
- golang.org/x/exp `v0.0.0-20250711185948-6ae5c78190dc`, BSD-3-Clause; license: `vendor/golang.org/x/exp/LICENSE`.
- golang.org/x/net `v0.59.0`, BSD-3-Clause; license: `vendor/golang.org/x/net/LICENSE`.
- golang.org/x/sys `v0.49.0`, BSD-3-Clause; license: `vendor/golang.org/x/sys/LICENSE`.
- golang.org/x/time `v0.15.0`, BSD-3-Clause; license: `vendor/golang.org/x/time/LICENSE`.
- golang.zx2c4.com/wireguard `v0.0.0-20261006164505-2631ce99a06f`, MIT; license: `vendor/golang.zx2c4.com/wireguard/LICENSE`.
- gvisor.dev/gvisor `v0.0.0-20261017122056-1b7906fdee8c`, Apache-2.0; license: `third_party/gvisor/LICENSE`.
<!-- engine-modules:end -->
