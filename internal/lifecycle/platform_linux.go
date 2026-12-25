package lifecycle

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kekawia/net-switch/internal/desktop/xdg"
	"github.com/kekawia/net-switch/internal/lines"
	"github.com/kekawia/net-switch/internal/platform"
	linuxplatform "github.com/kekawia/net-switch/internal/platform/linux"
	"github.com/kekawia/net-switch/internal/platform/worker"
	"github.com/kekawia/net-switch/internal/prefixes"
	"golang.org/x/sys/unix"
)

type linuxPlatform struct {
	workers    worker.Supervisor
	enginePath string
}

func nativePlatform(c Config, log func(string)) platform.System {
	exe := filepath.Join(c.Directory, "netswitch-engine")
	return &linuxPlatform{
		workers:    worker.Supervisor{Executable: exe, Log: func(err error) { log(err.Error()) }},
		enginePath: exe,
	}
}
func (p *linuxPlatform) Call(ctx context.Context, op string, args map[string]any) (any, error) {
	return p.workers.Once(ctx, op, args)
}
func (p *linuxPlatform) Stream(ctx context.Context, mode string, emit func([]byte), report func(error)) {
	var args []string
	if mode == "outside" {
		args = []string{"--engine", p.enginePath}
	}
	p.workers.Stream(ctx, mode, args, emit, report)
}
func linuxCall(op string, args map[string]any) (any, error) {
	switch op {
	case "elevated":
		return os.Geteuid() == 0, nil
	case "architecture":
		return runtime.GOARCH, nil
	case "policy":
		return nil, nil
	case "meters":
		interfaces, err := net.Interfaces()
		if err != nil {
			return nil, err
		}
		adapters := []any{}
		for _, nic := range interfaces {
			if nic.Flags&net.FlagLoopback != 0 || isOwnCaptureInterface(nic.Name) {
				continue
			}
			read := func(name string) (uint64, error) {
				b, err := os.ReadFile(filepath.Join("/sys/class/net", nic.Name, "statistics", name))
				if err != nil {
					return 0, err
				}
				return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
			}
			rx, rxErr := read("rx_bytes")
			tx, txErr := read("tx_bytes")
			if rxErr != nil || txErr != nil {
				return nil, fmt.Errorf("read %s counters: %w", nic.Name, errors.Join(rxErr, txErr))
			}
			adapters = append(adapters, map[string]any{"alias": nic.Name, "rx": rx, "tx": tx})
		}
		// When the counters were read, on the system-wide monotonic clock, so a
		// reading delayed in the pipe does not make a line look faster.
		var ts unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
			return map[string]any{"adapters": adapters}, nil
		}
		return map[string]any{"adapters": adapters, "at": ts.Nano() / 1e6}, nil
	case "network":
		interfaces, err := net.Interfaces()
		if err != nil {
			return nil, err
		}
		adapters := []any{}
		vpnAdapters := []map[string]any{}
		routes := []any{}
		defaults := map[string]string{}
		b, err := os.ReadFile("/proc/net/route")
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) >= 8 && f[1] == "00000000" && f[7] == "00000000" {
				gateway, err := strconv.ParseUint(f[2], 16, 32)
				if err == nil {
					defaults[f[0]] = net.IPv4(byte(gateway), byte(gateway>>8), byte(gateway>>16), byte(gateway>>24)).String()
				}
			}
		}
		routesOf := linuxRoutes()
		pppoe := linuxPPPoE(interfaces)
		for _, nic := range interfaces {
			if nic.Flags&net.FlagLoopback != 0 || isOwnCaptureInterface(nic.Name) {
				continue
			}
			addresses, err := nic.Addrs()
			if err != nil {
				continue
			}
			ips := []any{}
			ipv6 := false
			ownCapture := false
			for _, address := range addresses {
				ip, _, err := net.ParseCIDR(address.String())
				if err != nil {
					continue
				}
				if ip.To4() != nil {
					if ip.String() == "198.18.0.1" {
						ownCapture = true
					}
					ips = append(ips, ip.String())
					if defaults[nic.Name] != "" {
						routes = append(routes, map[string]any{"interfaceAddress": ip.String(), "alias": nic.Name, "index": nic.Index})
					}
				} else if !ip.IsLinkLocalUnicast() {
					ipv6 = true
				}
			}
			if ownCapture {
				continue
			}
			status := "Down"
			if nic.Flags&net.FlagUp != 0 {
				status = "Up"
			}
			media := "Ethernet"
			if _, err := os.Stat(filepath.Join("/sys/class/net", nic.Name, "wireless")); err == nil {
				media = "Wireless"
			} else if linuxDeviceType(nic.Name) == "wwan" {
				media = lines.MobileMedia
			}
			entry := map[string]any{"alias": nic.Name, "name": nic.Name, "index": nic.Index, "ipv4s": ips, "ipv6": ipv6, "status": status, "mediaType": media, "gateway": defaults[nic.Name]}
			if pppoe && linuxDeviceType(nic.Name) == "ppp" {
				entry["dialled"] = true
			} else if isLinuxVPNInterface(nic) {
				entry["virtual"] = true
				var primary any
				if len(ips) > 0 {
					primary = ips[0]
				}
				leftOut, all, usesIPv6 := prefixes.OfVPN(routesOf[nic.Index], ipv6)
				vpnAdapters = append(vpnAdapters, map[string]any{
					"alias":           nic.Name,
					"index":           nic.Index,
					"status":          status,
					"ipv4":            primary,
					"ipv4s":           ips,
					"ipv6":            usesIPv6,
					"hasDefaultRoute": all,
					"leftOut":         leftOut,
				})
			}
			adapters = append(adapters, entry)
		}
		slices.SortFunc(vpnAdapters, func(a, b map[string]any) int {
			sa, _ := a["alias"].(string)
			sb, _ := b["alias"].(string)
			return strings.Compare(sa, sb)
		})
		out := map[string]any{"adapters": adapters, "defaultRoutes": routes, "readAt": time.Now().UnixMilli(), "policy": nil}
		if len(vpnAdapters) > 0 {
			out["vpnAdapters"] = vpnAdapters
		}
		return out, nil
	case "line-check":
		return map[string]any{"outcome": "engineUnavailable", "delay": nil}, nil
	case "close-tcp":
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return linuxplatform.CloseTCP(ctx, args)
	case "stop-process":
		// Guarded adapter children cannot survive the engine service on Linux.
		// Never kill a PID from a previous boot or a legacy untrusted PID file.
		return nil, errors.New("legacy PID cleanup is not used by the service adapter")
	}
	return nil, fmt.Errorf("Linux operation %q is not available", op)
}
func Worker(args []string) int {
	if len(args) == 2 && args[0] == "query" {
		var input map[string]any
		err := json.NewDecoder(os.Stdin).Decode(&input)
		var value any
		if err == nil {
			value, err = linuxCall(args[1], input)
		}
		out := map[string]any{"value": value}
		if err != nil {
			out["error"] = err.Error()
		}
		if json.NewEncoder(os.Stdout).Encode(out) != nil {
			return 1
		}
		return 0
	}
	if len(args) >= 1 && args[0] == "outside" {
		return linuxplatform.RunOutside(args[1:])
	}
	if len(args) == 1 && (args[0] == "network" || args[0] == "meters") {
		go linuxplatform.WatchStdinEOF()
		for {
			value, err := linuxCall(args[0], nil)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			if json.NewEncoder(os.Stdout).Encode(value) != nil {
				return 0
			}
			time.Sleep(2 * time.Second)
		}
	}
	fmt.Fprintln(os.Stderr, "unknown worker mode")
	return 2
}
func DesktopCall(_ context.Context, op string, args map[string]any) (any, error) {
	switch op {
	case "app-info":
		return xdg.AppInfo(xdg.ExtractStrings(args["paths"]), xdg.DefaultOptions()), nil
	case "installed-apps":
		return xdg.InstalledApps(xdg.DefaultOptions()), nil
	case "autostart":
		return desktopAutostart(nil)
	case "autostart-set":
		value, _ := args["on"].(bool)
		return desktopAutostart(&value)
	case "autostart-upgrade":
		return "unchanged", nil
	}
	return nil, fmt.Errorf("desktop operation %q refused", op)
}

func isOwnEngineTunName(lower string) bool {
	if len(lower) != 12 || !strings.HasPrefix(lower, "ns") {
		return false
	}
	for i := 2; i < len(lower); i++ {
		c := lower[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isOwnCaptureInterface(name string) bool {
	lower := strings.ToLower(name)
	if lower == "netswitch" || lower == "netswitch0" || isOwnEngineTunName(lower) {
		return true
	}
	if alias, err := os.ReadFile(filepath.Join("/sys/class/net", name, "ifalias")); err == nil {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(string(alias))), "netswitch:") {
			return true
		}
	}
	return false
}

var linuxExcludedPrefixes = []string{
	"docker", "br-", "veth", "virbr", "vnet", "cni", "flannel", "cali", "kube", "testisp",
}

var linuxKernelFallbackDevices = map[string]bool{
	"tunl0": true, "sit0": true, "gre0": true, "gretap0": true,
	"erspan0": true, "ip6tnl0": true, "ip6gre0": true, "ip_vti0": true, "ip6_vti0": true,
}

// linuxDeviceType is what the driver calls the device: "wireguard", "ppp",
// "wwan" for a SIM card's, or nothing.
func linuxDeviceType(name string) string {
	uevent, err := os.ReadFile(filepath.Join("/sys/class/net", name, "uevent"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(uevent), "\n") {
		if kind, found := strings.CutPrefix(line, "DEVTYPE="); found {
			return kind
		}
	}
	return ""
}

// linuxPPPoE reports whether the PC's ppp interfaces are internet connections
// it dials itself, and not VPNs such as PPTP. The kernel lists its PPPoE
// sessions, a heading and a line for each, but not which interface has which.
// With a VPN next to them they all count as VPNs, as before.
func linuxPPPoE(interfaces []net.Interface) bool {
	sessions, err := os.ReadFile("/proc/net/pppoe")
	if err != nil {
		return false // the kernel has none
	}
	links := 0
	for _, nic := range interfaces {
		if linuxDeviceType(nic.Name) == "ppp" {
			links++
		}
	}
	return links > 0 && strings.Count(string(sessions), "\n") > links
}

func isLinuxVPNInterface(nic net.Interface) bool {
	lower := strings.ToLower(nic.Name)
	if isOwnCaptureInterface(lower) || linuxKernelFallbackDevices[lower] {
		return false
	}
	for _, prefix := range linuxExcludedPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	sysDir := filepath.Join("/sys/class/net", nic.Name)
	if _, err := os.Stat(filepath.Join(sysDir, "master")); err == nil {
		return false
	}
	switch linuxDeviceType(nic.Name) {
	case "wireguard", "ppp":
		return true
	case "wwan": // a SIM card's, often without an Ethernet header, like a tunnel
		return false
	}
	if _, err := os.Stat(filepath.Join(sysDir, "tun_flags")); err == nil {
		return true
	}
	if rawType, err := os.ReadFile(filepath.Join(sysDir, "type")); err == nil {
		switch strings.TrimSpace(string(rawType)) {
		case "65534", "512", "768", "769", "776", "778":
			return true
		}
	}
	return nic.Flags&net.FlagPointToPoint != 0
}

// linuxRoutes lists where the routes of each interface lead, by its index. A
// VPN may keep its routes in a table of its own. Ours are left out, and
// defaults in reserve, which take no traffic while there is another.
func linuxRoutes() map[int][]netip.Prefix {
	out := map[int][]netip.Prefix{}
	for _, family := range []int{syscall.AF_INET, syscall.AF_INET6} {
		rib, err := syscall.NetlinkRIB(syscall.RTM_GETROUTE, family)
		if err != nil {
			continue
		}
		msgs, err := syscall.ParseNetlinkMessage(rib)
		if err != nil {
			continue
		}
		for _, msg := range msgs {
			if oif, to, ok := linuxRoute(&msg); ok {
				out[oif] = append(out[oif], to)
			}
		}
	}
	return out
}

func linuxRoute(msg *syscall.NetlinkMessage) (oif int, to netip.Prefix, ok bool) {
	if msg.Header.Type != syscall.RTM_NEWROUTE || len(msg.Data) < syscall.SizeofRtMsg {
		return 0, to, false
	}
	const rtaTable = 15
	bits := int(msg.Data[1])
	table := uint32(msg.Data[4])
	if msg.Data[7] != syscall.RTN_UNICAST || msg.Data[6] == 186 {
		return 0, to, false
	}
	attrs, err := syscall.ParseNetlinkRouteAttr(msg)
	if err != nil {
		return 0, to, false
	}
	addr := netip.IPv4Unspecified()
	if msg.Data[0] == syscall.AF_INET6 {
		addr = netip.IPv6Unspecified()
	}
	var priority uint32
	for _, attr := range attrs {
		if attr.Attr.Type == syscall.RTA_DST {
			addr, _ = netip.AddrFromSlice(attr.Value)
		}
		if len(attr.Value) < 4 {
			continue
		}
		switch value := binary.NativeEndian.Uint32(attr.Value[:4]); attr.Attr.Type {
		case rtaTable:
			table = value
		case syscall.RTA_OIF:
			oif = int(value)
		case syscall.RTA_PRIORITY:
			priority = value
		}
	}
	own := table >= 20100 && table <= 20355 || table >= 21000 && table <= 21255
	reserve := bits == 0 && table == syscall.RT_TABLE_MAIN && priority >= 4096
	if oif <= 0 || table == syscall.RT_TABLE_LOCAL || own || reserve {
		return 0, to, false
	}
	to = netip.PrefixFrom(addr, bits)
	return oif, to, to.IsValid()
}
