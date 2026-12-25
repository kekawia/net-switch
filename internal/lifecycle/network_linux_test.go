package lifecycle

import (
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/kekawia/net-switch/internal/prefixes"
)

// CI runs this as root with its own network and its own /sys, never in the
// network of the machine it runs on.
func TestNetworkReadingOfRealVPNs(t *testing.T) {
	if os.Getenv("NETSWITCH_ISOLATED_NETNS") != "1" {
		t.Skip("requires CI's isolated network namespace")
	}
	own, _ := os.Readlink("/proc/self/ns/net")
	if initial, _ := os.Readlink("/proc/1/ns/net"); own == "" || own == initial || os.Geteuid() != 0 {
		t.Fatal("refusing to change the network of the machine")
	}
	serverAndGame := []netip.Prefix{netip.MustParsePrefix("162.249.72.0/21"), netip.MustParsePrefix("203.0.114.7/32")}
	commands := []string{
		"link add cable type veth peer name router",
		"address add 192.0.2.10/24 dev cable",
		"link set cable up",
		"link set router up",
		"route add default via 192.0.2.1 dev cable",
	}
	for _, name := range []string{"wgall", "wglist", "wgoffice"} {
		commands = append(commands, "link add "+name+" type wireguard", "address add 10.8.0.2/24 dev "+name, "-6 address add 2001:db8:5::2/64 dev "+name, "link set "+name+" up")
	}
	// What wg-quick does for 0.0.0.0/0 and ::/0.
	commands = append(commands, "route add default dev wgall table 51820", "-6 route add default dev wgall table 51820")
	for _, p := range prefixes.Without(prefixes.AllIPv4, serverAndGame) {
		commands = append(commands, "route add "+p.String()+" dev wglist")
	}
	commands = append(commands, "route add 10.9.0.0/16 dev wgoffice", "route add 100.64.0.0/10 dev wgoffice",
		// Net Switch's own table for the line, and a default in reserve.
		"route add default dev wgoffice table 20101", "route add default dev wgoffice metric 4096")
	for _, command := range commands {
		if out, err := exec.Command("ip", strings.Fields(command)...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v: %s", command, err, out)
		}
	}
	reading, err := linuxCall("network", nil)
	if err != nil {
		t.Fatal(err)
	}
	type judged struct {
		all, ipv6 bool
		leftOut   []netip.Prefix
	}
	want := map[string]judged{
		"wgall":    {all: true, ipv6: true},
		"wglist":   {all: true, leftOut: serverAndGame}, // its IPv6 leads nowhere
		"wgoffice": {ipv6: true},
	}
	got := map[string]judged{}
	for _, v := range reading.(map[string]any)["vpnAdapters"].([]map[string]any) {
		got[v["alias"].(string)] = judged{v["hasDefaultRoute"].(bool), v["ipv6"].(bool), v["leftOut"].([]netip.Prefix)}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("VPNs read as %+v, want %+v", got, want)
	}
	for _, raw := range reading.(map[string]any)["adapters"].([]any) {
		if a := raw.(map[string]any); a["alias"] == "cable" && (a["virtual"] != nil || a["gateway"] != "192.0.2.1") {
			t.Fatalf("the cable: %+v", a)
		}
	}
}
