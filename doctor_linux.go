package main

import (
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

func effectiveBits(status string) uint64 {
	for line := range strings.Lines(status) {
		if raw, ok := strings.CutPrefix(line, "CapEff:"); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(raw), 16, 64)
			if err == nil {
				return n
			}
			break
		}
	}
	return 0
}

func systemCommand(name string) string {
	for _, dir := range []string{"/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/"} {
		if p, err := exec.LookPath(dir + name); err == nil {
			return p
		}
	}
	return ""
}

func (r *prerequisites) platformChecks() {
	status, _ := os.ReadFile("/proc/self/status")
	caps := effectiveBits(string(status))
	admin := caps&(1<<unix.CAP_NET_ADMIN) != 0
	_, openErr := exec.LookPath("xdg-open")
	r.check(openErr == nil, "Browser launcher", "xdg-open found. A desktop browser is required.", "Install xdg-utils for automatic opening or open the printed local link in your browser.")
	r.check(unix.Access("/proc/net/dev", unix.R_OK) == nil && unix.Access("/proc/net/tcp", unix.R_OK) == nil, "Read-only monitoring", "The procfs counters and TCP table are accessible.", "Monitor mode needs readable /proc/net/dev and /proc/net/tcp.")
	r.check(caps&(1<<unix.CAP_NET_RAW) != 0, "Packet capture", "CAP_NET_RAW is present. The kernel must permit AF_PACKET.", "Packet capture needs CAP_NET_RAW. Monitor mode works without it.")
	nft := systemCommand("nft") != ""
	info := "Install nftables and use an authorized session with CAP_NET_ADMIN."
	if nft {
		info = "nftables found. Automatic blocks require CAP_NET_ADMIN in the nft process."
	} else if admin {
		info = "Install nftables for temporary TCP protection."
	}
	r.check(nft && admin, "Automatic blocks", "nftables and CAP_NET_ADMIN detected. Protection tests access on launch.", info)
	v4, v6 := systemCommand("iptables") != "", systemCommand("ip6tables") != ""
	if v4 && v6 {
		r.check(admin, "Manual blocks", "iptables, ip6tables and CAP_NET_ADMIN detected. The tools also need privileges.", "Manual firewall actions require CAP_NET_ADMIN in iptables and ip6tables.")
	} else {
		missing := "iptables and ip6tables"
		if v4 {
			missing = "ip6tables"
		} else if v6 {
			missing = "iptables"
		}
		r.add("Manual blocks", "Optional", "Install "+missing+" for full IPv4 and IPv6 support. Manual rules require CAP_NET_ADMIN.")
	}
}
func manualCommands() map[string]string {
	result := map[string]string{}
	for _, cmd := range []string{"iptables", "ip6tables"} {
		if p := systemCommand(cmd); p != "" {
			result[cmd] = p
		}
	}
	return result
}
