package main

import (
	"errors"
	"fmt"
	"netscope/threatdb"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

const version = "1.2.3"

type need struct {
	Feature string `json:"feature"`
	State   string `json:"state"`
	Details string `json:"details"`
}
type prerequisites struct {
	Version  string `json:"version"`
	Platform string `json:"platform"`
	Items    []need `json:"items"`
}

func (r *prerequisites) add(name, status, explanation string) {
	r.Items = append(r.Items, need{name, status, explanation})
}
func (r *prerequisites) check(ok bool, name, present, missing string) {
	if ok {
		r.add(name, "Detected", present)
	} else {
		r.add(name, "Check", missing)
	}
}
func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// This preflight never starts an executable, visits a URL, reads traffic,
// opens a capture driver or requests firewall access. The public demo only
// lists requirements and never probes the machine serving it.
func dependencies(opt Options, inspect bool) prerequisites {
	r := prerequisites{Version: version, Platform: "Windows and Linux x64"}
	r.add("Dashboard and AI", "Included", "Use a current desktop browser. The UI, SQLite, local models and offline replay are built in.")
	library, err := threatdb.Open()
	groups, gerr := threatdb.OpenCategories()
	if err != nil || gerr != nil || !library.VerifySearch() {
		r.add("Threat database", "Failed", "The bundled index or website lists failed validation. Reinstall a verified package.")
	} else {
		r.add("Threat database", "Verified", fmt.Sprintf("%d file hashes, %d domains, %d IPs and %d website categories.", library.Info.Files, library.Info.Domains, library.Info.Addresses, len(groups)))
	}
	if inspect {
		r.Platform = map[string]string{"windows": "Windows 10 / 11", "linux": "Linux"}[runtime.GOOS] + " x64"
		r.platformChecks()
		folder, err := downloadsPath(opt.WatchDir)
		found := false
		if err == nil {
			info, err := os.Lstat(folder)
			found = err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
		}
		r.check(found, "Download checks", "Local downloads folder found. Protection watches newly completed files.", "Create a local Downloads folder or supply --watch-dir with an absolute local directory.")
		snort := opt.Snort
		if snort == "" {
			snort = "snort"
		}
		_, err = exec.LookPath(snort)
		if err == nil {
			r.add("Snort sensor", "Detected", "Executable found. Managed capture requires Snort 3, a trusted config, DAQ and rules.")
		} else {
			r.add("Snort sensor", "Optional", "Supply --snort-bin for managed Snort 3. Reading Snort or Suricata logs works without it.")
		}
	} else {
		r.add("Read-only monitoring", "Built in", "Windows IP Helper or Linux procfs. Run NetScope System Check on the target device to inspect prerequisites.")
		r.add("Packet capture", "Optional", "Windows uses Npcap. Linux requires CAP_NET_RAW. Monitor mode needs neither.")
		r.add("Automatic blocks", "Optional", "Windows needs elevation and the Base Filtering Engine. Linux needs nftables and CAP_NET_ADMIN.")
		r.add("Manual blocks", "Optional", "Windows uses elevated Windows PowerShell and Defender Firewall. Linux uses privileged iptables and ip6tables.")
		r.add("Snort sensor", "Optional", "Use Snort 3 with a trusted config, DAQ and rules. Reading alert logs works without a local sensor.")
	}
	r.add("Home network", "Built in", "Passive IPv4 gateway and local device list. Direct pairing needs an owned, compatible HTTPS router and parent PIN. No router is contacted by this check.")
	r.add("Parental controls", "Optional", "Requires the paired NetScope Family extension in a Chrome or Edge profile that allows local extensions.")
	return r
}
func (r prerequisites) report() (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "NetScope %s | System check | %s\r\n\r\n", r.Version, r.Platform)
	var err error
	for _, item := range r.Items {
		fmt.Fprintf(&b, "[%s] %s\r\n  %s\r\n\r\n", item.State, item.Feature, item.Details)
		if item.State == "Failed" {
			err = errors.New("required components failed verification")
		}
	}
	b.WriteString("This read-only check inspects prerequisites, not live enforcement.\r\n")
	b.WriteString("Optional components are only needed for their respective features.\r\n")
	b.WriteString("No packets were captured, connections opened or system settings changed.\r\n")
	return b.String(), err
}
