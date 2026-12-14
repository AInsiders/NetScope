package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

type Firewall interface {
	Name() string
	Set(netip.Addr, bool) error
}

type runCommand func(string, ...string) (string, int, error)
type nativeFirewall struct {
	windows bool
	run     runCommand
}

func (n nativeFirewall) Name() string {
	if n.windows {
		return "Windows Defender Firewall"
	}
	return "Linux iptables"
}

func hostFirewall() (Firewall, error) {
	n := nativeFirewall{windows: runtime.GOOS == "windows"}
	paths := manualCommands()
	if len(paths) == 0 {
		if n.windows {
			return nil, errors.New("Windows PowerShell is required for manual rules")
		}
		return nil, errors.New("install iptables or start without --firewall")
	}
	n.run = func(name string, args ...string) (string, int, error) {
		if paths[name] == "" {
			return "", -1, fmt.Errorf("%s unavailable", name)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, paths[name], args...)
		data, err := cmd.CombinedOutput()
		code := -1
		if cmd.ProcessState != nil {
			code = cmd.ProcessState.ExitCode()
		}
		out := strings.TrimSpace(string(data))
		if ctx.Err() != nil {
			return "", -1, errors.New("firewall request timed out")
		}
		return out, code, err
	}
	return n, nil
}
func failure(out string, err error) error {
	msg := out
	if msg == "" {
		msg = err.Error()
	}
	if len(msg) > 360 {
		msg = msg[:360]
	}
	return fmt.Errorf("host firewall: %s", msg)
}

func (n nativeFirewall) Set(ip netip.Addr, add bool) error {
	if !ip.IsValid() || ip.Zone() != "" {
		return errors.New("invalid remote address")
	}
	addr := ip.String()
	if n.windows {
		// The only variable text here is a canonical, zone-free IP and its digest.
		id := fmt.Sprintf("NetScope-%x", sha256.Sum256([]byte(addr)))
		script := "$ErrorActionPreference='Stop'; $id='" + id + "'; $ip='" + addr + "'; "
		if add {
			script += `$created=@(); try {
 foreach ($dir in @('Inbound','Outbound')) {
   $key=$id+'-'+$dir
   $found=Get-NetFirewallRule -Name $key -ErrorAction SilentlyContinue
   if ($found) {
     if ($found.Group -ne 'NetScope' -or $found.Enabled -ne 'True' -or $found.Action -ne 'Block' -or $found.Direction -ne $dir -or ($found | Get-NetFirewallAddressFilter).RemoteAddress -notcontains $ip) { throw 'Conflicting or disabled NetScope rule' }
   } else {
     New-NetFirewallRule -Name $key -Group 'NetScope' -DisplayName ('NetScope '+$dir+' '+$ip) -Direction $dir -RemoteAddress $ip -Profile Any -Action Block -Enabled True | Out-Null
     $created+=$key
   }
 }
} catch { foreach($key in $created){Remove-NetFirewallRule -Name $key -ErrorAction Continue}; throw }`
		} else {
			script += `foreach ($dir in @('Inbound','Outbound')) {
 $found=Get-NetFirewallRule -Name ($id+'-'+$dir) -ErrorAction SilentlyContinue
 if ($found -and $found.Group -eq 'NetScope') { $found | Remove-NetFirewallRule }
}`
		}
		out, _, err := n.run("powershell", "-NoProfile", "-NonInteractive", "-Command", script)
		if err != nil {
			return failure(out, err)
		}
		return nil
	}
	bin := "iptables"
	if ip.Is6() {
		bin = "ip6tables"
	}
	type part struct{ chain, match string }
	parts := []part{{"INPUT", "-s"}, {"OUTPUT", "-d"}}
	change := func(p part, op string) (bool, error) {
		args := []string{"-w", "4", op, p.chain, p.match, addr, "-m", "comment", "--comment", "NetScope", "-j", "DROP"}
		out, code, err := n.run(bin, args...)
		if op == "-C" && code == 1 && !strings.Contains(strings.ToLower(out), "permission denied") {
			return false, nil
		}
		if err != nil {
			return false, failure(out, err)
		}
		return true, nil
	}
	done := []part{}
	for _, p := range parts {
		has, err := change(p, "-C")
		if err == nil && has == add {
			continue
		}
		if err == nil {
			op := "-I"
			if !add {
				op = "-D"
			}
			_, err = change(p, op)
		}
		if err != nil {
			undo := "-D"
			if !add {
				undo = "-I"
			}
			for _, prev := range done {
				if _, e := change(prev, undo); e != nil {
					err = errors.Join(err, fmt.Errorf("rollback failed: %w", e))
				}
			}
			return err
		}
		done = append(done, p)
	}
	return nil
}

func (a *App) changeRule(address, action, reason, source string) error {
	a.ops.Lock()
	defer a.ops.Unlock()
	ip, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil || ip.Zone() != "" {
		return errors.New("enter one IPv4 or IPv6 address")
	}
	ip = ip.Unmap()
	address = ip.String()
	a.mu.RLock()
	prev, exists := a.rules[address]
	local := a.locals[ip]
	pinned := a.pinned[ip]
	_, leased := a.temporary[address]
	canBlock := a.sys.Firewall
	a.mu.RUnlock()
	// Automatic decisions have a separate, expiring and port-scoped path.
	// Even a stale caller must never promote one to a permanent IP block.
	if source == "Automatic" {
		return nil
	}
	if leased && action == "remove" {
		return a.releaseAuto(address, "Manual undo")
	}
	if action == "block" && pinned {
		return errors.New("this peer was connected when protection started and is protected for this session")
	}
	if action != "block" && action != "trust" && action != "remove" {
		return errors.New("unknown rule action")
	}
	if action != "remove" {
		if exists {
			return errors.New("an existing rule must be removed first")
		}
		if !ip.IsGlobalUnicast() || local || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return errors.New("choose a remote unicast address, not this device or a reserved address")
		}
		for _, p := range a.opt.Protected {
			if action == "block" && p.Contains(ip) {
				return errors.New("this management address is protected")
			}
		}
		if len(reason) > 240 {
			return errors.New("reason must be 240 characters or less")
		}
	} else if !exists {
		return errors.New("rule no longer exists")
	}
	r := Rule{address, action, strings.TrimSpace(reason), time.Now().UnixMilli(), source}
	useOS := action == "block" || prev.Action == "block"
	if useOS {
		if !canBlock {
			return errors.New("firewall control is off. Start with --live --firewall for system changes")
		}
		if a.firewall != nil {
			if err := a.firewall.Set(ip, action == "block"); err != nil {
				return err
			}
		}
	}
	if action == "remove" {
		_, err = a.db.Exec("DELETE FROM rules WHERE ip=?", address)
	} else {
		_, err = a.db.Exec("INSERT INTO rules VALUES (?,?,?,?,?)", r.IP, r.Action, r.Reason, r.Created, r.Source)
	}
	if err != nil {
		if useOS && a.firewall != nil {
			if e := a.firewall.Set(ip, action != "block"); e != nil {
				return errors.Join(err, fmt.Errorf("rollback failed: %w", e))
			}
		}
		return err
	}
	a.mu.Lock()
	if action == "remove" {
		delete(a.rules, address)
	} else {
		a.rules[address] = r
	}
	a.invalidateCandidates()
	a.sys.LastRuleError = ""
	a.mu.Unlock()
	a.audit(source + " · " + action + " · " + address)
	return nil
}
