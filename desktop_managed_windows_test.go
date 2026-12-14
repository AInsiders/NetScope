//go:build windows && amd64

package main

import (
	"github.com/tailscale/wf"
	"strings"
	"testing"
)

func TestDesktopDeviceWindowsRulePlan(t *testing.T) {
	plan, err := managedPlan([]string{sampleOwner}, wf.SublayerID{})
	if err != nil || len(plan) != 4 {
		t.Fatal(err)
	}
	for i, rule := range plan {
		c := rule.Conditions
		if rule.Action != wf.ActionBlock || rule.Layer != connectionLayers[i].id || rule.Persistent || rule.BootTime || rule.HardAction || len(c) != 2 ||
			c[0].Field != wf.FieldALEAppID || c[0].Op != wf.MatchTypeEqual || c[0].Value != sampleOwner ||
			c[1].Field != wf.FieldFlags || c[1].Op != wf.MatchTypeFlagsNoneSet || c[1].Value != wf.ConditionFlagIsLoopback {
			t.Fatal("unsafe rule scope")
		}
	}
	for _, raw := range []string{"", `\device\harddiskvolume3\windows\system32\svchost.exe`, sampleFile, "*", `\\server\share\thing.exe`, `\device\harddiskvolume3\folder\..\file.exe`} {
		if _, err = managedPlan([]string{raw}, wf.SublayerID{}); err == nil {
			t.Fatal("invalid app", raw)
		}
	}
	for _, name := range []string{"NetScope.exe", "ssh.exe", "powershell.exe", "security.exe", "msmpeng.exe", "OpenVPN.exe", "mstsc.exe", "RustDesk.exe"} {
		if _, err = managedPlan([]string{strings.Replace(sampleOwner, "sample.exe", strings.ToLower(name), 1)}, wf.SublayerID{}); err == nil {
			t.Fatal("protected app", name)
		}
	}
	for _, apps := range [][]string{nil, make([]string, appBlockLimit+1), {sampleOwner, sampleOwner}} {
		if _, err = managedPlan(apps, wf.SublayerID{}); err == nil {
			t.Fatal("invalid set")
		}
	}
}
