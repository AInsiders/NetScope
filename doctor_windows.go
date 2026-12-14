package main

import (
	"golang.org/x/sys/windows"
	"path/filepath"
)

func systemPowerShell() string {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return ""
	}
	return filepath.Join(sys, "WindowsPowerShell", "v1.0", "powershell.exe")
}

// Only request permission to query status, never start or change services.
func serviceRunning(name string) bool {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(manager)
	u, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false
	}
	service, err := windows.OpenService(manager, u, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(service)
	var status windows.SERVICE_STATUS
	return windows.QueryServiceStatus(service, &status) == nil && status.CurrentState == windows.SERVICE_RUNNING
}
func (r *prerequisites) platformChecks() {
	system, err := windows.GetSystemDirectory()
	has := func(name string) bool { return err == nil && fileExists(filepath.Join(system, name)) }
	admin := windows.GetCurrentProcessToken().IsElevated()
	r.check(has("shell32.dll"), "Browser launcher", "Windows shell detected. Set a default desktop browser.", "Open the private console link in a browser.")
	r.check(has("iphlpapi.dll"), "Read-only monitoring", "Windows IP Helper is available. Monitor mode needs no additional packet driver.", "Check Windows IP Helper availability. Offline replay is independent.")
	r.check(has("Npcap/wpcap.dll") && has("Npcap/Packet.dll"), "Packet capture", "Npcap x64 libraries found. Driver and adapter access are tested only during capture.", "Install official Npcap for packet capture. Monitor mode works without Npcap.")
	bfe := serviceRunning("BFE")
	msg := "The Base Filtering Engine and Windows Filtering Platform must be available."
	if bfe && has("fwpuclnt.dll") {
		msg = "Run NetScope Protection as administrator for temporary blocks."
	}
	r.check(admin && bfe && has("fwpuclnt.dll"), "Automatic blocks", "Elevated session and Base Filtering Engine detected. Protection tests access on launch.", msg)
	r.check(admin && serviceRunning("MpsSvc") && fileExists(systemPowerShell()), "Manual blocks", "Elevation, PowerShell and Defender Firewall detected. NetSecurity cmdlets are required.", "Manual rules require elevation, Windows PowerShell with NetSecurity and Defender Firewall.")
}
func manualCommands() map[string]string {
	p := systemPowerShell()
	if !fileExists(p) {
		return nil
	}
	return map[string]string{"powershell": p}
}
