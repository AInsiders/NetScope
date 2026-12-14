package main

import "golang.org/x/sys/windows"

// Let the Windows shell handle the default browser, without a shell command
// line, a DLL search in the launch directory or an extra console window.
func launchLocal(url string) error {
	operation, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	target, err := windows.UTF16PtrFromString(url)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, operation, target, nil, nil, windows.SW_SHOWNORMAL)
}
