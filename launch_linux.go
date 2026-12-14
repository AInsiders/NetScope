package main

import (
	"errors"
	"os"
	"os/exec"
)

func launchLocal(url string) error {
	if os.Geteuid() == 0 {
		return errors.New("open the printed link in your regular browser as a standard user")
	}
	cmd := exec.Command("xdg-open", url)
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
