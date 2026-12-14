//go:build windows && amd64

package main

import (
	"errors"
	"golang.org/x/sys/windows"
	"io"
	"os"
	"path/filepath"
	"unsafe"
)

func protectProfile(data []byte, encrypt bool) ([]byte, error) {
	if len(data) == 0 || len(data) > maxProfileBytes+(1<<20) {
		return nil, errors.New("invalid local learning data")
	}
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	var err error
	if encrypt {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	if out.Size == 0 || out.Size > maxProfileBytes+(1<<20) {
		return nil, errors.New("invalid protected learning data")
	}
	raw := unsafe.Slice(out.Data, out.Size)
	defer clear(raw)
	return append([]byte(nil), raw...), nil
}
func writePrivateFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".learning-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
func (d *desktopShield) connectStorage(path string) error {
	d.store = func(data []byte) error {
		encrypted, err := protectProfile(data, true)
		if err != nil {
			return err
		}
		return writePrivateFile(path, encrypted)
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return d.restoreProfile(nil)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	encrypted, err := io.ReadAll(io.LimitReader(f, maxProfileBytes+(1<<20)+1))
	if err != nil {
		return err
	}
	raw, err := protectProfile(encrypted, false)
	if err != nil {
		return err
	}
	defer clear(raw)
	return d.restoreProfile(raw)
}
