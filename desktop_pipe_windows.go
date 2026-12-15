//go:build windows && amd64

package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The UI remains an ordinary user process. A single private, local-only
// pipe connects it to a Windows-approved copy of this same executable.
// Both process IDs are checked. No elevated WebView or TCP service.
const maxWire = 512 << 10
const guardFlag = "--windows-protection-session"

type localPipe struct {
	handle windows.Handle
	event  windows.Handle
}

func pipeFor(h windows.Handle) (*localPipe, error) {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &localPipe{h, event}, nil
}
func (p *localPipe) close() {
	if p.handle != 0 {
		windows.CloseHandle(p.handle)
		p.handle = 0
	}
	if p.event != 0 {
		windows.CloseHandle(p.event)
		p.event = 0
	}
}
func (p *localPipe) step(op string, b []byte, ms uint32) (int, error) {
	if p.handle == 0 {
		return 0, io.ErrClosedPipe
	}
	if err := windows.ResetEvent(p.event); err != nil {
		return 0, err
	}
	ov := &windows.Overlapped{HEvent: p.event}
	var n uint32
	var err error
	switch op {
	case "connect":
		err = windows.ConnectNamedPipe(p.handle, ov)
		if err == windows.ERROR_PIPE_CONNECTED {
			return 0, nil
		}
	case "read":
		err = windows.ReadFile(p.handle, b, &n, ov)
	case "write":
		err = windows.WriteFile(p.handle, b, &n, ov)
	default:
		return 0, errors.New("invalid pipe operation")
	}
	if err == windows.ERROR_IO_PENDING {
		wait, waitErr := windows.WaitForSingleObject(p.event, ms)
		if waitErr != nil || wait != windows.WAIT_OBJECT_0 {
			_ = windows.CancelIoEx(p.handle, ov)
			_ = windows.GetOverlappedResult(p.handle, ov, &n, true)
			runtime.KeepAlive(b)
			return 0, os.ErrDeadlineExceeded
		}
		err = windows.GetOverlappedResult(p.handle, ov, &n, false)
	}
	runtime.KeepAlive(b)
	return int(n), err
}
func (p *localPipe) transfer(op string, b []byte) error {
	deadline := time.Now().Add(6 * time.Second)
	for len(b) > 0 {
		left := time.Until(deadline)
		if left <= 0 {
			return os.ErrDeadlineExceeded
		}
		n, err := p.step(op, b, uint32(left.Milliseconds()+1))
		if err != nil {
			return err
		}
		if n <= 0 || n > len(b) {
			return io.ErrUnexpectedEOF
		}
		b = b[n:]
	}
	return nil
}
func (p *localPipe) write(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(data) > maxWire {
		return errors.New("message too large")
	}
	size := [4]byte{}
	binary.LittleEndian.PutUint32(size[:], uint32(len(data)))
	if err = p.transfer("write", size[:]); err != nil {
		return err
	}
	return p.transfer("write", data)
}
func (p *localPipe) read(v any) error {
	size := [4]byte{}
	if err := p.transfer("read", size[:]); err != nil {
		return err
	}
	n := binary.LittleEndian.Uint32(size[:])
	if n < 2 || n > maxWire {
		return errors.New("invalid local message size")
	}
	b := make([]byte, n)
	if err := p.transfer("read", b); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
func pipeName(id string) (*uint16, error) {
	if _, err := hex.DecodeString(id); err != nil || len(id) != 32 {
		return nil, errors.New("invalid session identifier")
	}
	return windows.UTF16PtrFromString(`\\.\pipe\NetScope-` + id)
}
func newPipeServer(id string) (*localPipe, error) {
	name, err := pipeName(id)
	if err != nil {
		return nil, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return nil, err
	}
	attr := &windows.SecurityAttributes{SecurityDescriptor: sd}
	attr.Length = uint32(unsafe.Sizeof(*attr))
	h, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 65536, 1000, attr)
	runtime.KeepAlive(sd)
	if err != nil {
		return nil, err
	}
	return pipeFor(h)
}
func samePrincipal(pid uint32) bool {
	var session, ourSession uint32
	if pid < 1 || windows.ProcessIdToSessionId(pid, &session) != nil || windows.ProcessIdToSessionId(uint32(os.Getpid()), &ourSession) != nil || session != ourSession {
		return false
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(proc)
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	var buf [8192]uint16
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(proc, 0, &buf[0], &n) != nil || !strings.EqualFold(exe, windows.UTF16ToString(buf[:n])) {
		return false
	}
	var token windows.Token
	if windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &token) != nil {
		return false
	}
	defer token.Close()
	caller, err := token.GetTokenUser()
	if err != nil {
		return false
	}
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && caller.User.Sid.Equals(current.User.Sid)
}
func openPipeClient(id string, expected uint32) (*localPipe, error) {
	name, err := pipeName(id)
	if err != nil {
		return nil, err
	}
	// SECURITY_IDENTIFICATION prevents the less-privileged server from
	// impersonating the privileged helper.
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return nil, err
	}
	var server uint32
	if windows.GetNamedPipeServerProcessId(h, &server) != nil || server != expected || !samePrincipal(server) {
		windows.CloseHandle(h)
		return nil, errors.New("unverified desktop process")
	}
	return pipeFor(h)
}

type shellExecuteInfo struct {
	Size, Mask                        uint32
	Window                            windows.Handle
	Verb, File, Parameters, Directory *uint16
	Show                              int32
	Instance, Items                   uintptr
	Class                             *uint16
	ClassKey                          uintptr
	HotKey                            uint32
	Icon                              uintptr
	Process                           windows.Handle
}

func launchGuard(id, flag string) (windows.Handle, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED) == nil {
		defer windows.CoUninitialize()
	}
	info := shellExecuteInfo{
		Mask: 0x40 | 0x100 | 0x400, // NOCLOSEPROCESS | NOASYNC | FLAG_NO_UI (errors only)
		Verb: windows.StringToUTF16Ptr("runas"), File: windows.StringToUTF16Ptr(exe),
		Parameters: windows.StringToUTF16Ptr(flag + " " + id + " " + strconv.Itoa(os.Getpid())),
		Show:       windows.SW_HIDE,
	}
	info.Size = uint32(unsafe.Sizeof(info))
	ok, _, why := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW").Call(uintptr(unsafe.Pointer(&info)))
	runtime.KeepAlive(&info)
	if ok == 0 || info.Process == 0 {
		if errors.Is(why, windows.ERROR_CANCELLED) {
			return 0, errors.New("Windows approval was cancelled")
		}
		return 0, fmt.Errorf("Windows could not open the administrator prompt (%v)", why)
	}
	return info.Process, nil
}

type shieldRequest struct {
	Managed []string `json:",omitempty"`
	Action  string
	Filter  applicationFilter `json:",omitzero"`
	Until   int64             `json:",omitempty"`
	Mode    string            `json:",omitempty"`
	Items   []approval        `json:",omitempty"`
}
type shieldResult struct {
	Error string `json:",omitempty"`
	State streamHealth
	Batch []networkSignal `json:",omitempty"`
}
type windowsClient struct {
	p       *localPipe
	process windows.Handle
}

func openShieldSession(ctx context.Context) (shieldSession, error) {
	return openDesktopHelper(ctx, guardFlag)
}
func openDesktopHelper(ctx context.Context, flag string) (*windowsClient, error) {
	if flag != guardFlag && flag != setupFlag {
		return nil, errors.New("invalid helper")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(nonce[:])
	p, err := newPipeServer(id)
	if err != nil {
		return nil, err
	}
	proc, err := launchGuard(id, flag)
	if err != nil {
		p.close()
		return nil, err
	}
	c := &windowsClient{p, proc}
	success := false
	defer func() {
		if !success {
			p.close()
			windows.CloseHandle(proc)
		}
	}()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if _, err = p.step("connect", nil, 10000); err != nil {
		return nil, errors.New("The Windows helper could not connect. Approve the prompt using the same Windows administrator account")
	}
	expected, err := windows.GetProcessId(proc)
	var actual uint32
	if err != nil || expected == 0 || windows.GetNamedPipeClientProcessId(p.handle, &actual) != nil || actual != expected {
		return nil, errors.New("could not verify the Windows helper")
	}
	var ready shieldResult
	if err = p.read(&ready); err != nil {
		return nil, errors.New("The Windows helper did not finish starting")
	}
	if ready.Error != "" {
		return nil, errors.New(ready.Error)
	}
	success = true
	return c, nil
}
func (c *windowsClient) send(req shieldRequest) (res shieldResult, err error) {
	if err = c.p.write(req); err == nil {
		err = c.p.read(&res)
	}
	if err != nil {
		c.p.close()
		return res, errors.New("local Windows protection connection closed")
	}
	if res.Error != "" {
		err = errors.New(res.Error)
	}
	return
}
func (c *windowsClient) Poll() ([]networkSignal, streamHealth, error) {
	res, err := c.send(shieldRequest{Action: "poll"})
	return res.Batch, res.State, err
}
func (c *windowsClient) Apply(f applicationFilter, until time.Time) error {
	_, err := c.send(shieldRequest{Action: "add", Filter: f, Until: until.UnixMilli()})
	return err
}
func (c *windowsClient) Remove(f applicationFilter) error {
	_, err := c.send(shieldRequest{Action: "remove", Filter: f})
	return err
}
func (c *windowsClient) SetManaged(apps []string) error {
	_, err := c.send(shieldRequest{Action: "managed", Managed: apps})
	return err
}
func (c *windowsClient) Restrict(mode string, items []approval) error {
	_, err := c.send(shieldRequest{Action: "restrictions", Mode: mode, Items: items})
	return err
}
func (c *windowsClient) ReplaceApprovals(mode string, items []approval) error {
	_, err := c.send(shieldRequest{Action: "replace-approvals", Mode: mode, Items: items})
	return err
}
func (c *windowsClient) Keep() error { _, err := c.send(shieldRequest{Action: "keep"}); return err }
func (c *windowsClient) Close() error {
	c.p.close()
	code, err := windows.WaitForSingleObject(c.process, 3500)
	windows.CloseHandle(c.process)
	if err != nil || code != windows.WAIT_OBJECT_0 {
		return errors.New("helper shutdown not confirmed")
	}
	return nil
}
