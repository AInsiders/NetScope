//go:build windows && amd64

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"netscope/threatdb"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	winopt "github.com/wailsapp/wails/v2/pkg/options/windows"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
)

// This entry point never starts the browser server or parses collector flags.
// WebView2 forwards asset and API requests straight to the in-process handler.
func main() {
	if len(os.Args) == 4 && os.Args[1] == setupFlag {
		if runAccessHelper(os.Args[2], os.Args[3]) != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 4 && os.Args[1] == guardFlag {
		if runShieldHelper(os.Args[2], os.Args[3]) != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--verify-install" {
		if err := verifyDesktopInstall(); err != nil {
			os.Exit(1)
		}
		return
	}
	if err := runDesktop(); err != nil {
		message, _ := windows.UTF16PtrFromString("NetScope could not start.\n\n" + err.Error())
		title, _ := windows.UTF16PtrFromString("NetScope")
		windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(message)), uintptr(unsafe.Pointer(title)), 0x10)
		os.Exit(1)
	}
}

func verifyDesktopInstall() error {
	if _, err := threatdb.Open(); err != nil {
		return err
	}
	db, err := openStore(":memory:")
	if err != nil {
		return err
	}
	defer db.Close()
	if err = db.Ping(); err != nil {
		return err
	}
	if err = verifyDesktopAssets(); err != nil {
		return err
	}
	return nil
}

func desktopSize() (int, int) {
	// Size in DIPs, leaving the work area and the Windows taskbar visible.
	width, height := 1400, 875
	user := windows.NewLazySystemDLL("user32.dll")
	var area struct{ Left, Top, Right, Bottom int32 }
	spi := user.NewProc("SystemParametersInfoW")
	if ok, _, _ := spi.Call(48, 0, uintptr(unsafe.Pointer(&area)), 0); ok != 0 {
		dpi := uintptr(96)
		if fn := user.NewProc("GetDpiForSystem"); fn.Find() == nil {
			if scale, _, _ := fn.Call(); scale >= 96 {
				dpi = scale
			}
		}
		width = min(width, max(720, int(area.Right-area.Left)*96/int(dpi)-60))
		height = min(height, max(520, int(area.Bottom-area.Top)*96/int(dpi)-50))
	}
	return width, height
}

func runDesktop() error {
	startRequested := len(os.Args) == 2 && os.Args[1] == "--start-protection"
	if len(os.Args) != 1 && !startRequested {
		return errors.New("Open NetScope from the Start menu or double-click NetScope.exe.")
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("Open NetScope normally. Windows requests permission for its protection helper separately.")
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	if err = verifyDesktopAssets(); err != nil {
		return err
	}
	db, err := openStore(":memory:")
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err = db.Exec("PRAGMA temp_store=MEMORY"); err != nil {
		return err
	}
	a, err := newApp(db, Options{Live: true, Observe: true})
	if err != nil {
		return err
	}
	defer a.closeGuard()
	defer a.closeHome()
	if a.sys.Demo || !a.sys.Passive || a.sys.Firewall || a.guard != nil || a.firewall != nil || a.sys.Config.AutoBlock {
		return errors.New("Could not initialize the Windows monitor.")
	}
	d := attachDesktop(a)
	d.identify = processIdentity
	d.files = windowsSourceOps()
	d.udpPorts = windowsUDPPorts
	d.open = openShieldSession
	var started atomic.Bool
	defer func() {
		if started.Load() {
			d.shutdown()
			if d.history != nil {
				d.history.close()
			}
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	access := &desktopAccess{load: readAccessRecord, enroll: enrollAccess}
	defer func() { cancel(); access.close(); workers.Wait() }()
	start := func(fn func(context.Context)) {
		workers.Add(1)
		go func() { defer workers.Done(); fn(ctx) }()
	}
	access.first = func(key []byte) error {
		local := filepath.Join(dir, "NetScope")
		learning, err := secureStorage(key, "learning", protectProfile)
		if err != nil {
			return errAccessStore
		}
		records, err := secureStorage(key, "connections", protectProfile)
		if err != nil {
			return errAccessStore
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		devices, err := secureStorage(key, "devices", protectProfile)
		if err != nil {
			return errAccessStore
		}
		d.devices, err = storedDeviceCenter(d, filepath.Join(local, "devices.v2.dpapi"), devices, access.unlocked.Load)
		if err != nil {
			d.devices = &deviceCenter{desktop: d, fatal: "The pairing file could not be verified. No devices are connected and it has not been replaced."}
		}
		started.Store(true)
		d.history = newTrafficHistory(a.db, filepath.Join(local, "History", "connections.v1.db"), records)
		if err = d.connectStorage(filepath.Join(local, "learning.v1.dpapi"), learning); err != nil {
			d.broken = true
			d.state.SaveIssue = "Could not open the saved learning profile. The original file is untouched. Protection is paused."
		}
		d.publish()
		start(func(context.Context) { _ = referenceBook() })
		request := d.wantProtection || startRequested
		start(d.run)
		start(d.runAppChecks)
		start(d.history.run)
		start(func(ctx context.Context) { d.devices.run(ctx, windowsDeviceNetworks) })
		start(func(ctx context.Context) { d.refreshContext(ctx, windowsNetworkContext) })
		start(a.refreshLoop)
		if request && !d.broken {
			start(func(ctx context.Context) { _ = d.start(ctx) })
		}
		start(func(ctx context.Context) {
			for i := 0; i < 20 && d.context.Load() == nil && a.settings().Capture; i++ {
				select {
				case <-ctx.Done():
					return
				case <-time.After(50 * time.Millisecond):
				}
			}
			a.supervise(ctx, func(s Settings) bool { return s.Capture }, func(ctx context.Context) error {
				return a.observe(ctx, "Windows network monitor.")
			}, a.captureStatus, 10*time.Second)
		})
		start(a.maintenance)
		if nativeLogPicker != nil {
			start(a.idsLoop)
		}
		return nil
	}
	width, height := desktopSize()
	var mu sync.Mutex
	var active context.Context
	return wails.Run(&options.App{
		Title: "NetScope", Width: width, Height: height, MinWidth: min(880, width), MinHeight: min(580, height),
		BackgroundColour: options.NewRGB(12, 16, 22),
		Windows: &winopt.Options{
			Theme: winopt.Dark, WindowClassName: "NetScopeDesktopMain",
			WebviewUserDataPath: filepath.Join(dir, "NetScope", "DesktopView"),
			DLLSearchPaths:      winopt.DLLSearchSystem32,
			CustomTheme:         &winopt.ThemeSettings{DarkModeTitleBar: winopt.RGB(14, 20, 29), DarkModeTitleBarInactive: winopt.RGB(14, 20, 29), DarkModeTitleText: winopt.RGB(240, 244, 251), DarkModeTitleTextInactive: winopt.RGB(176, 191, 207), DarkModeBorder: winopt.RGB(44, 55, 68), DarkModeBorderInactive: winopt.RGB(44, 55, 68)},
		},
		DragAndDrop: &options.DragAndDrop{DisableWebViewDrop: true},
		AssetServer: &assetserver.Options{Handler: desktopHTTP(ctx, a.handler(""), access)},
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "59bbcc25-3957-4915-89b9-d55e893d231d",
			OnSecondInstanceLaunch: func(_ options.SecondInstanceData) {
				access.relock()
				mu.Lock()
				current := active
				mu.Unlock()
				if current != nil {
					wruntime.WindowHide(current)
					wruntime.WindowReloadApp(current)
					wruntime.WindowUnminimise(current)
					wruntime.WindowShow(current)
				}
			},
		},
		OnStartup: func(appCtx context.Context) {
			mu.Lock()
			active = appCtx
			mu.Unlock()
			// A real user window remains unelevated. Only the dedicated helper
			// can run a live event and filter session after Windows approval.
			d.chooseProgram = func() (string, error) {
				path, err := wruntime.OpenFileDialog(appCtx, wruntime.OpenDialogOptions{
					Title: "Choose a Windows application to review", Filters: []wruntime.FileFilter{{DisplayName: "Windows applications (*.exe)", Pattern: "*.exe"}},
				})
				if err != nil || path == "" {
					return "", err
				}
				return path, nil
			}
			d.alert = desktopAttention
			start(func(ctx context.Context) {
				access.watchDesktop(ctx, func() { wruntime.WindowReloadApp(appCtx) })
			})
		},
		OnShutdown: func(context.Context) { mu.Lock(); active = nil; mu.Unlock(); cancel() },
	})
}

// A taskbar flash and short system sound draw attention even when the app
// is minimized. Endpoint details stay inside the protected desktop window.
func desktopAttention(kind, _ string) {
	user := windows.NewLazySystemDLL("user32.dll")
	name := windows.StringToUTF16Ptr("NetScopeDesktopMain")
	handle, _, _ := user.NewProc("FindWindowW").Call(uintptr(unsafe.Pointer(name)), 0)
	if handle == 0 {
		return
	}
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(windows.HWND(handle), &pid); err != nil || pid != uint32(os.Getpid()) {
		return
	}
	v := struct {
		Size                  uint32
		Handle                uintptr
		Flags, Count, Timeout uint32
	}{Handle: handle, Flags: 2, Count: 4}
	v.Size = uint32(unsafe.Sizeof(v))
	user.NewProc("FlashWindowEx").Call(uintptr(unsafe.Pointer(&v)))
	if kind == "warning" || kind == "blocked" || kind == "alert" {
		user.NewProc("MessageBeep").Call(0x30)
	}
}

func verifyDesktopAssets() error {
	entry, err := ui.ReadFile("web/dist/index.html")
	if err != nil || !strings.Contains(string(entry), "id=\"root\"") {
		return fmt.Errorf("The embedded dashboard is missing or incomplete. Reinstall NetScope.")
	}
	return nil
}

// The desktop dashboard is never served on the LAN. Limit the internal
// renderer to its own assets and the endpoints that appear in this edition.
func desktopHTTP(ctx context.Context, app http.Handler, access *desktopAccess) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ctx.Err() != nil {
			http.Error(w, "Closing", 503)
			return
		}
		if r.Host != "wails.localhost" || (r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "http://wails.localhost") {
			http.Error(w, "Local desktop requests only", 403)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if r.Header.Get("X-NetScope") != "1" {
				reject(w, 403, errors.New("missing desktop header"))
				return
			}
			if access.intercept(w, r.WithContext(ctx)) {
				return
			}
			switch r.Method + " " + r.URL.Path {
			case "GET /api/devices", "GET /api/research", "GET /api/neighbors", "GET /api/context", "GET /api/endpoints", "GET /api/app-source", "GET /api/flow-explanation", "GET /api/access-preview", "GET /api/programs", "GET /api/overview", "GET /api/system", "GET /api/library", "GET /api/catalog", "GET /api/lists", "GET /api/events", "GET /api/export", "GET /api/actions", "GET /api/filters", "GET /api/learning",
				"POST /api/devices", "POST /api/registry", "POST /api/clear-history", "POST /api/app-check", "POST /api/app-folder", "POST /api/desktop", "POST /api/approvals", "POST /api/settings", "POST /api/lookup", "POST /api/list", "POST /api/coach", "POST /api/review", "POST /api/filter", "POST /api/forget", "POST /api/reset-learning", "POST /api/ids/choose", "POST /api/ids/import":
			default:
				reject(w, 404, errors.New("unavailable in the desktop monitor"))
				return
			}
		} else if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Unsupported method", 405)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		app.ServeHTTP(w, r.WithContext(ctx))
	})
}
