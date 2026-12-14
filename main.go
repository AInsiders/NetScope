// NetScope is a host-local, defensive traffic and IDS monitor.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func parseLocation(raw string) (*Place, error) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) != 2 {
		return nil, errors.New("--location needs latitude,longitude")
	}
	lat, e1 := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
	lon, e2 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
	if e1 != nil || e2 != nil || math.Abs(lat) > 90 || math.Abs(lon) > 180 || math.IsNaN(lat) || math.IsNaN(lon) {
		return nil, errors.New("invalid device coordinates")
	}
	return &Place{City: "This device", Lat: lat, Lon: lon}, nil
}
func parseList(opt *Options, extra, protect string) error {
	for _, v := range strings.Split(extra, ",") {
		if v == "" {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(v))
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("invalid local address %q", v)
		}
		opt.ExtraLocal = append(opt.ExtraLocal, ip.Unmap())
	}
	for _, v := range strings.Split(protect, ",") {
		if v == "" {
			continue
		}
		v = strings.TrimSpace(v)
		if ip, err := netip.ParseAddr(v); err == nil && ip.Zone() == "" {
			ip = ip.Unmap()
			opt.Protected = append(opt.Protected, netip.PrefixFrom(ip, ip.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return err
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return fmt.Errorf("invalid mapped IPv4 range %q", v)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		opt.Protected = append(opt.Protected, p.Masked())
	}
	return nil
}
func storePath(chosen string, live bool) (string, error) {
	if !live {
		return ":memory:", nil
	}
	if chosen != "" {
		return filepath.Abs(chosen)
	}
	base, err := os.UserConfigDir()
	if runtime.GOOS == "windows" {
		base, err = os.UserCacheDir()
	}
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "NetScope")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return filepath.Join(dir, "traffic.sqlite"), nil
}

// Prevent overlapping collectors from double-counting traffic or overwriting
// one another's learned weights. The OS releases the lock on process exit.
func lockStore(path string) (*os.File, error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = lockProfile(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("cannot lock the traffic database. If NetScope Monitor is running, use its private console link or stop it before restarting (%w)", err)
	}
	return f, nil
}
func commandLineMain() {
	if err := run(); err != nil {
		log.Print(err)
		if runtime.GOOS == "windows" && flag.Lookup("open") != nil && flag.Lookup("open").Value.String() == "true" {
			fmt.Fprintln(os.Stderr, "Press Enter to close.")
			_, _ = fmt.Scanln()
		}
		os.Exit(1)
	}
}
func run() error {
	var opt Options
	var host, dbFile, loc, extra, protect string
	var open, release, verify, report, doctor, showVersion bool
	flag.BoolVar(&showVersion, "version", false, "print the installed version")
	flag.BoolVar(&doctor, "doctor", false, "check Windows or Linux prerequisites without changing the system")
	flag.BoolVar(&verify, "self-test", false, "verify embedded offline sample data, learning, storage and the GUI")
	flag.BoolVar(&report, "save-report", false, "save self-test or dependency results in the user cache directory")
	flag.BoolVar(&opt.Home, "home", false, "Home Network: monitor in read-only mode with PIN-protected router management")
	flag.BoolVar(&opt.Observe, "observe", false, "read-only OS counters and TCP snapshots, without packet drivers")
	flag.BoolVar(&opt.Autopilot, "autopilot", false, "Protection mode: monitor, watch new downloads, refresh network lists and block qualifying new TCP opens")
	flag.StringVar(&opt.WatchDir, "watch-dir", "", "local downloads folder to check for newly completed files (live modes only)")
	flag.BoolVar(&opt.Live, "live", false, "capture real device IP traffic (default is a simulation)")
	flag.StringVar(&host, "host", "127.0.0.1", "bind address (only demo mode allows non-loopback)")
	flag.IntVar(&opt.Port, "port", 7331, "dashboard port (0 chooses a free port)")
	flag.StringVar(&dbFile, "db", "", "live SQLite path (default is the user config directory)")
	flag.StringVar(&opt.Interface, "iface", "", "network interface name (default all, required for managed Snort)")
	flag.StringVar(&opt.IDSLog, "ids-log", "", "watch a Snort fast/JSON or Suricata EVE log from the end")
	flag.StringVar(&opt.SnortConfig, "snort-config", "", "launch an installed Snort 3 using this trusted config")
	flag.StringVar(&opt.SnortRules, "snort-rules", "", "load an additional trusted rule file with the managed Snort process")
	flag.StringVar(&opt.Snort, "snort-bin", "snort", "path to the Snort 3 executable")
	flag.BoolVar(&opt.Firewall, "firewall", false, "enable manual host firewall controls with --live")
	flag.BoolVar(&release, "unblock-all", false, "remove recorded NetScope blocks and exit (requires --live --firewall)")
	flag.StringVar(&protect, "protect", "", "comma-separated management IPs/CIDRs that cannot be blocked")
	flag.StringVar(&extra, "local-ip", "", "additional local addresses, comma separated (required for PCAP)")
	flag.StringVar(&opt.Pcap, "pcap", "", "analyze a local PCAP/PCAPNG offline with --local-ip")
	flag.StringVar(&opt.GeoFile, "geo-db", "", "optional local GeoIP City .mmdb (no remote lookup)")
	flag.StringVar(&opt.FeedFile, "indicators", "", "trusted file of exact threat IPs and domain names, one per line")
	flag.StringVar(&loc, "location", "", "optional map origin latitude,longitude")
	flag.BoolVar(&open, "open", false, "open the dashboard in your local default browser")
	flag.Parse()
	if flag.NArg() > 0 {
		return errors.New("unexpected argument. Run with --help to see available options")
	}
	if showVersion {
		fmt.Printf("NetScope %s · %s/%s\n", version, runtime.GOOS, runtime.GOARCH)
		return nil
	}
	if doctor && verify {
		return errors.New("run --doctor and --self-test separately")
	}
	if doctor {
		reportText, status := dependencies(opt, true).report()
		return errors.Join(status, writeReport("system-check.txt", reportText, report, open))
	}
	if verify {
		return offlineChecks(report, open)
	}
	if report {
		return errors.New("--save-report requires --self-test or --doctor")
	}
	if opt.Home {
		if opt.Live || opt.Autopilot || opt.Observe || release || opt.Firewall || opt.Pcap != "" {
			return errors.New("use --home alone for Home Network mode")
		}
		opt.Observe = true
	}
	if opt.Autopilot {
		opt.Home = true
		if opt.Observe || release || opt.Pcap != "" {
			return errors.New("Protection mode is separate from replay, --observe and --unblock-all")
		}
		opt.Live = true
		opt.Firewall = true
	}
	opt.Release = release
	if opt.Observe {
		if opt.Firewall || opt.SnortConfig != "" || opt.Live {
			return errors.New("--observe is a standalone read-only mode. It does not enable firewall control, raw capture or a managed Snort process")
		}
		opt.Live = true
	}
	if !opt.Live && opt.WatchDir != "" {
		return errors.New("file watching requires a live mode")
	}
	if opt.Pcap != "" && (opt.Live || strings.Trim(extra, ", ") == "") {
		return errors.New("offline replay requires --local-ip and cannot be combined with --live")
	}
	if !opt.Live && (opt.Firewall || opt.IDSLog != "" || (opt.Pcap == "" && opt.SnortConfig != "") || dbFile != "") {
		return errors.New("demo mode cannot use device data. Offline replay cannot enable a firewall, log watcher or persistent database")
	}
	if release && !opt.Firewall {
		return errors.New("use --live --firewall --unblock-all to remove all managed block rules")
	}
	if opt.SnortRules != "" && opt.SnortConfig == "" {
		return errors.New("--snort-rules requires --snort-config")
	}
	if opt.Pcap != "" && opt.Interface != "" {
		return errors.New("offline replay cannot use a live interface")
	}
	if opt.SnortConfig != "" && (opt.Pcap == "" && opt.Interface == "" || opt.IDSLog != "") {
		return errors.New("use --snort-config with --iface or --pcap and without --ids-log")
	}
	if opt.Port < 0 || opt.Port > 65535 {
		return errors.New("choose a port between 1 and 65535 or use 0 for automatic selection")
	}
	private := opt.Live || opt.Pcap != ""
	if private && host != "127.0.0.1" && host != "::1" {
		return errors.New("capture and replay require 127.0.0.1 or ::1 for the dashboard")
	}
	if !private && (opt.GeoFile != "" || opt.FeedFile != "" || loc != "" || extra != "" || opt.Interface != "") {
		return errors.New("local data and adapter options require --live or --pcap")
	}
	var err error
	if err = parseList(&opt, extra, protect); err != nil {
		return err
	}
	if opt.Pcap != "" && len(opt.ExtraLocal) == 0 {
		return errors.New("specify the device address from the capture using --local-ip")
	}
	if opt.Location, err = parseLocation(loc); err != nil {
		return err
	}
	path, err := storePath(dbFile, opt.Live)
	if err != nil {
		return err
	}
	if opt.Live {
		profile, err := lockStore(path)
		if err != nil {
			return err
		}
		defer profile.Close()
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			return err
		}
		f.Close()
		fmt.Println("Logs:", path)
	}
	db, err := openStore(path)
	if err != nil {
		return err
	}
	defer db.Close()
	a, err := newApp(db, opt)
	if err != nil {
		return err
	}
	defer a.closeGuard()
	defer a.closeHome()
	if a.geo != nil {
		defer a.geo.Close()
	}
	if release {
		var joined error
		for ip, r := range a.rules {
			if r.Action == "block" {
				if err := a.changeRule(ip, "remove", "", "CLI"); err != nil {
					joined = errors.Join(joined, err)
				} else {
					fmt.Println("Removed", ip)
				}
			}
		}
		return joined
	}
	if opt.Live {
		if err = a.purge(); err != nil {
			return err
		}
	}
	if !private {
		if err = a.seed(); err != nil {
			return err
		}
	}
	return serve(a, host, private, open)
}
func serve(a *App, host string, private, open bool) error {
	key := ""
	if private {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		key = hex.EncodeToString(b)
	}
	addr := net.JoinHostPort(host, strconv.Itoa(a.opt.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	if a.opt.Port == 0 {
		addr = ln.Addr().String()
	}
	srv := http.Server{Handler: a.handler(key), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 16384}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var wg sync.WaitGroup
	start := func(fn func(context.Context)) { wg.Add(1); go func() { defer wg.Done(); fn(ctx) }() }
	start(a.maintenance)
	switch {
	case a.opt.Live:
		start(a.monitor)
		if a.opt.Home {
			start(a.homeLoop)
		}
		start(a.watchDownloads)
		if a.opt.Autopilot {
			start(a.refreshLoop)
		}
		if a.opt.SnortConfig != "" || a.opt.IDSLog != "" || a.opt.Observe && nativeLogPicker != nil {
			start(a.idsLoop)
		}
	case a.opt.Pcap != "":
		start(func(ctx context.Context) {
			if err := a.replay(ctx); err != nil {
				a.captureStatus("error", err.Error())
				a.idsStatus("error", "Packet replay failed before Snort analysis could start.")
				return
			}
			if a.opt.SnortConfig != "" && ctx.Err() == nil {
				if err := a.runSnort(ctx); err != nil {
					a.idsStatus("error", err.Error())
				}
			}
		})
	default:
		start(a.simulate)
	}
	url := "http://" + addr + "/"
	if private {
		url += "#key=" + key
		if a.opt.Home && !a.opt.Autopilot {
			url += "&home=1"
		}
		fmt.Println("Private local dashboard. Keep this session link secret.")
	} else {
		fmt.Println("Demo only. All firewall changes are simulated.")
	}
	fmt.Println(url)
	if a.opt.Autopilot {
		s := a.system()
		if s.GuardIssue != "" {
			fmt.Println("REVIEW ONLY:", s.GuardIssue)
		} else {
			fmt.Printf("Protection: %s · automatic TCP blocking: %t · existing peers protected: %d\n", s.Protection, s.Config.AutoBlock, s.StartupProtected)
		}
	}
	fmt.Println("Press Ctrl+C to stop. Automatic blocks end with the session. Manual rules remain until removed.")
	if open {
		if err := launchLocal(url); err != nil {
			log.Print("Open the dashboard link manually.")
		}
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		timeout, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err = srv.Shutdown(timeout); err != nil {
			_ = srv.Close()
		}
	case err = <-done:
		stop()
	}
	wg.Wait()
	if a.opt.Live {
		if e := a.persistModel(); e != nil {
			return e
		}
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
