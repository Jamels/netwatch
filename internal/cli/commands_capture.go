package cli

import (
	"fmt"
	"os"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/tui"
)

func newSurveyCmd(opts *globalOpts) *cobra.Command {
	var (
		name        string
		iface       string
		gateway     string
		location    string
		interval    time.Duration
		duration    time.Duration
		headless    bool
		extTarget   string
		dnsTarget   string
		probeMode   string
		iperfServer string
		scanNearby  bool
		publicIP    bool
		jsonOut     bool
	)
	cmd := &cobra.Command{
		Use:   "survey",
		Short: "Start a live interactive (or headless) building survey recording",
		RunE: func(cmd *cobra.Command, args []string) error {
			rt, err := loadRuntime(cmd, opts)
			if err != nil {
				return err
			}
			if err := applyCaptureOverrides(&rt.cfg, interval, extTarget, dnsTarget, probeMode, scanNearby, publicIP, iperfServer); err != nil {
				return withCode(ExitUsage, err)
			}
			co := captureOpts{
				mode:        network.ModeSurvey,
				name:        name,
				iface:       iface,
				gateway:     gateway,
				location:    location,
				duration:    duration,
				headless:    headless,
				record:      true,
				jsonOutput:  jsonOut,
				iperfServer: iperfServer,
			}
			if headless {
				return runHeadlessMode(cmd.Context(), rt, co)
			}
			return runInteractiveMode(cmd.Context(), rt, co)
		},
	}
	f := cmd.Flags()
	f.StringVar(&name, "name", "", "Optional survey session name")
	f.StringVar(&iface, "interface", "", "Network interface to monitor (default: auto-detect default route)")
	f.StringVar(&gateway, "gateway", "", "Override default gateway probe target IP")
	f.StringVar(&location, "location", "", "Initial physical location marker (e.g. Office)")
	f.DurationVar(&interval, "interval", 0, "Sampling interval (e.g. 1s, 2s)")
	f.DurationVar(&duration, "duration", 0, "Optional maximum duration (e.g. 15m)")
	f.BoolVar(&headless, "headless", false, "Run non-interactively without TUI")
	f.StringVar(&extTarget, "target", "", "External latency probe target IP or host")
	f.StringVar(&dnsTarget, "dns-target", "", "DNS lookup target hostname")
	f.StringVar(&probeMode, "probe-mode", "", "Latency probe mode: auto, icmp, ping, tcp")
	f.StringVar(&iperfServer, "iperf-server", "", "Opt-in iperf3 server host for local throughput testing")
	f.BoolVar(&scanNearby, "scan-nearby", false, "Enable periodic nearby AP scanning (opt-in)")
	f.BoolVar(&publicIP, "public-ip", false, "Enable periodic public IP change checks (opt-in)")
	f.BoolVar(&jsonOut, "json", false, "Emit machine-readable JSON summary in headless mode")
	return cmd
}

func newMonitorCmd(opts *globalOpts) *cobra.Command {
	var (
		name       string
		iface      string
		gateway    string
		interval   time.Duration
		duration   time.Duration
		headless   bool
		extTarget  string
		dnsTarget  string
		probeMode  string
		scanNearby bool
		publicIP   bool
		noRecord   bool
		jsonOut    bool
	)
	cmd := &cobra.Command{
		Use:   "monitor",
		Short: "Monitor network stability over time (interactive or headless)",
		RunE: func(cmd *cobra.Command, args []string) error {
			rt, err := loadRuntime(cmd, opts)
			if err != nil {
				return err
			}
			if err := applyCaptureOverrides(&rt.cfg, interval, extTarget, dnsTarget, probeMode, scanNearby, publicIP, ""); err != nil {
				return withCode(ExitUsage, err)
			}
			co := captureOpts{
				mode:       network.ModeMonitor,
				name:       name,
				iface:      iface,
				gateway:    gateway,
				duration:   duration,
				headless:   headless,
				record:     !noRecord,
				jsonOutput: jsonOut,
			}
			if headless {
				return runHeadlessMode(cmd.Context(), rt, co)
			}
			return runInteractiveMode(cmd.Context(), rt, co)
		},
	}
	f := cmd.Flags()
	f.StringVar(&name, "name", "", "Optional monitoring session name")
	f.StringVar(&iface, "interface", "", "Network interface to monitor")
	f.StringVar(&gateway, "gateway", "", "Override default gateway probe target")
	f.DurationVar(&interval, "interval", 0, "Sampling interval (e.g. 1s, 2s)")
	f.DurationVar(&duration, "duration", 0, "Monitoring duration (e.g. 30m, 24h)")
	f.BoolVar(&headless, "headless", false, "Run non-interactively (no terminal UI)")
	f.StringVar(&extTarget, "target", "", "External latency probe target")
	f.StringVar(&dnsTarget, "dns-target", "", "DNS lookup target hostname")
	f.StringVar(&probeMode, "probe-mode", "", "Latency probe mode: auto, icmp, ping, tcp")
	f.BoolVar(&scanNearby, "scan-nearby", false, "Enable periodic nearby AP scanning (opt-in)")
	f.BoolVar(&publicIP, "public-ip", false, "Enable periodic public IP checks (opt-in)")
	f.BoolVar(&noRecord, "no-record", false, "Run live monitoring without persisting to SQLite")
	f.BoolVar(&jsonOut, "json", false, "Emit JSON summary upon completion in headless mode")
	return cmd
}

func newDemoCmd(opts *globalOpts) *cobra.Command {
	var (
		name     string
		interval time.Duration
		duration time.Duration
		headless bool
		record   bool
		jsonOut  bool
	)
	cmd := &cobra.Command{
		Use:   "demo",
		Short: "Launch explicitly labeled synthetic demo mode for layout/workflow preview",
		RunE: func(cmd *cobra.Command, args []string) error {
			rt, err := loadRuntime(cmd, opts)
			if err != nil {
				return err
			}
			if err := applyCaptureOverrides(&rt.cfg, interval, "", "", "", false, false, ""); err != nil {
				return withCode(ExitUsage, err)
			}
			if name == "" {
				name = "demo-walkthrough"
			}
			co := captureOpts{
				mode:       network.ModeDemo,
				name:       name,
				duration:   duration,
				headless:   headless,
				record:     record,
				isDemo:     true,
				jsonOutput: jsonOut,
			}
			if headless {
				return runHeadlessMode(cmd.Context(), rt, co)
			}
			return runInteractiveMode(cmd.Context(), rt, co)
		},
	}
	f := cmd.Flags()
	f.StringVar(&name, "name", "", "Demo session name")
	f.DurationVar(&interval, "interval", 0, "Sampling interval (e.g. 1s, 200ms)")
	f.DurationVar(&duration, "duration", 0, "Duration to run demo")
	f.BoolVar(&headless, "headless", false, "Run demo non-interactively")
	f.BoolVar(&record, "record", false, "Persist synthetic demo session to SQLite")
	f.BoolVar(&jsonOut, "json", false, "Emit JSON summary in headless mode")
	return cmd
}

func newReplayCmd(opts *globalOpts) *cobra.Command {
	var (
		speed    float64
		location string
	)
	cmd := &cobra.Command{
		Use:   "replay <session-id>",
		Short: "Interactively replay a recorded session in the TUI",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rt, err := loadRuntime(cmd, opts)
			if err != nil {
				return err
			}
			if !isTTY(os.Stdin) || !isTTY(os.Stdout) {
				return withCode(ExitUsage, fmt.Errorf("replay requires an interactive terminal; use 'netwatch inspect %s' for non-interactive summary", args[0]))
			}
			store, err := openStore(opts)
			if err != nil {
				return err
			}
			defer store.Close()

			data, err := store.GetSessionData(args[0])
			if err != nil {
				return err
			}
			m := tui.NewReplayModel(data, rt.th, speed, location)
			p := tea.NewProgram(m, tea.WithContext(cmd.Context()), tea.WithColorProfile(rt.th.Profile))
			_, err = p.Run()
			return err
		},
	}
	cmd.Flags().Float64Var(&speed, "speed", 1.0, "Initial playback speed (0.5, 1, 2, 5, 10)")
	cmd.Flags().StringVar(&location, "location", "", "Filter replay to a specific location marker")
	return cmd
}
