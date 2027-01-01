package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	tea "charm.land/bubbletea/v2"
	diagcli "github.com/Jamels/netwatch/internal/diagnose/cli"
	"github.com/spf13/cobra"

	"github.com/Jamels/netwatch/internal/config"
	"github.com/Jamels/netwatch/internal/events"
	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/oui"
	"github.com/Jamels/netwatch/internal/platform"
	"github.com/Jamels/netwatch/internal/platform/detect"
	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/probes"
	"github.com/Jamels/netwatch/internal/report"
	"github.com/Jamels/netwatch/internal/sampling"
	"github.com/Jamels/netwatch/internal/statistics"
	"github.com/Jamels/netwatch/internal/storage"
	"github.com/Jamels/netwatch/internal/theme"
	"github.com/Jamels/netwatch/internal/transparency"
	"github.com/Jamels/netwatch/internal/tui"
	"github.com/Jamels/netwatch/internal/version"
)

type globalOpts struct {
	themeName      string
	noColor        bool
	ascii          bool
	configPath     string
	dbPath         string
	rawIdentifiers bool
	livePrivacy    bool
	upnp           bool
}

type runtimeCtx struct {
	opts *globalOpts
	cfg  config.Config
	th   *theme.Theme
}

// Execute parses CLI flags/subcommands and runs NetWatch.
func Execute() error {
	cmd := NewRootCmd()
	return cmd.Execute()
}

// NewRootCmd builds the complete Cobra command tree for NetWatch.
func NewRootCmd() *cobra.Command {
	opts := &globalOpts{}

	root := &cobra.Command{
		Use:   "netwatch",
		Short: "Check what a network restricts and monitor connection quality",
		Long: "NetWatch — Know your network.\n\n" +
			"Inspect DNS filtering, blocked ports, TLS interception, proxies, and captive portals,\n" +
			"monitor Wi-Fi signal and latency over time, and export redacted reports.",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			rt, err := loadRuntime(cmd, opts)
			if err != nil {
				return err
			}
			return runMainMenu(cmd.Context(), rt)
		},
	}

	pf := root.PersistentFlags()
	pf.StringVar(&opts.themeName, "theme", "", "Color theme: minimal (default), cyberpunk, light, mono, or custom")
	pf.BoolVar(&opts.noColor, "no-color", false, "Disable color output (also honors NO_COLOR)")
	pf.BoolVar(&opts.ascii, "ascii", false, "Use plain ASCII borders and charts")
	pf.StringVar(&opts.configPath, "config", "", "Path to config file")
	pf.StringVar(&opts.dbPath, "db", "", "Path to history database")
	pf.BoolVar(&opts.rawIdentifiers, "raw-identifiers", false, "Store and export real SSIDs, MACs, and IPs instead of pseudonyms")
	pf.BoolVar(&opts.livePrivacy, "privacy", false, "Mask network names, MACs, and IPs on screen")
	pf.BoolVar(&opts.upnp, "upnp", false, "Enable opt-in UPnP discovery to identify router hardware")

	root.AddGroup(
		&cobra.Group{ID: "core", Title: "Network Check & Monitoring:"},
		&cobra.Group{ID: "history", Title: "Saved Sessions & Reports:"},
		&cobra.Group{ID: "setup", Title: "Setup & Diagnostics:"},
	)

	withGroup := func(group string, c *cobra.Command) *cobra.Command {
		c.GroupID = group
		return c
	}

	root.AddCommand(
		withGroup("core", newAuditCmd(opts)),
		withGroup("core", newPoliciesCmd(opts)),
		withGroup("core", newMonitorCmd(opts)),
		withGroup("core", newSurveyCmd(opts)),
		withGroup("core", newDemoCmd(opts)),
		withGroup("history", newSessionsCmd(opts)),
		withGroup("history", newInspectCmd(opts)),
		withGroup("history", newReplayCmd(opts)),
		withGroup("history", newCompareCmd(opts)),
		withGroup("history", newTrendsCmd(opts)),
		withGroup("history", newExportCmd(opts)),
		withGroup("history", newDeleteCmd(opts)),
		withGroup("setup", newAliasCmd(opts)),
		withGroup("setup", newInterfacesCmd(opts)),
		withGroup("setup", newDoctorCmd(opts)),
		withGroup("setup", diagcli.NewCommand()),
		newVersionCmd(),
		newCompletionCmd(root),
	)

	return root
}

func loadRuntime(cmd *cobra.Command, opts *globalOpts) (*runtimeCtx, error) {
	cfg, err := config.Load(opts.configPath)
	if err != nil {
		return nil, withCode(ExitUsage, err)
	}
	if cmd.Flags().Changed("theme") {
		cfg.General.Theme = opts.themeName
	}
	if cmd.Flags().Changed("no-color") {
		cfg.General.NoColor = opts.noColor
	}
	if cmd.Flags().Changed("ascii") {
		cfg.General.ASCII = opts.ascii
	}
	if cmd.Flags().Changed("raw-identifiers") {
		cfg.General.RawIdentifiers = opts.rawIdentifiers
	}
	if cmd.Flags().Changed("privacy") {
		cfg.General.LivePrivacy = opts.livePrivacy
	}
	if cmd.Flags().Changed("upnp") {
		cfg.Probes.UPnPDiscoveryEnabled = opts.upnp
	}
	if os.Getenv("NO_COLOR") != "" {
		cfg.General.NoColor = true
	}

	th, err := theme.Resolve(cfg.General.Theme, cfg.Themes, cfg.General.NoColor, cfg.General.ASCII, os.Stdout)
	if err != nil {
		return nil, withCode(ExitUsage, err)
	}
	return &runtimeCtx{opts: opts, cfg: cfg, th: th}, nil
}

func loadOrInitConfigForWrite(configPath string) (config.Config, string, error) {
	target := strings.TrimSpace(configPath)
	if target == "" {
		var err error
		target, err = config.DefaultConfigPath()
		if err != nil {
			return config.Config{}, "", err
		}
	}
	if _, err := os.Stat(target); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return config.Default(), target, nil
		}
		return config.Config{}, target, err
	}
	cfg, err := config.Load(target)
	return cfg, target, err
}

func openStore(opts *globalOpts) (*storage.Store, error) {
	dbPath := strings.TrimSpace(opts.dbPath)
	if dbPath == "" {
		var err error
		dbPath, err = config.DefaultDBPath()
		if err != nil {
			return nil, err
		}
	}
	return storage.Open(dbPath)
}

func toSessionConfig(cfg config.Config) network.SessionConfig {
	return network.SessionConfig{
		IntervalMs:           cfg.Sampling.Interval.Duration.Milliseconds(),
		DNSIntervalMs:        cfg.Sampling.DNSInterval.Duration.Milliseconds(),
		ProbeTimeoutMs:       cfg.Sampling.ProbeTimeout.Duration.Milliseconds(),
		ProbeMode:            cfg.Probes.ProbeMode,
		ExternalTarget:       cfg.Probes.ExternalTarget,
		ExternalDisabled:     cfg.Probes.DisableExternalProbe,
		DNSTarget:            cfg.Probes.DNSTarget,
		DNSDisabled:          cfg.Probes.DisableDNSProbe,
		PublicIPEnabled:      cfg.Probes.PublicIPEnabled,
		NearbyScanEnabled:    cfg.Probes.NearbyScanEnabled,
		UPnPDiscoveryEnabled: cfg.Probes.UPnPDiscoveryEnabled,
		IperfServer:          cfg.Probes.IperfServer,
		WeakSignalDBm:        cfg.Thresholds.WeakSignalDBm,
		HighLatencyExtMs:     cfg.Thresholds.HighLatencyExtMs,
		HighLatencyGWMs:      cfg.Thresholds.HighLatencyGWMs,
		PacketLossWarnPct:    cfg.Thresholds.PacketLossWarnPct,
		PacketLossWindow:     cfg.Thresholds.PacketLossWindow,
		DisconnectThreshold:  cfg.Thresholds.DisconnectSamples,
	}
}

type captureOpts struct {
	mode        network.SessionMode
	name        string
	iface       string
	gateway     string
	location    string
	duration    time.Duration
	headless    bool
	record      bool
	isDemo      bool
	jsonOutput  bool
	iperfServer string
}

func applyCaptureOverrides(cfg *config.Config, interval time.Duration, extTarget, dnsTarget, probeMode string, scanNearby, publicIP bool, iperfServer string) error {
	if interval > 0 {
		cfg.Sampling.Interval = config.Duration{Duration: interval}
		if cfg.Sampling.DNSInterval.Duration < interval {
			cfg.Sampling.DNSInterval = config.Duration{Duration: interval}
		}
	}
	if extTarget != "" {
		cfg.Probes.ExternalTarget = extTarget
		cfg.Probes.DisableExternalProbe = false
	}
	if dnsTarget != "" {
		cfg.Probes.DNSTarget = dnsTarget
		cfg.Probes.DisableDNSProbe = false
	}
	if probeMode != "" {
		cfg.Probes.ProbeMode = probeMode
	}
	if scanNearby {
		cfg.Probes.NearbyScanEnabled = true
	}
	if publicIP {
		cfg.Probes.PublicIPEnabled = true
	}
	if iperfServer != "" {
		cfg.Probes.IperfServer = iperfServer
	}
	return cfg.Validate()
}

func buildProviderAndProber(rt *runtimeCtx, isDemo bool) (platform.Provider, probes.LatencyProber, *sampling.DemoScenario) {
	if isDemo {
		ds := sampling.NewDemoScenario(rt.cfg.Sampling.Interval.Duration)
		return ds, &sampling.DemoLatencyProber{Scenario: ds}, ds
	}
	prov := detect.NewProvider()
	prober := probes.NewLatencyProber(rt.cfg.Probes.ProbeMode, rt.cfg.Sampling.Interval.Duration, rt.cfg.Probes.TCPFallbackPort)
	return prov, prober, nil
}

func runMainMenu(parentCtx context.Context, rt *runtimeCtx) error {
	if !isTTY(os.Stdin) || !isTTY(os.Stdout) {
		return withCode(ExitUsage, errors.New("interactive terminal required; run a subcommand (e.g. 'netwatch doctor', 'netwatch monitor --headless', or 'netwatch demo --headless')"))
	}

	statusNote := ""
	for {
		menu := tui.NewMenuModel(tui.MenuOptions{
			Theme:       rt.th,
			Version:     version.Version,
			PrivacyMode: rt.cfg.General.LivePrivacy,
			UPnPEnabled: rt.cfg.Probes.UPnPDiscoveryEnabled,
			RawStored:   rt.cfg.General.RawIdentifiers,
			StatusNote:  statusNote,
			LoadPreview: func(ctx context.Context) tui.MenuPreview {
				return loadMenuPreview(ctx, rt)
			},
		})
		prog := tea.NewProgram(menu, tea.WithContext(parentCtx), tea.WithColorProfile(rt.th.Profile))
		if _, err := prog.Run(); err != nil {
			return err
		}
		rt.cfg.General.LivePrivacy = menu.PrivacyMode()
		rt.cfg.Probes.UPnPDiscoveryEnabled = menu.UPnPEnabled()

		statusNote = ""
		switch menu.Result() {
		case tui.MenuActionExit, tui.MenuActionNone:
			return nil
		case tui.MenuActionTransparency:
			if err := runInteractiveTransparency(parentCtx, rt); err != nil {
				statusNote = "Network check error: " + err.Error()
			}
		case tui.MenuActionPolicies:
			if err := runInteractivePolicies(parentCtx, rt); err != nil {
				statusNote = "Policy history error: " + err.Error()
			}
		case tui.MenuActionSurvey:
			if err := runInteractiveMode(parentCtx, rt, captureOpts{
				mode:   network.ModeSurvey,
				record: true,
			}); err != nil {
				statusNote = "Survey error: " + err.Error()
			}
		case tui.MenuActionMonitor:
			if err := runInteractiveMode(parentCtx, rt, captureOpts{
				mode: network.ModeDashboard,
			}); err != nil {
				statusNote = "Monitor error: " + err.Error()
			}
		case tui.MenuActionDemo:
			if err := runInteractiveMode(parentCtx, rt, captureOpts{
				mode:   network.ModeDemo,
				isDemo: true,
			}); err != nil {
				statusNote = "Demo error: " + err.Error()
			}
		case tui.MenuActionAliases:
			modified, err := runInteractiveAliasManager(parentCtx, rt)
			if err != nil {
				statusNote = "Device names error: " + err.Error()
			} else if modified {
				statusNote = "Saved device names"
			}
		case tui.MenuActionSessions:
			if err := runInteractiveSessionsBrowser(parentCtx, rt); err != nil {
				statusNote = "Sessions error: " + err.Error()
			}
		case tui.MenuActionDiagnose:
			if rt.cfg.General.LivePrivacy {
				statusNote = "Diagnose does not mask live screen details; disable screen-sharing privacy only when safe"
				continue
			}
			cmd := diagcli.NewCommand()
			args := []string{}
			if rt.cfg.General.NoColor {
				args = append(args, "--no-color")
			}
			if rt.cfg.General.ASCII {
				args = append(args, "--ascii")
			}
			cmd.SetArgs(args)
			if err := cmd.ExecuteContext(parentCtx); err != nil {
				statusNote = "Diagnostics error: " + err.Error()
			} else {
				statusNote = "Returned from Endpoint Diagnostics"
			}
		case tui.MenuActionDoctor:
			if err := runInteractiveDoctor(parentCtx, rt); err != nil {
				statusNote = "System check error: " + err.Error()
			}
		}
	}
}

func runInteractiveTransparency(parentCtx context.Context, rt *runtimeCtx) error {
	model := tui.NewTransparencyModel(tui.TransparencyOptions{
		Theme:       rt.th,
		PrivacyMode: rt.cfg.General.LivePrivacy,
		RunAudit: func(ctx context.Context) (transparency.AuditReport, transparency.AuditReport, []string, error) {
			return executeTransparencyAudit(ctx, rt, true)
		},
		ExportAudit: func(rep transparency.AuditReport) (string, error) {
			outPath := privacy.SanitizeFilename("netwatch-audit-" + rep.ID + ".md")
			cleaned, err := privacy.ValidateOutputPath(outPath, false)
			if err != nil {
				return "", err
			}
			md := report.RenderAuditMarkdown(rep)
			if err := os.WriteFile(cleaned, []byte(md), privacy.OwnerFilePerm); err != nil {
				return "", err
			}
			return cleaned, nil
		},
	})
	prog := tea.NewProgram(model, tea.WithContext(parentCtx), tea.WithColorProfile(rt.th.Profile))
	_, err := prog.Run()
	return err
}

func runInteractivePolicies(parentCtx context.Context, rt *runtimeCtx) error {
	store, err := openStore(rt.opts)
	if err != nil {
		return err
	}
	defer store.Close()
	audits, err := store.ListPolicyAudits(50)
	if err != nil {
		return err
	}
	model := tui.NewPoliciesModel(audits, rt.th, 100, 30)
	prog := tea.NewProgram(model, tea.WithContext(parentCtx), tea.WithColorProfile(rt.th.Profile))
	_, err = prog.Run()
	return err
}

func loadMenuPreview(ctx context.Context, rt *runtimeCtx) tui.MenuPreview {
	prov := detect.NewProvider()
	route, _ := prov.DefaultRoute(ctx)
	prev := tui.MenuPreview{
		Ready:         true,
		Interface:     route.Interface,
		InterfaceType: string(route.InterfaceType),
		GatewayIP:     route.Gateway,
		Connectivity:  network.ConnOffline,
	}
	if route.Available {
		prev.Connectivity = network.ConnOnline
	}
	if route.Interface != "" {
		if w, err := prov.WirelessInfo(ctx, route.Interface); err == nil && w.Associated {
			if w.SSID.Status.IsAvailable() {
				prev.SSID = w.SSID.Value
			} else if w.SSID.Status == network.StatusPermissionDenied {
				prev.SSID = "Restricted (Location Services)"
			}
			if w.Security.Status.IsAvailable() {
				prev.Security = w.Security.Value
			}
		}
	}
	if route.GatewayMAC != "" {
		if res := oui.Lookup(route.GatewayMAC); res.Found {
			prev.RouterVendor = res.Vendor
		}
	}
	if alias, ok := rt.cfg.Aliases.ResolveRouterAlias(route.GatewayMAC, route.Gateway); ok {
		prev.RouterAlias = alias
	}
	prev.AliasCount = len(rt.cfg.Aliases.AccessPoints) + len(rt.cfg.Aliases.Routers)
	if st, err := openStore(rt.opts); err == nil {
		if list, err := st.ListSessions(500); err == nil {
			prev.SessionCount = len(list)
		}
		if audits, err := st.ListPolicyAudits(500); err == nil {
			prev.AuditCount = len(audits)
		}
		_ = st.Close()
	}
	return prev
}

func runInteractiveAliasManager(parentCtx context.Context, rt *runtimeCtx) (bool, error) {
	cfg, _, err := loadOrInitConfigForWrite(rt.opts.configPath)
	if err == nil {
		rt.cfg.Aliases = cfg.Aliases.Clone()
	}
	ctx, cancel := context.WithTimeout(parentCtx, 1500*time.Millisecond)
	prov := detect.NewProvider()
	route, _ := prov.DefaultRoute(ctx)
	var detAP, detRouter string
	if route.Interface != "" {
		if w, wErr := prov.WirelessInfo(ctx, route.Interface); wErr == nil && w.BSSID.Status.IsAvailable() {
			detAP = w.BSSID.Value
		}
	}
	if route.GatewayMAC != "" {
		detRouter = route.GatewayMAC
	} else if route.Gateway != "" {
		detRouter = route.Gateway
	}
	cancel()

	model := tui.NewAliasManagerModel(tui.AliasManagerOptions{
		Theme:          rt.th,
		Aliases:        rt.cfg.Aliases,
		DetectedAP:     detAP,
		DetectedRouter: detRouter,
		SaveAlias: func(kind, key, alias string) error {
			c, path, err := loadOrInitConfigForWrite(rt.opts.configPath)
			if err != nil {
				return err
			}
			if kind == "ap" {
				if err := c.SetAPAlias(key, alias); err != nil {
					return err
				}
			} else {
				if err := c.SetRouterAlias(key, alias); err != nil {
					return err
				}
			}
			if err := c.Save(path); err != nil {
				return err
			}
			rt.cfg.Aliases = c.Aliases.Clone()
			return nil
		},
		DeleteAlias: func(key string) error {
			c, path, err := loadOrInitConfigForWrite(rt.opts.configPath)
			if err != nil {
				return err
			}
			if !c.RemoveAlias(key) {
				return fmt.Errorf("no device name matching %q", key)
			}
			if err := c.Save(path); err != nil {
				return err
			}
			rt.cfg.Aliases = c.Aliases.Clone()
			return nil
		},
	})
	prog := tea.NewProgram(model, tea.WithContext(parentCtx), tea.WithColorProfile(rt.th.Profile))
	_, err = prog.Run()
	return model.Modified(), err
}

func runInteractiveSessionsBrowser(parentCtx context.Context, rt *runtimeCtx) error {
	store, err := openStore(rt.opts)
	if err != nil {
		return err
	}
	defer store.Close()

	sessions, err := store.ListSessions(100)
	if err != nil {
		return err
	}
	browser := tui.NewSessionsBrowserModel(sessions, rt.th, 100, 30)
	prog := tea.NewProgram(browser, tea.WithContext(parentCtx), tea.WithColorProfile(rt.th.Profile))
	if _, err := prog.Run(); err != nil {
		return err
	}
	selID := browser.SelectedSessionID()
	if selID == "" {
		return nil
	}
	data, err := store.GetSessionData(selID)
	if err != nil {
		return err
	}
	repModel := tui.NewReplayModel(data, rt.th, 1.0, "")
	repProg := tea.NewProgram(repModel, tea.WithContext(parentCtx), tea.WithColorProfile(rt.th.Profile))
	_, err = repProg.Run()
	return err
}

func runInteractiveDoctor(parentCtx context.Context, rt *runtimeCtx) error {
	model := tui.NewDoctorViewModel(func(ctx context.Context) (string, error) {
		rep := buildDoctorReport(ctx, rt)
		return formatDoctorReportText(rep), nil
	}, rt.th, 100, 30)
	prog := tea.NewProgram(model, tea.WithContext(parentCtx), tea.WithColorProfile(rt.th.Profile))
	_, err := prog.Run()
	return err
}

func runInteractiveMode(parentCtx context.Context, rt *runtimeCtx, copts captureOpts) error {
	if !isTTY(os.Stdin) || !isTTY(os.Stdout) {
		return withCode(ExitUsage, errors.New("interactive terminal required; run with --headless (e.g. 'netwatch monitor --headless' or 'netwatch demo --headless') or use 'netwatch doctor'"))
	}

	prov, prober, demoScen := buildProviderAndProber(rt, copts.isDemo)
	defer prober.Close()

	store, err := openStore(rt.opts)
	if err != nil {
		return err
	}
	defer store.Close()

	ctx, cancel := signal.NotifyContext(parentCtx, os.Interrupt, syscall.SIGTERM)
	defer cancel()

	caps := prov.Capabilities(ctx, copts.iface)
	pcap := prober.Capability()
	caps.ICMPBackend = pcap.Source
	caps.Iperf3Available = probes.Iperf3Available()

	var sessID string
	var onSample sampling.SampleHandler
	var onEvent sampling.EventHandler
	var onMark sampling.MarkerOpener
	var initMarkerID int64

	if copts.record {
		sessID = storage.NewSessionID(time.Now())
		sessName := copts.name
		if sessName == "" {
			sessName = fmt.Sprintf("%s-%s", copts.mode, time.Now().Format("150405"))
		}
		sess := network.Session{
			ID:             sessID,
			Name:           sessName,
			Mode:           copts.mode,
			Status:         network.SessionRecording,
			IsDemo:         copts.isDemo,
			RawIdentifiers: rt.cfg.General.RawIdentifiers,
			InterfaceName:  copts.iface,
			OS:             prov.OS(),
			Arch:           prov.Arch(),
			AppVersion:     version.Version,
			StartedAt:      time.Now(),
		}
		if err := store.CreateSession(sess, toSessionConfig(rt.cfg), caps); err != nil {
			return err
		}
		if copts.location != "" {
			if id, _, err := store.StartLocationMarker(sessID, copts.location, time.Now(), 0); err == nil {
				initMarkerID = id
			}
		}
		onSample = func(s network.Sample) { _ = store.InsertSample(sessID, s) }
		onEvent = func(ev network.Event) { _ = store.InsertEvent(ev) }
		onMark = func(label string, at time.Time, elapsedMs int64) (int64, int, error) {
			return store.StartLocationMarker(sessID, label, at, elapsedMs)
		}
		_ = store.InsertEvent(network.Event{
			SessionID: sessID,
			Timestamp: time.Now(),
			ElapsedMs: 0,
			Severity:  network.SeverityInit,
			Type:      "recording_started",
			Message:   "Recording started",
		})
	}

	eng := sampling.NewEngine(sampling.EngineOptions{
		SessionID:         sessID,
		Config:            rt.cfg,
		Provider:          prov,
		Prober:            prober,
		Pseudonymizer:     privacy.NewPseudonymizer(rt.cfg.General.RawIdentifiers),
		Detector:          events.NewDetector(sessID, rt.cfg.Thresholds),
		InterfaceOverride: copts.iface,
		GatewayOverride:   copts.gateway,
		InitialLocation:   copts.location,
		InitialMarkerID:   initMarkerID,
		IsDemo:            copts.isDemo,
		Demo:              demoScen,
		DemoAutoMark:      copts.isDemo && copts.location == "",
		Recording:         copts.record,
		OnSample:          onSample,
		OnEvent:           onEvent,
		OnMarkLocation:    onMark,
	})

	if copts.duration > 0 {
		var dCancel context.CancelFunc
		ctx, dCancel = context.WithTimeout(ctx, copts.duration)
		defer dCancel()
	}

	model := tui.NewDashboardModel(tui.DashboardOptions{
		Engine:      eng,
		Theme:       rt.th,
		Mode:        copts.mode,
		SessionID:   sessID,
		SessionName: copts.name,
		IsDemo:      copts.isDemo,
		Recording:   copts.record,
		LivePrivacy: rt.cfg.General.LivePrivacy,
		RawStored:   rt.cfg.General.RawIdentifiers,
		SessionCfg:  toSessionConfig(rt.cfg),
		Caps:        caps,
		Callbacks: tui.RecorderCallbacks{
			StartRecording: func(name string) (string, sampling.SampleHandler, sampling.EventHandler, sampling.MarkerOpener, error) {
				id := storage.NewSessionID(time.Now())
				sess := network.Session{
					ID:             id,
					Name:           name,
					Mode:           copts.mode,
					Status:         network.SessionRecording,
					IsDemo:         copts.isDemo,
					RawIdentifiers: rt.cfg.General.RawIdentifiers,
					InterfaceName:  copts.iface,
					OS:             prov.OS(),
					Arch:           prov.Arch(),
					AppVersion:     version.Version,
					StartedAt:      time.Now(),
				}
				if err := store.CreateSession(sess, toSessionConfig(rt.cfg), caps); err != nil {
					return "", nil, nil, nil, err
				}
				_ = store.InsertEvent(network.Event{
					SessionID: id, Timestamp: time.Now(), ElapsedMs: 0,
					Severity: network.SeverityInit, Type: "recording_started", Message: "Recording started",
				})
				return id,
					func(s network.Sample) { _ = store.InsertSample(id, s) },
					func(ev network.Event) { _ = store.InsertEvent(ev) },
					func(label string, at time.Time, elapsedMs int64) (int64, int, error) {
						return store.StartLocationMarker(id, label, at, elapsedMs)
					}, nil
			},
			StopRecording: func(id string, missed int64, dur time.Duration) error {
				_ = store.InsertEvent(network.Event{
					SessionID: id, Timestamp: time.Now(), ElapsedMs: dur.Milliseconds(),
					Severity: network.SeverityInfo, Type: "recording_stopped", Message: "Recording stopped",
				})
				return store.FinishSession(id, network.SessionCompleted, time.Now(), dur.Milliseconds(), missed)
			},
			LoadSession: func(id string) (network.SessionData, error) {
				return store.GetSessionData(id)
			},
			SaveAlias: func(kind, key, alias string) error {
				cfg, path, err := loadOrInitConfigForWrite(rt.opts.configPath)
				if err != nil {
					return err
				}
				switch strings.ToLower(strings.TrimSpace(kind)) {
				case "ap":
					if err := cfg.SetAPAlias(key, alias); err != nil {
						return err
					}
				case "router":
					if err := cfg.SetRouterAlias(key, alias); err != nil {
						return err
					}
				default:
					return fmt.Errorf("unknown alias kind %q", kind)
				}
				if err := cfg.Save(path); err != nil {
					return err
				}
				rt.cfg.Aliases = cfg.Aliases.Clone()
				eng.SetAliases(rt.cfg.Aliases)
				return nil
			},
			ListAliases: func() config.AliasesConfig {
				if cfg, _, err := loadOrInitConfigForWrite(rt.opts.configPath); err == nil {
					return cfg.Aliases.Clone()
				}
				return rt.cfg.Aliases.Clone()
			},
			DeleteAlias: func(key string) error {
				cfg, path, err := loadOrInitConfigForWrite(rt.opts.configPath)
				if err != nil {
					return err
				}
				if !cfg.RemoveAlias(key) {
					return fmt.Errorf("no device name matching %q", key)
				}
				if err := cfg.Save(path); err != nil {
					return err
				}
				rt.cfg.Aliases = cfg.Aliases.Clone()
				eng.SetAliases(rt.cfg.Aliases)
				return nil
			},
		},
	})

	engDone := make(chan error, 1)
	go func() {
		engDone <- eng.Run(ctx)
	}()

	prog := tea.NewProgram(model, tea.WithContext(ctx), tea.WithColorProfile(rt.th.Profile))
	_, runErr := prog.Run()
	cancel()
	<-engDone

	if copts.record && sessID != "" {
		// Ensure finalized cleanly if exited via context/signal
		if data, err := store.GetSessionData(sessID); err == nil && data.Session.Status == network.SessionRecording {
			_, missed, _, _, _, elapsed := eng.Stats()
			status := network.SessionCompleted
			if runErr != nil {
				status = network.SessionInterrupted
			}
			_ = store.FinishSession(sessID, status, time.Now(), elapsed.Milliseconds(), missed)
		}
	}
	return runErr
}

func runHeadlessMode(parentCtx context.Context, rt *runtimeCtx, copts captureOpts) error {
	if copts.duration <= 0 {
		copts.duration = 10 * time.Second
	}

	prov, prober, demoScen := buildProviderAndProber(rt, copts.isDemo)
	defer prober.Close()

	var store *storage.Store
	if copts.record {
		var err error
		store, err = openStore(rt.opts)
		if err != nil {
			return err
		}
		defer store.Close()
	}

	sigCtx, stopSig := signal.NotifyContext(parentCtx, os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	ctx, cancel := context.WithTimeout(sigCtx, copts.duration)
	defer cancel()

	caps := prov.Capabilities(ctx, copts.iface)
	pcap := prober.Capability()
	caps.ICMPBackend = pcap.Source
	caps.Iperf3Available = probes.Iperf3Available()

	sessID := storage.NewSessionID(time.Now())
	sessName := copts.name
	if sessName == "" {
		sessName = fmt.Sprintf("%s-%s", copts.mode, time.Now().Format("150405"))
	}

	var onSample sampling.SampleHandler
	var onEvent sampling.EventHandler
	var onMark sampling.MarkerOpener
	var initMarkerID int64

	if copts.record && store != nil {
		sess := network.Session{
			ID:             sessID,
			Name:           sessName,
			Mode:           copts.mode,
			Status:         network.SessionRecording,
			IsDemo:         copts.isDemo,
			RawIdentifiers: rt.cfg.General.RawIdentifiers,
			InterfaceName:  copts.iface,
			OS:             prov.OS(),
			Arch:           prov.Arch(),
			AppVersion:     version.Version,
			StartedAt:      time.Now(),
		}
		if err := store.CreateSession(sess, toSessionConfig(rt.cfg), caps); err != nil {
			return err
		}
		if copts.location != "" {
			if id, _, err := store.StartLocationMarker(sessID, copts.location, time.Now(), 0); err == nil {
				initMarkerID = id
			}
		}
		onSample = func(s network.Sample) { _ = store.InsertSample(sessID, s) }
		onEvent = func(ev network.Event) { _ = store.InsertEvent(ev) }
		onMark = func(label string, at time.Time, elapsedMs int64) (int64, int, error) {
			return store.StartLocationMarker(sessID, label, at, elapsedMs)
		}
		_ = store.InsertEvent(network.Event{
			SessionID: sessID, Timestamp: time.Now(), ElapsedMs: 0,
			Severity: network.SeverityInit, Type: "recording_started", Message: "Headless recording started",
		})
	}

	eng := sampling.NewEngine(sampling.EngineOptions{
		SessionID:         sessID,
		Config:            rt.cfg,
		Provider:          prov,
		Prober:            prober,
		Pseudonymizer:     privacy.NewPseudonymizer(rt.cfg.General.RawIdentifiers),
		Detector:          events.NewDetector(sessID, rt.cfg.Thresholds),
		InterfaceOverride: copts.iface,
		GatewayOverride:   copts.gateway,
		InitialLocation:   copts.location,
		InitialMarkerID:   initMarkerID,
		IsDemo:            copts.isDemo,
		Demo:              demoScen,
		DemoAutoMark:      copts.isDemo && copts.location == "",
		Recording:         copts.record,
		OnSample:          onSample,
		OnEvent:           onEvent,
		OnMarkLocation:    onMark,
	})

	if !copts.jsonOutput {
		fmt.Fprintf(os.Stderr, "NetWatch %s headless mode: session=%s duration=%s interval=%s\n",
			copts.mode, sessID, copts.duration, rt.cfg.Sampling.Interval.Duration)
	}

	_ = eng.Run(ctx)

	_, missed, _, _, _, elapsed := eng.Stats()
	interrupted := sigCtx.Err() != nil

	// Drain any optional one-off iperf3 check if requested on survey
	if copts.iperfServer != "" && !copts.isDemo && sigCtx.Err() == nil {
		ipRes := probes.RunIperf3(parentCtx, copts.iperfServer, 3)
		evMsg := fmt.Sprintf("iperf3 test to %s: unavailable (%s)", copts.iperfServer, ipRes.Reason)
		if ipRes.Status.IsAvailable() {
			evMsg = fmt.Sprintf("iperf3 throughput (%s): %.1f Mbps", copts.iperfServer, ipRes.Value)
		}
		ev := network.Event{
			SessionID: sessID, Timestamp: time.Now(), ElapsedMs: elapsed.Milliseconds(),
			Severity: network.SeverityInfo, Type: "iperf3_check", Message: evMsg,
		}
		if store != nil {
			_ = store.InsertEvent(ev)
		}
	}

	finalStatus := network.SessionCompleted
	if sigCtx.Err() != nil {
		finalStatus = network.SessionInterrupted
	}
	if copts.record && store != nil {
		_ = store.InsertEvent(network.Event{
			SessionID: sessID, Timestamp: time.Now(), ElapsedMs: elapsed.Milliseconds(),
			Severity: network.SeverityInfo, Type: "recording_stopped",
			Message: fmt.Sprintf("Recording %s", finalStatus),
		})
		_ = store.FinishSession(sessID, finalStatus, time.Now(), elapsed.Milliseconds(), missed)
	}

	var data network.SessionData
	if copts.record && store != nil {
		loaded, err := store.GetSessionData(sessID)
		if err != nil {
			return err
		}
		data = loaded
	} else {
		data = network.SessionData{
			Session: network.Session{
				ID:          sessID,
				Name:        sessName,
				Mode:        copts.mode,
				Status:      finalStatus,
				IsDemo:      copts.isDemo,
				StartedAt:   time.Now().Add(-elapsed),
				DurationMs:  elapsed.Milliseconds(),
				SampleCount: int64(len(eng.RingSamples())),
			},
			Config:       toSessionConfig(rt.cfg),
			Capabilities: caps,
			Samples:      eng.RingSamples(),
			Events:       eng.RingEvents(),
		}
	}
	sum := statistics.Summarize(data)

	if copts.jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"session": data.Session,
			"summary": sum,
			"events":  data.Events,
		})
	}

	fmt.Fprintf(os.Stdout, "Session: %s (%s)\n", data.Session.Name, data.Session.ID)
	fmt.Fprintf(os.Stdout, "Status:  %s | Samples: %d | Duration: %.1fs\n",
		data.Session.Status, sum.SampleCount, float64(sum.DurationMs)/1000.0)
	if sum.RSSI.Count > 0 {
		fmt.Fprintf(os.Stdout, "RSSI:    avg %.1f dBm (min %.0f / max %.0f)\n", sum.RSSI.Mean, sum.RSSI.Min, sum.RSSI.Max)
	} else {
		fmt.Fprintf(os.Stdout, "RSSI:    unavailable (wired/unsupported)\n")
	}
	if sum.GatewayRTT.Count > 0 {
		fmt.Fprintf(os.Stdout, "Gateway: avg %.2f ms | P95 %.2f ms\n", sum.GatewayRTT.Mean, sum.GatewayRTT.P95)
	}
	if sum.ExternalRTT.Count > 0 {
		fmt.Fprintf(os.Stdout, "Ext RTT: avg %.2f ms | P95 %.2f ms\n", sum.ExternalRTT.Mean, sum.ExternalRTT.P95)
	}
	if sum.ExternalLoss.HasData {
		fmt.Fprintf(os.Stdout, "Loss:    %.1f%% (%d/%d attempted)\n", sum.ExternalLoss.LossPct, sum.ExternalLoss.Lost, sum.ExternalLoss.Attempted)
	}

	if interrupted || sigCtx.Err() != nil {
		return withCode(ExitInterrupted, errors.New("interrupted by signal"))
	}
	return nil
}
