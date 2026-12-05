package sampling

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Jamels/netwatch/internal/config"
	"github.com/Jamels/netwatch/internal/events"
	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/oui"
	"github.com/Jamels/netwatch/internal/platform"
	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/probes"
)

// SampleUpdate pairs an unredacted in-memory local-display sample with the
// privacy-sanitized sample persisted to SQLite and exports.
type SampleUpdate struct {
	Live   network.Sample
	Stored network.Sample
}

// SampleHandler receives committed samples synchronously in order.
type SampleHandler func(network.Sample)

// EventHandler receives committed events synchronously in order.
type EventHandler func(network.Event)

// MarkerOpener persists a location marker transition when recording is active.
type MarkerOpener func(label string, at time.Time, elapsedMs int64) (markerID int64, visitIdx int, err error)

// EngineOptions configures a sampling.Engine.
type EngineOptions struct {
	SessionID         string
	Config            config.Config
	Provider          platform.Provider
	Prober            probes.LatencyProber
	DNSProber         *probes.DNSProber
	PublicIPProber    *probes.PublicIPProber
	UPnPProber        *probes.UPnPProber
	Pseudonymizer     *privacy.Pseudonymizer
	Detector          *events.Detector
	Clock             Clock
	InterfaceOverride string
	GatewayOverride   string
	InitialLocation   string
	InitialMarkerID   int64
	IsDemo            bool
	Demo              *DemoScenario
	DemoAutoMark      bool
	Recording         bool
	OnSample          SampleHandler
	OnEvent           EventHandler
	OnMarkLocation    MarkerOpener
}

// Engine executes bounded, non-overlapping sampling ticks on its own goroutine.
type Engine struct {
	opts     EngineOptions
	clock    Clock
	ring     *RingBuffer[network.Sample]
	evRing   *RingBuffer[network.Event]
	samplesC chan network.Sample
	liveC    chan SampleUpdate
	eventsC  chan network.Event

	mu           sync.RWMutex
	aliases      config.AliasesConfig
	paused       bool
	recording    bool
	markerID     int64
	markerLabel  string
	seq          int64
	missedTotal  int64
	startedAt    time.Time
	lastTickAt   time.Time
	lastRouteGW  string
	lastRouteIf  string
	lastRouteMAC string
	lastDNS      network.FloatMetric
	lastNearby   []network.NearbyAP
	lastNearbySt network.MetricStatus
	lastNearbyRs string
	lastPublicIP network.StringMetric
	lastDemoLoc  string

	gwInFlight     atomic.Bool
	extInFlight    atomic.Bool
	dnsInFlight    atomic.Bool
	nearbyInFlight atomic.Bool
	pubIPInFlight  atomic.Bool
	upnpInFlight   atomic.Bool

	dnsMu      sync.Mutex
	nearbyMu   sync.Mutex
	pubIPMu    sync.Mutex
	upnpMu     sync.Mutex
	lastUPnPGW string
	lastUPnP   probes.UPnPDeviceInfo
	lastUPnPSt network.MetricStatus
	lastUPnPRs string
	lastUPnPAt time.Time
}

func NewEngine(opts EngineOptions) *Engine {
	if opts.Clock == nil {
		opts.Clock = RealClock{}
	}
	if opts.Pseudonymizer == nil {
		opts.Pseudonymizer = privacy.NewPseudonymizer(opts.Config.General.RawIdentifiers)
	}
	if opts.Detector == nil {
		opts.Detector = events.NewDetector(opts.SessionID, opts.Config.Thresholds)
	}
	if opts.DNSProber == nil {
		opts.DNSProber = probes.NewDNSProber()
	}
	if opts.PublicIPProber == nil {
		opts.PublicIPProber = probes.NewPublicIPProber()
	}
	if opts.UPnPProber == nil {
		opts.UPnPProber = probes.NewUPnPProber()
	}
	now := opts.Clock.Now()
	return &Engine{
		opts:         opts,
		clock:        opts.Clock,
		ring:         NewRingBuffer[network.Sample](opts.Config.Sampling.RingBufferSize),
		evRing:       NewRingBuffer[network.Event](1000),
		samplesC:     make(chan network.Sample, 64),
		liveC:        make(chan SampleUpdate, 64),
		eventsC:      make(chan network.Event, 128),
		aliases:      opts.Config.Aliases.Clone(),
		recording:    opts.Recording,
		markerID:     opts.InitialMarkerID,
		markerLabel:  privacy.SanitizeTerminal(opts.InitialLocation),
		startedAt:    now,
		lastTickAt:   now,
		lastDNS:      network.MissingFloat("ms", "dns-lookup", network.StatusUnavailable, "pending first DNS interval", now),
		lastNearbySt: network.StatusUnavailable,
		lastNearbyRs: "nearby scan disabled",
		lastPublicIP: network.MissingString("public-ip-http", network.StatusUnavailable, "public IP probe disabled", now),
		lastUPnPSt:   network.StatusUnavailable,
		lastUPnPRs:   "UPnP discovery disabled (use --upnp)",
	}
}

func (e *Engine) Samples() <-chan network.Sample      { return e.samplesC }
func (e *Engine) LiveUpdates() <-chan SampleUpdate    { return e.liveC }
func (e *Engine) Events() <-chan network.Event        { return e.eventsC }
func (e *Engine) RingSamples() []network.Sample       { return e.ring.Snapshot() }
func (e *Engine) RingEvents() []network.Event         { return e.evRing.Snapshot() }

// SetAliases hot-updates manual AP/Router aliases used on subsequent sampling ticks.
func (e *Engine) SetAliases(cfg config.AliasesConfig) {
	e.mu.Lock()
	e.aliases = cfg.Clone()
	e.mu.Unlock()
}

func (e *Engine) Stats() (seq int64, missed int64, paused bool, recording bool, markerLabel string, elapsed time.Duration) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.seq, e.missedTotal, e.paused, e.recording, e.markerLabel, e.clock.Since(e.startedAt)
}

func (e *Engine) SetPaused(paused bool) {
	e.mu.Lock()
	if e.paused == paused {
		e.mu.Unlock()
		return
	}
	e.paused = paused
	elapsedMs := e.clock.Since(e.startedAt).Milliseconds()
	markerID := e.markerID
	markerLabel := e.markerLabel
	e.mu.Unlock()

	evType := "recording_paused"
	msg := "Sampling paused"
	if !paused {
		evType = "recording_resumed"
		msg = "Sampling resumed"
	}
	e.emitEvent(network.Event{
		SessionID:   e.opts.SessionID,
		Timestamp:   e.clock.Now(),
		ElapsedMs:   elapsedMs,
		Severity:    network.SeverityInfo,
		Type:        evType,
		Message:     msg,
		MarkerID:    markerID,
		MarkerLabel: markerLabel,
	})
}

func (e *Engine) SetRecording(recording bool, sessionID string) {
	e.mu.Lock()
	e.recording = recording
	if sessionID != "" {
		e.opts.SessionID = sessionID
		if e.opts.Detector != nil {
			e.opts.Detector.SetSessionID(sessionID)
		}
	}
	e.mu.Unlock()
}

// SetHandlers updates persistence callbacks dynamically (used when starting/stopping recording in TUI).
func (e *Engine) SetHandlers(onSample SampleHandler, onEvent EventHandler, onMark MarkerOpener) {
	e.mu.Lock()
	e.opts.OnSample = onSample
	e.opts.OnEvent = onEvent
	e.opts.OnMarkLocation = onMark
	e.mu.Unlock()
}

// MarkLocation updates the active physical location marker without interrupting sampling.
func (e *Engine) MarkLocation(label string) (int64, error) {
	clean := privacy.SanitizeTerminal(label)
	if clean == "" {
		return 0, fmt.Errorf("location label cannot be empty")
	}

	e.mu.Lock()
	now := e.clock.Now()
	elapsedMs := now.Sub(e.startedAt).Milliseconds()
	opener := e.opts.OnMarkLocation
	sessID := e.opts.SessionID
	e.mu.Unlock()

	var markerID int64
	visitIdx := 1
	if opener != nil {
		id, idx, err := opener(clean, now, elapsedMs)
		if err != nil {
			return 0, err
		}
		markerID = id
		if idx > 0 {
			visitIdx = idx
		}
	}

	e.mu.Lock()
	e.markerID = markerID
	e.markerLabel = clean
	e.mu.Unlock()

	e.emitEvent(network.Event{
		SessionID:   sessID,
		Timestamp:   now,
		ElapsedMs:   elapsedMs,
		Severity:    network.SeverityInfo,
		Type:        "location_marked",
		Message:     fmt.Sprintf("Location marked: %s (visit #%d)", clean, visitIdx),
		MarkerID:    markerID,
		MarkerLabel: clean,
	})
	return markerID, nil
}

// Run starts the sampling loop and blocks until ctx is cancelled.
func (e *Engine) Run(ctx context.Context) error {
	interval := e.opts.Config.Sampling.Interval.Duration
	if interval <= 0 {
		interval = time.Second
	}
	ticker := e.clock.NewTicker(interval)
	defer ticker.Stop()

	// Sample immediately at t=0 so startup feels instant.
	e.step(ctx, true)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C():
			e.step(ctx, false)
		}
	}
}

func (e *Engine) step(ctx context.Context, first bool) {
	e.mu.RLock()
	paused := e.paused
	e.mu.RUnlock()
	if paused {
		return
	}

	now := e.clock.Now()
	interval := e.opts.Config.Sampling.Interval.Duration

	e.mu.Lock()
	if first && e.opts.Demo != nil && e.opts.DemoAutoMark && e.markerLabel == "" {
		e.lastDemoLoc = e.opts.Demo.CurrentLocation()
	}
	missed := 0
	delayed := false
	if !first {
		stepDelta := now.Sub(e.lastTickAt)
		if stepDelta > interval*2+interval/2 {
			delayed = true
			missed = int(stepDelta/interval) - 1
			if missed < 0 {
				missed = 0
			}
			e.missedTotal += int64(missed)
		}
	}
	e.lastTickAt = now
	seq := e.seq
	e.seq++
	elapsedMs := now.Sub(e.startedAt).Milliseconds()
	if elapsedMs < 0 {
		elapsedMs = 0
	}
	markerID := e.markerID
	markerLabel := e.markerLabel
	e.mu.Unlock()

	if e.opts.Demo != nil {
		if !first {
			newLoc := e.opts.Demo.AdvanceTick()
			if e.opts.DemoAutoMark && newLoc != "" && newLoc != e.lastDemoLoc {
				e.lastDemoLoc = newLoc
				_, _ = e.MarkLocation(newLoc)
				e.mu.RLock()
				markerID = e.markerID
				markerLabel = e.markerLabel
				e.mu.RUnlock()
			}
		} else if e.opts.DemoAutoMark && markerLabel == "" {
			if initLoc := e.opts.Demo.CurrentLocation(); initLoc != "" {
				e.lastDemoLoc = initLoc
				_, _ = e.MarkLocation(initLoc)
				e.mu.RLock()
				markerID = e.markerID
				markerLabel = e.markerLabel
				e.mu.RUnlock()
			}
		}
	}

	probeTimeout := e.opts.Config.Sampling.ProbeTimeout.Duration
	maxProbe := (interval * 8) / 10
	if maxProbe >= 150*time.Millisecond && probeTimeout > maxProbe {
		probeTimeout = maxProbe
	}

	// Resolve default route & active interface
	route, routeErr := e.opts.Provider.DefaultRoute(ctx)
	activeIface := e.opts.InterfaceOverride
	if activeIface == "" && route.Available {
		activeIface = route.Interface
	}
	gwTarget := e.opts.GatewayOverride
	if gwTarget == "" && route.Available {
		gwTarget = route.Gateway
	}
	gwMAC := ""
	gwMACSrc := route.GatewayMACSource
	if e.opts.GatewayOverride == "" || e.opts.GatewayOverride == route.Gateway {
		gwMAC = route.GatewayMAC
	}

	e.mu.Lock()
	aliases := e.aliases.Clone()
	routeChanged := false
	if route.Available {
		if e.lastRouteGW != "" && (route.Gateway != e.lastRouteGW || route.Interface != e.lastRouteIf) {
			routeChanged = true
		}
		if e.lastRouteMAC != "" && route.GatewayMAC != "" && route.GatewayMAC != e.lastRouteMAC {
			routeChanged = true
		}
		e.lastRouteGW = route.Gateway
		e.lastRouteIf = route.Interface
		if route.GatewayMAC != "" {
			e.lastRouteMAC = route.GatewayMAC
		}
	}
	e.mu.Unlock()

	// Collect wireless telemetry (preserving underlying Wi-Fi AP when default route is a VPN tunnel)
	wifiQueryIface := activeIface
	if route.IsVPN && e.opts.InterfaceOverride == "" {
		wifiQueryIface = ""
	}
	wm, _ := e.opts.Provider.WirelessInfo(ctx, wifiQueryIface)
	if wm.Interface.Value == "" && activeIface != "" && !route.IsVPN {
		wm.Interface = network.OKString(activeIface, "route", now)
	}

	// Run bounded gateway & external latency probes concurrently (guarded against overlap)
	var wg sync.WaitGroup
	gwRTT := network.MissingFloat("ms", "icmp", network.StatusUnavailable, "no gateway IP discovered", now)
	if gwTarget != "" && e.opts.Prober != nil {
		if e.gwInFlight.CompareAndSwap(false, true) {
			wg.Add(1)
			go func(target string) {
				defer wg.Done()
				defer e.gwInFlight.Store(false)
				gwRTT = e.opts.Prober.Probe(ctx, target, probeTimeout)
			}(gwTarget)
		} else {
			gwRTT = network.MissingFloat("ms", e.opts.Prober.Capability().Source, network.StatusTimeout, "previous gateway probe still in flight", now)
		}
	}

	extTarget := e.opts.Config.Probes.ExternalTarget
	extRTT := network.MissingFloat("ms", "icmp", network.StatusUnavailable, "external probe disabled", now)
	if !e.opts.Config.Probes.DisableExternalProbe && extTarget != "" && e.opts.Prober != nil {
		if e.extInFlight.CompareAndSwap(false, true) {
			wg.Add(1)
			go func(target string) {
				defer wg.Done()
				defer e.extInFlight.Store(false)
				extRTT = e.opts.Prober.Probe(ctx, target, probeTimeout)
			}(extTarget)
		} else {
			extRTT = network.MissingFloat("ms", e.opts.Prober.Capability().Source, network.StatusTimeout, "previous external probe still in flight", now)
		}
	}

	// Independent-interval DNS probe
	dnsStepEvery := maxInt64Val(1, int64(e.opts.Config.Sampling.DNSInterval.Duration/interval))
	if !e.opts.Config.Probes.DisableDNSProbe && seq%dnsStepEvery == 0 {
		if e.opts.Demo != nil {
			dnsRes := e.opts.Demo.ProbeDNS()
			e.dnsMu.Lock()
			e.lastDNS = dnsRes
			e.dnsMu.Unlock()
		} else if e.dnsInFlight.CompareAndSwap(false, true) {
			wg.Add(1)
			go func(target string) {
				defer wg.Done()
				defer e.dnsInFlight.Store(false)
				res := e.opts.DNSProber.Probe(ctx, target, probeTimeout)
				e.dnsMu.Lock()
				e.lastDNS = res
				e.dnsMu.Unlock()
			}(e.opts.Config.Probes.DNSTarget)
		}
	}

	// Optional independent-interval nearby scan
	if e.opts.Config.Probes.NearbyScanEnabled {
		nearbyEvery := maxInt64Val(1, int64(e.opts.Config.Sampling.NearbyScanInterval.Duration/interval))
		if seq%nearbyEvery == 0 && e.nearbyInFlight.CompareAndSwap(false, true) {
			wg.Add(1)
			go func(iface string) {
				defer wg.Done()
				defer e.nearbyInFlight.Store(false)
				aps, st, reason, _ := e.opts.Provider.ScanNearby(ctx, iface)
				e.nearbyMu.Lock()
				e.lastNearby = aps
				e.lastNearbySt = st
				e.lastNearbyRs = reason
				e.nearbyMu.Unlock()
			}(wifiQueryIface)
		}
	}

	// Optional independent-interval public IP check
	if e.opts.Config.Probes.PublicIPEnabled {
		pubEvery := maxInt64Val(1, int64(e.opts.Config.Sampling.PublicIPInterval.Duration/interval))
		if seq%pubEvery == 0 && e.pubIPInFlight.CompareAndSwap(false, true) {
			wg.Add(1)
			go func(ep string) {
				defer wg.Done()
				defer e.pubIPInFlight.Store(false)
				res := e.opts.PublicIPProber.Probe(ctx, ep, 2*time.Second)
				e.pubIPMu.Lock()
				e.lastPublicIP = res
				e.pubIPMu.Unlock()
			}(e.opts.Config.Probes.PublicIPEndpoint)
		}
	}

	// Optional detached read-only UPnP IGD device discovery (never blocks the 1s tick loop)
	var upnpInfo probes.UPnPDeviceInfo
	upnpSt := network.StatusUnavailable
	upnpRs := "UPnP discovery disabled (use --upnp)"
	if e.opts.Config.Probes.UPnPDiscoveryEnabled && !e.opts.IsDemo && gwTarget != "" && !route.IsVPN && e.opts.UPnPProber != nil {
		e.upnpMu.Lock()
		if e.lastUPnPGW != gwTarget {
			e.lastUPnPGW = gwTarget
			e.lastUPnP = probes.UPnPDeviceInfo{}
			e.lastUPnPSt = network.StatusUnavailable
			e.lastUPnPRs = "querying UPnP IGD..."
			e.lastUPnPAt = time.Time{}
		}
		upnpInfo = e.lastUPnP
		upnpSt = e.lastUPnPSt
		upnpRs = e.lastUPnPRs
		ttl := 60 * time.Second
		if upnpSt == network.StatusOK {
			ttl = 5 * time.Minute
		}
		stale := e.lastUPnPAt.IsZero() || now.Sub(e.lastUPnPAt) >= ttl
		e.upnpMu.Unlock()

		if stale && e.upnpInFlight.CompareAndSwap(false, true) {
			go func(gw string) {
				defer e.upnpInFlight.Store(false)
				info, st, rs := e.opts.UPnPProber.Probe(ctx, gw, 1200*time.Millisecond)
				e.upnpMu.Lock()
				if e.lastUPnPGW == gw {
					e.lastUPnP = info
					e.lastUPnPSt = st
					e.lastUPnPRs = rs
					e.lastUPnPAt = e.clock.Now()
				}
				e.upnpMu.Unlock()
			}(gwTarget)
		}
	}

	wg.Wait()

	e.dnsMu.Lock()
	dnsMetric := e.lastDNS
	e.dnsMu.Unlock()
	if e.opts.Config.Probes.DisableDNSProbe {
		dnsMetric = network.MissingFloat("ms", "dns-lookup", network.StatusUnavailable, "DNS probe disabled", now)
	}

	e.nearbyMu.Lock()
	nearbyAPs := append([]network.NearbyAP(nil), e.lastNearby...)
	nearbySt := e.lastNearbySt
	nearbyRs := e.lastNearbyRs
	e.nearbyMu.Unlock()
	if e.opts.Config.Probes.NearbyScanEnabled {
		if nearbySt == network.StatusOK {
			ch := 0
			if wm.Channel.Status.IsAvailable() {
				ch = wm.Channel.Value
			}
			wm.NearbyAPCount, wm.ChannelCongestion = platform.SummarizeChannelCongestion(nearbyAPs, ch, wm.Interface.Source, now)
			wm.NearbyAPs = nearbyAPs
		} else {
			wm.NearbyAPCount = network.MissingInt("aps", wm.Interface.Source, nearbySt, nearbyRs, now)
			wm.ChannelCongestion = network.MissingString(wm.Interface.Source, nearbySt, nearbyRs, now)
		}
	}

	e.pubIPMu.Lock()
	pubIPMetric := e.lastPublicIP
	e.pubIPMu.Unlock()

	gwIPMetric := network.MissingString("route", network.StatusUnavailable, "no gateway route", now)
	if gwTarget != "" {
		src := route.Source
		if src == "" {
			src = "override"
		}
		gwIPMetric = network.OKString(gwTarget, src, now)
	} else if routeErr != nil {
		gwIPMetric = network.MissingString("route", network.StatusError, routeErr.Error(), now)
	}

	activeIfMetric := network.MissingString("route", network.StatusUnavailable, "no active interface", now)
	if activeIface != "" {
		src := route.Source
		if src == "" {
			src = "override"
		}
		activeIfMetric = network.OKString(activeIface, src, now)
	}

	// Enrich AP manufacturer, manual aliases, gateway MAC, and router vendor/model (never fabricating models)
	if e.opts.IsDemo {
		if !wm.BSSIDVendor.Status.IsAvailable() {
			wm.BSSIDVendor = network.MissingString("synthetic-demo", wm.BSSID.Status, "synthetic outage", now)
		}
		if wm.BSSID.Status.IsAvailable() {
			if al, ok := aliases.ResolveAPAlias(wm.BSSID.Value); ok {
				wm.APAlias = network.OKString(al, "manual", now)
			} else {
				wm.APAlias = network.MissingString("manual", network.StatusUnavailable, "no manual AP alias", now)
			}
		}
	} else {
		wm.BSSIDVendor = resolveBSSIDVendor(wm, now)
		if wm.BSSID.Status.IsAvailable() {
			if al, ok := aliases.ResolveAPAlias(wm.BSSID.Value); ok {
				wm.APAlias = network.OKString(al, "manual", now)
			} else {
				wm.APAlias = network.MissingString("manual", network.StatusUnavailable, "no manual AP alias", now)
			}
		} else {
			wm.APAlias = network.MissingString("manual", wm.BSSID.Status, "BSSID unavailable", now)
		}
	}

	var gwMACMetric, routerVendorMetric, routerModelMetric, routerAliasMetric network.StringMetric
	if e.opts.IsDemo {
		if gwMAC != "" {
			gwMACMetric = network.OKString(gwMAC, gwMACSrc, now)
		} else {
			gwMACMetric = network.MissingString("synthetic-demo", network.StatusUnavailable, "no gateway MAC", now)
		}
		routerVendorMetric = network.OKString("DemoNet Systems", "synthetic-demo", now)
		routerModelMetric = network.OKString("DemoGW-AX6000", "synthetic-demo", now)
	} else {
		gwMACMetric, routerVendorMetric, routerModelMetric = resolveRouterMetrics(
			gwTarget, gwMAC, gwMACSrc, route.IsVPN,
			e.opts.Config.Probes.UPnPDiscoveryEnabled, upnpInfo, upnpSt, upnpRs, now,
		)
	}
	if al, ok := aliases.ResolveRouterAlias(gwMAC, gwTarget); ok {
		routerAliasMetric = network.OKString(al, "manual", now)
	} else {
		routerAliasMetric = network.MissingString("manual", network.StatusUnavailable, "no manual router alias", now)
	}

	topoNote := platform.ClassifyTopology(activeIface, route.InterfaceType, wm, gwTarget, gwMAC)
	conn := classifyConnectivity(route.Available, wm, gwRTT, extRTT, dnsMetric, e.opts.Config.Probes.DisableExternalProbe, e.opts.ThresholdsConfigOrDefault())

	sample := network.Sample{
		Seq:           seq,
		Timestamp:     now,
		ElapsedMs:     elapsedMs,
		MarkerID:      markerID,
		MarkerLabel:   markerLabel,
		InterfaceName: activeIface,
		Connectivity:  conn,
		Wireless:      wm,
		Perf: network.PerfMetrics{
			ActiveInterface:     activeIfMetric,
			InterfaceType:       string(route.InterfaceType),
			IsVPN:               route.IsVPN,
			GatewayIP:           gwIPMetric,
			GatewayMAC:          gwMACMetric,
			RouterVendor:        routerVendorMetric,
			RouterModel:         routerModelMetric,
			RouterAlias:         routerAliasMetric,
			TopologyNote:        topoNote,
			GatewayRTT:          gwRTT,
			ExternalTarget:      extTarget,
			ExternalRTT:         extRTT,
			DNSTarget:           e.opts.Config.Probes.DNSTarget,
			DNSRTT:              dnsMetric,
			DefaultRouteChanged: routeChanged,
			PublicIP:            pubIPMetric,
			IperfThroughputMbps: network.MissingFloat("Mbps", "iperf3", network.StatusUnavailable, "explicit on-demand probe", now),
		},
		Delayed:      delayed,
		MissedBefore: missed,
		IsDemo:       e.opts.IsDemo,
	}

	// Construct sanitized live-display sample AND strictly pseudonymized storage/export sample!
	liveSample := sample.Clone()
	privacy.SanitizeSampleStrings(&liveSample)
	liveSample.RawIdentifiers = true

	storedSample := sample.Clone()
	e.opts.Pseudonymizer.SanitizeSample(&storedSample)

	// Recording ring and SQLite ONLY receive storedSample (Privacy-Before-Storage).
	e.ring.Push(storedSample)
	e.mu.RLock()
	onSample := e.opts.OnSample
	e.mu.RUnlock()
	if onSample != nil {
		onSample(storedSample)
	}
	select {
	case e.samplesC <- storedSample:
	default:
		select {
		case <-e.samplesC:
		default:
		}
		select {
		case e.samplesC <- storedSample:
		default:
		}
	}

	update := SampleUpdate{Live: liveSample, Stored: storedSample}
	select {
	case e.liveC <- update:
	default:
		select {
		case <-e.liveC:
		default:
		}
		select {
		case e.liveC <- update:
		default:
		}
	}

	detected := e.opts.Detector.ProcessPair(storedSample, liveSample)
	for _, ev := range detected {
		e.emitEvent(ev)
	}
}

func resolveBSSIDVendor(wm network.WirelessMetrics, now time.Time) network.StringMetric {
	if !wm.Associated {
		return network.MissingString(oui.SourceName, network.StatusUnavailable, "not associated", now)
	}
	if wm.BSSID.Status == network.StatusPermissionDenied {
		return network.MissingString(oui.SourceName, network.StatusPermissionDenied, "BSSID restricted by OS permissions", now)
	}
	if !wm.BSSID.Status.IsAvailable() || wm.BSSID.Value == "" {
		return network.MissingString(oui.SourceName, wm.BSSID.Status, "BSSID unavailable", now)
	}
	res := oui.Lookup(wm.BSSID.Value)
	if res.Found {
		return network.OKString(res.Vendor, oui.SourceName, now)
	}
	if res.LocallyAdministered {
		return network.MissingString(oui.SourceName, network.StatusUnavailable, "locally administered MAC (virtual/mesh/randomized)", now)
	}
	if res.Multicast {
		return network.MissingString(oui.SourceName, network.StatusUnavailable, "multicast MAC", now)
	}
	return network.MissingString(oui.SourceName, network.StatusUnavailable, "OUI not found in local IEEE database", now)
}

func resolveRouterMetrics(
	gwTarget, gwMAC, gwMACSrc string,
	isVPN, upnpEnabled bool,
	upnpInfo probes.UPnPDeviceInfo,
	upnpSt network.MetricStatus,
	upnpRs string,
	now time.Time,
) (gwMACMetric, routerVendor, routerModel network.StringMetric) {
	if gwMACSrc == "" {
		gwMACSrc = "arp"
	}
	switch {
	case isVPN:
		gwMACMetric = network.MissingString("route", network.StatusUnsupported, "VPN tunnel (L3 interface)", now)
	case gwMAC != "":
		gwMACMetric = network.OKString(gwMAC, gwMACSrc, now)
	case gwTarget == "":
		gwMACMetric = network.MissingString("route", network.StatusUnavailable, "no gateway route", now)
	default:
		gwMACMetric = network.MissingString(gwMACSrc, network.StatusUnavailable, "gateway MAC absent from neighbor/ARP table", now)
	}

	// Router manufacturer: prefer explicit UPnP IGD manufacturer if verified, then IEEE OUI lookup on gateway MAC.
	if upnpEnabled && upnpSt == network.StatusOK && upnpInfo.Manufacturer != "" {
		routerVendor = network.OKString(upnpInfo.Manufacturer, probes.UPnPSource, now)
	} else if isVPN {
		routerVendor = network.MissingString(oui.SourceName, network.StatusUnsupported, "VPN tunnel (no L2 gateway MAC)", now)
	} else if gwMAC != "" {
		res := oui.Lookup(gwMAC)
		switch {
		case res.Found:
			routerVendor = network.OKString(res.Vendor, oui.SourceName, now)
		case res.LocallyAdministered:
			routerVendor = network.MissingString(oui.SourceName, network.StatusUnavailable, "locally administered MAC (randomized/virtual gateway)", now)
		default:
			routerVendor = network.MissingString(oui.SourceName, network.StatusUnavailable, "OUI not found in local IEEE database", now)
		}
	} else {
		routerVendor = network.MissingString(oui.SourceName, network.StatusUnavailable, "gateway MAC unavailable", now)
	}

	// Router model: strictly from UPnP IGD metadata; NEVER guessed from MAC address or OUI!
	if !upnpEnabled {
		routerModel = network.MissingString(probes.UPnPSource, network.StatusUnavailable, "UPnP discovery disabled (use --upnp)", now)
	} else if isVPN {
		routerModel = network.MissingString(probes.UPnPSource, network.StatusUnsupported, "VPN tunnel", now)
	} else if upnpSt == network.StatusOK && upnpInfo.ModelDisplay != "" {
		routerModel = network.OKString(upnpInfo.ModelDisplay, probes.UPnPSource, now)
	} else {
		if upnpRs == "" {
			upnpRs = "router did not expose UPnP IGD model"
		}
		routerModel = network.MissingString(probes.UPnPSource, upnpSt, upnpRs, now)
	}
	return gwMACMetric, routerVendor, routerModel
}

func (o EngineOptions) ThresholdsConfigOrDefault() config.ThresholdsConfig {
	if o.Config.Thresholds.HighLatencyExtMs <= 0 {
		return config.Default().Thresholds
	}
	return o.Config.Thresholds
}

func (e *Engine) emitEvent(ev network.Event) {
	liveMsg := privacy.SanitizeTerminal(ev.LiveMessage)
	ev.Message = privacy.SanitizeTerminal(e.opts.Pseudonymizer.RedactText(ev.Message))
	ev.Observation = privacy.SanitizeTerminal(e.opts.Pseudonymizer.RedactText(ev.Observation))
	ev.Explanation = privacy.SanitizeTerminal(e.opts.Pseudonymizer.RedactText(ev.Explanation))
	ev.MarkerLabel = privacy.SanitizeTerminal(ev.MarkerLabel)

	// Persist and archive ONLY storedEv with LiveMessage stripped (Privacy-Before-Storage).
	storedEv := ev
	storedEv.LiveMessage = ""

	e.evRing.Push(storedEv)
	e.mu.RLock()
	onEvent := e.opts.OnEvent
	e.mu.RUnlock()
	if onEvent != nil {
		onEvent(storedEv)
	}

	liveEv := storedEv
	liveEv.LiveMessage = liveMsg
	select {
	case e.eventsC <- liveEv:
	default:
		select {
		case <-e.eventsC:
		default:
		}
		select {
		case e.eventsC <- liveEv:
		default:
		}
	}
}

func classifyConnectivity(
	routeAvail bool,
	wm network.WirelessMetrics,
	gwRTT, extRTT, dnsRTT network.FloatMetric,
	extDisabled bool,
	th config.ThresholdsConfig,
) network.ConnectivityStatus {
	if !routeAvail && !wm.Associated && !gwRTT.Status.IsAvailable() && !extRTT.Status.IsAvailable() {
		return network.ConnOffline
	}
	gwOK := gwRTT.Status.IsAvailable()
	extOK := extRTT.Status.IsAvailable()
	gwFailed := gwRTT.Status.IsAttemptedFailure()
	extFailed := extRTT.Status.IsAttemptedFailure()

	if gwFailed && (extFailed || extDisabled) {
		return network.ConnOffline
	}
	if gwOK && extFailed {
		return network.ConnLocalOnly
	}
	if !extDisabled && extOK {
		if (th.HighLatencyExtMs > 0 && extRTT.Value >= th.HighLatencyExtMs) ||
			(gwOK && th.HighLatencyGWMs > 0 && gwRTT.Value >= th.HighLatencyGWMs) ||
			dnsRTT.Status.IsAttemptedFailure() {
			return network.ConnDegraded
		}
		return network.ConnOnline
	}
	if gwOK {
		return network.ConnOnline
	}
	if wm.Associated || routeAvail {
		return network.ConnUnknown
	}
	return network.ConnOffline
}

func maxInt64Val(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
