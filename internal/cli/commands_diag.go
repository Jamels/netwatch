package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Jamels/netwatch/internal/config"
	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/oui"
	"github.com/Jamels/netwatch/internal/platform"
	"github.com/Jamels/netwatch/internal/platform/detect"
	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/probes"
	"github.com/Jamels/netwatch/internal/version"
)

func newInterfacesCmd(opts *globalOpts) *cobra.Command {
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "interfaces",
		Short: "List network interfaces and default route",
		RunE: func(cmd *cobra.Command, args []string) error {
			rt, err := loadRuntime(cmd, opts)
			if err != nil {
				return err
			}
			prov := detect.NewProvider()
			ctx, cancel := context.WithTimeout(cmd.Context(), 3*time.Second)
			defer cancel()

			ifaces, err := prov.ListInterfaces(ctx)
			if err != nil {
				return err
			}

			pseudo := privacy.NewPseudonymizer(rt.cfg.General.RawIdentifiers)
			redacted := make([]platform.InterfaceInfo, 0, len(ifaces))
			for _, info := range ifaces {
				cp := info
				if cp.MAC != "" {
					cp.MAC = pseudo.MAC(cp.MAC)
				}
				if len(cp.Addresses) > 0 {
					addrs := make([]string, len(cp.Addresses))
					for i, a := range cp.Addresses {
						addrs[i] = redactCIDR(a, pseudo)
					}
					cp.Addresses = addrs
				}
				redacted = append(redacted, cp)
			}

			if jsonOut {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(redacted)
			}

			fmt.Fprintf(os.Stdout, "%-14s %-9s %-8s %-6s %-18s %s\n",
				"NAME", "TYPE", "STATE", "ROUTE", "MAC", "ADDRESSES")
			for _, info := range redacted {
				rtFlag := "-"
				if info.DefaultRoute {
					rtFlag = "default"
				}
				mac := info.MAC
				if mac == "" {
					mac = "-"
				}
				addrs := "-"
				if len(info.Addresses) > 0 {
					addrs = strings.Join(info.Addresses, ", ")
				}
				fmt.Fprintf(os.Stdout, "%-14s %-9s %-8s %-6s %-18s %s\n",
					privacy.SanitizeTerminal(info.Name), info.Type, info.OperState, rtFlag, mac, addrs)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit machine-readable JSON")
	return cmd
}

type doctorReport struct {
	Build              version.BuildInfo        `json:"build"`
	ConfigPath         string                   `json:"config_path"`
	ConfigValid        bool                     `json:"config_valid"`
	DBPath             string                   `json:"db_path"`
	DBWritable         bool                     `json:"db_writable"`
	LivePrivacy        bool                     `json:"live_privacy"`
	RawIdentifiers     bool                     `json:"raw_identifiers"`
	UPnPEnabled        bool                     `json:"upnp_enabled"`
	OUIDatabaseEntries int                      `json:"oui_database_entries"`
	GatewayVendor      string                   `json:"gateway_vendor,omitempty"`
	DefaultRoute       platform.RouteInfo       `json:"default_route"`
	Interfaces         []platform.InterfaceInfo `json:"interfaces"`
	Capabilities       network.CapabilityReport `json:"capabilities"`
	ICMPProbe          probes.ProbeCapability   `json:"icmp_probe"`
	DNSCheck           network.FloatMetric      `json:"dns_check"`
	Iperf3Available    bool                     `json:"iperf3_available"`
}

func newDoctorCmd(opts *globalOpts) *cobra.Command {
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check system permissions, routes, and probe support",
		RunE: func(cmd *cobra.Command, args []string) error {
			rt, err := loadRuntime(cmd, opts)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 4*time.Second)
			defer cancel()

			rep := buildDoctorReport(ctx, rt)
			if jsonOut {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(rep)
			}
			fmt.Fprint(os.Stdout, formatDoctorReportText(rep))
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit machine-readable JSON diagnostics")
	return cmd
}

func buildDoctorReport(ctx context.Context, rt *runtimeCtx) doctorReport {
	prov := detect.NewProvider()
	pseudo := privacy.NewPseudonymizer(rt.cfg.General.RawIdentifiers)

	route, _ := prov.DefaultRoute(ctx)
	rawGWMAC := route.GatewayMAC
	gwVendor := ""
	if rawGWMAC != "" {
		res := oui.Lookup(rawGWMAC)
		switch {
		case res.Found:
			gwVendor = res.Vendor
		case res.LocallyAdministered:
			gwVendor = "Unknown (locally administered MAC)"
		default:
			gwVendor = "Unknown"
		}
	}
	if route.Gateway != "" {
		route.Gateway = pseudo.GatewayIP(route.Gateway)
	}
	if route.GatewayMAC != "" {
		route.GatewayMAC = pseudo.MAC(route.GatewayMAC)
	}

	rawIfaces, _ := prov.ListInterfaces(ctx)
	ifaces := make([]platform.InterfaceInfo, 0, len(rawIfaces))
	for _, info := range rawIfaces {
		cp := info
		if cp.MAC != "" {
			cp.MAC = pseudo.MAC(cp.MAC)
		}
		for i, a := range cp.Addresses {
			cp.Addresses[i] = redactCIDR(a, pseudo)
		}
		ifaces = append(ifaces, cp)
	}

	caps := prov.Capabilities(ctx, route.Interface)
	caps.Hostname = pseudo.Hostname(caps.Hostname)
	for i := range caps.Items {
		caps.Items[i].Description = pseudo.RedactText(caps.Items[i].Description)
	}

	prober := probes.NewLatencyProber(rt.cfg.Probes.ProbeMode, rt.cfg.Sampling.Interval.Duration, rt.cfg.Probes.TCPFallbackPort)
	defer prober.Close()
	pcap := prober.Capability()
	caps.ICMPBackend = pcap.Source
	caps.Iperf3Available = probes.Iperf3Available()

	var dnsRes network.FloatMetric
	if rt.cfg.Probes.DisableDNSProbe {
		dnsRes = network.MissingFloat("ms", "dns-lookup", network.StatusUnavailable, "disabled in configuration", time.Now())
	} else {
		dnsRes = probes.NewDNSProber().Probe(ctx, rt.cfg.Probes.DNSTarget, 1500*time.Millisecond)
	}

	cfgPath := rt.opts.configPath
	if cfgPath == "" {
		cfgPath, _ = config.DefaultConfigPath()
	}
	dbPath := rt.opts.dbPath
	if dbPath == "" {
		dbPath, _ = config.DefaultDBPath()
	}

	dbWritable := checkDirWritable(filepath.Dir(dbPath))

	return doctorReport{
		Build:              version.Info(),
		ConfigPath:         cfgPath,
		ConfigValid:        rt.cfg.Validate() == nil,
		DBPath:             dbPath,
		DBWritable:         dbWritable,
		LivePrivacy:        rt.cfg.General.LivePrivacy,
		RawIdentifiers:     rt.cfg.General.RawIdentifiers,
		UPnPEnabled:        rt.cfg.Probes.UPnPDiscoveryEnabled,
		OUIDatabaseEntries: oui.Count(),
		GatewayVendor:      gwVendor,
		DefaultRoute:       route,
		Interfaces:         ifaces,
		Capabilities:       caps,
		ICMPProbe:          pcap,
		DNSCheck:           dnsRes,
		Iperf3Available:    caps.Iperf3Available,
	}
}

func formatDoctorReportText(rep doctorReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "NetWatch System Check — %s\n\n", rep.Build.String())

	cfgState := "valid"
	if !rep.ConfigValid {
		cfgState = "invalid"
	}
	dbState := "writable"
	if !rep.DBWritable {
		dbState = "read-only"
	}
	privacyState := "Off (live identifiers shown)"
	if rep.LivePrivacy {
		privacyState = "On (screen-sharing redaction)"
	}
	rawState := "Off (identifiers hashed before storage)"
	if rep.RawIdentifiers {
		rawState = "On (raw identifiers stored)"
	}

	fmt.Fprintln(&b, "Environment:")
	fmt.Fprintf(&b, "  Config:         %s (%s)\n", rep.ConfigPath, cfgState)
	fmt.Fprintf(&b, "  Database:       %s (%s)\n", rep.DBPath, dbState)
	fmt.Fprintf(&b, "  Privacy mode:   %s\n", privacyState)
	fmt.Fprintf(&b, "  Raw storage:    %s\n", rawState)
	fmt.Fprintf(&b, "  Vendor DB:      %d offline IEEE OUI entries\n\n", rep.OUIDatabaseEntries)

	fmt.Fprintln(&b, "Network & Probes:")
	if rep.DefaultRoute.Available {
		fmt.Fprintf(&b, "  Default route:  %s via %s (%s)\n",
			rep.DefaultRoute.Interface, rep.DefaultRoute.Gateway, rep.DefaultRoute.Source)
		if rep.DefaultRoute.GatewayMAC != "" || rep.GatewayVendor != "" {
			gwMAC := rep.DefaultRoute.GatewayMAC
			if gwMAC == "" {
				gwMAC = "unavailable"
			}
			gwV := rep.GatewayVendor
			if gwV == "" {
				gwV = "Unknown"
			}
			fmt.Fprintf(&b, "  Gateway MAC:    %s (%s)\n", gwMAC, gwV)
		}
	} else {
		fmt.Fprintf(&b, "  Default route:  unavailable (%s)\n", rep.DefaultRoute.Reason)
	}
	fmt.Fprintf(&b, "  Wi-Fi backend:  %s\n", rep.Capabilities.WirelessBackend)
	icmpState := "Supported"
	if !rep.ICMPProbe.Supported {
		icmpState = "Unsupported"
	}
	fmt.Fprintf(&b, "  Latency probe:  %s (%s: %s)\n", icmpState, rep.ICMPProbe.Source, rep.ICMPProbe.Reason)
	if rep.DNSCheck.Status.IsAvailable() {
		fmt.Fprintf(&b, "  DNS lookup:     OK (%.1f ms)\n", rep.DNSCheck.Value)
	} else {
		fmt.Fprintf(&b, "  DNS lookup:     %s (%s)\n", formatDoctorStatus(string(rep.DNSCheck.Status)), rep.DNSCheck.Reason)
	}
	upnpState := "Off (opt-in read-only)"
	if rep.UPnPEnabled {
		upnpState = "On (read-only discovery)"
	}
	iperfState := "not installed (optional)"
	if rep.Iperf3Available {
		iperfState = "available"
	}
	fmt.Fprintf(&b, "  UPnP discovery: %s\n", upnpState)
	fmt.Fprintf(&b, "  Throughput:     iperf3 %s\n\n", iperfState)

	fmt.Fprintln(&b, "Capabilities:")
	for _, item := range rep.Capabilities.Items {
		fmt.Fprintf(&b, "  [%-11s] %-38s %s\n", formatDoctorStatus(string(item.Status)), item.Name, item.Description)
		if item.Remediation != "" {
			fmt.Fprintf(&b, "                Fix: %s\n", item.Remediation)
		}
	}
	if len(rep.Capabilities.Warnings) > 0 {
		fmt.Fprintln(&b, "\nNotes:")
		for _, w := range rep.Capabilities.Warnings {
			fmt.Fprintf(&b, "  * %s\n", w)
		}
	}
	return b.String()
}

func formatDoctorStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "available", "ok":
		return "OK"
	case "unsupported":
		return "UNSUPPORTED"
	case "permission_denied":
		return "DENIED"
	case "unavailable":
		return "UNAVAILABLE"
	case "limited", "degraded":
		return "LIMITED"
	case "disabled":
		return "DISABLED"
	default:
		if raw == "" {
			return "UNKNOWN"
		}
		return strings.ToUpper(strings.ReplaceAll(raw, "_", " "))
	}
}

func newVersionCmd() *cobra.Command {
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "version",
		Short: "Show NetWatch version and build details",
		RunE: func(cmd *cobra.Command, args []string) error {
			info := version.Info()
			if jsonOut {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(info)
			}
			fmt.Fprintln(os.Stdout, info.String())
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON version metadata")
	return cmd
}

func newCompletionCmd(root *cobra.Command) *cobra.Command {
	cmd := &cobra.Command{
		Use:       "completion [bash|zsh|fish]",
		Short:     "Generate shell completions (bash, zsh, fish)",
		Args:      cobra.ExactArgs(1),
		ValidArgs: []string{"bash", "zsh", "fish"},
		RunE: func(cmd *cobra.Command, args []string) error {
			switch strings.ToLower(args[0]) {
			case "bash":
				return root.GenBashCompletionV2(os.Stdout, true)
			case "zsh":
				return root.GenZshCompletion(os.Stdout)
			case "fish":
				return root.GenFishCompletion(os.Stdout, true)
			default:
				return withCode(ExitUsage, fmt.Errorf("unsupported shell %q (valid: bash, zsh, fish)", args[0]))
			}
		},
	}
	return cmd
}

func redactCIDR(cidr string, pseudo *privacy.Pseudonymizer) string {
	if pseudo.Raw() {
		return cidr
	}
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return pseudo.RedactText(cidr)
	}
	if ip.IsLoopback() {
		return cidr
	}
	prefixLen, _ := ipNet.Mask.Size()
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return fmt.Sprintf("%s/%d", pseudo.LocalIP(ip.String()), prefixLen)
	}
	return fmt.Sprintf("%s/%d", pseudo.PublicIP(ip.String()), prefixLen)
}

func checkDirWritable(dir string) bool {
	if dir == "" {
		return false
	}
	if _, err := os.Stat(dir); err == nil {
		tmp, err := os.CreateTemp(dir, ".nw-probe-*")
		if err != nil {
			return false
		}
		name := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(name)
		return true
	}
	// If dir does not exist yet, check nearest existing parent
	parent := filepath.Dir(dir)
	if parent == dir {
		return false
	}
	return checkDirWritable(parent)
}
