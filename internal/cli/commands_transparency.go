package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Jamels/netwatch/internal/platform/detect"
	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/report"
	"github.com/Jamels/netwatch/internal/transparency"
)

func executeTransparencyAudit(ctx context.Context, rt *runtimeCtx, record bool) (live, stored transparency.AuditReport, diffs []string, err error) {
	prov := detect.NewProvider()
	rCtx, rCancel := context.WithTimeout(ctx, 2*time.Second)
	route, _ := prov.DefaultRoute(rCtx)
	netLabel := "Unknown"
	if route.Interface != "" {
		netLabel = "WIRED " + route.Interface
		if w, wErr := prov.WirelessInfo(rCtx, route.Interface); wErr == nil && w.Associated {
			if w.SSID.Status.IsAvailable() && w.SSID.Value != "" {
				netLabel = w.SSID.Value
			} else if w.SSID.Reason != "" {
				netLabel = "Wi-Fi (" + w.SSID.Reason + ")"
			} else {
				netLabel = "Wi-Fi"
			}
		}
	}
	rCancel()

	auditOpts := transparency.AuditorOptions{
		Timeout:              rt.cfg.Transparency.Timeout.Duration,
		ApprovedDNSDomains:   rt.cfg.Transparency.ApprovedDNSDomains,
		ApprovedTLSTargets:   rt.cfg.Transparency.ApprovedTLSTargets,
		ApprovedHTTPCheckURL: rt.cfg.Transparency.ApprovedHTTPCheckURL,
	}
	if len(rt.cfg.Transparency.ApprovedProtocols) > 0 {
		auditOpts.ApprovedProtocols = make([]transparency.ApprovedProtocolTarget, 0, len(rt.cfg.Transparency.ApprovedProtocols))
		for _, p := range rt.cfg.Transparency.ApprovedProtocols {
			auditOpts.ApprovedProtocols = append(auditOpts.ApprovedProtocols, transparency.ApprovedProtocolTarget{
				Name:   p.Name,
				Target: p.Target,
				Port:   p.Port,
			})
		}
	}
	if !rt.cfg.Transparency.SysProxyCheck {
		auditOpts.SysProxy = func(context.Context) string { return "" }
	}
	live = transparency.RunAudit(ctx, netLabel, route.Interface, route.Gateway, rt.cfg.General.RawIdentifiers, auditOpts)
	stored = live
	if !rt.cfg.General.RawIdentifiers {
		pseudo := privacy.NewPseudonymizer(false)
		// Deep copy slices before sanitizing stored copy
		stored.Findings = append([]transparency.Finding(nil), live.Findings...)
		stored.Proxy.ConfiguredEnvVars = append([]string(nil), live.Proxy.ConfiguredEnvVars...)
		transparency.SanitizeAuditReport(&stored, pseudo)
	}

	if st, sErr := openStore(rt.opts); sErr == nil {
		defer st.Close()
		if prev, pErr := st.ListPolicyAudits(1); pErr == nil && len(prev) > 0 {
			diffs = transparency.CompareAudits(prev[0], stored)
		}
		if record {
			_ = st.InsertPolicyAudit(stored)
		}
	}
	return live, stored, diffs, nil
}

func newAuditCmd(opts *globalOpts) *cobra.Command {
	var (
		format   string
		outPath  string
		force    bool
		noRecord bool
	)
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Run a bounded, non-invasive network transparency & restriction audit",
		Long: "Inspect DNS filtering/sinkholing, approved protocol reachability, TLS certificate chains (interception indicators),\n" +
			"local/transparent proxies, captive portal HTTP redirection, and operator visibility with explicit epistemic levels.",
		RunE: func(cmd *cobra.Command, args []string) error {
			rt, err := loadRuntime(cmd, opts)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 12*time.Second)
			defer cancel()

			_, stored, diffs, err := executeTransparencyAudit(ctx, rt, !noRecord)
			if err != nil {
				return err
			}

			var payload string
			switch strings.ToLower(strings.TrimSpace(format)) {
			case "json":
				raw, err := json.MarshalIndent(map[string]any{
					"audit":          stored,
					"policy_changes": diffs,
				}, "", "  ")
				if err != nil {
					return err
				}
				payload = string(raw) + "\n"
			case "markdown", "md":
				payload = report.RenderAuditMarkdown(stored)
			case "text", "":
				payload = report.RenderAuditText(stored)
				if len(diffs) > 0 {
					payload += "\nPolicy Changes Since Previous Audit:\n"
					for _, d := range diffs {
						payload += "  * " + privacy.SanitizeTerminal(d) + "\n"
					}
				}
			default:
				return withCode(ExitUsage, fmt.Errorf("unsupported format %q (valid: text, markdown, json)", format))
			}

			if outPath != "" {
				cleaned, err := privacy.ValidateOutputPath(outPath, force)
				if err != nil {
					return err
				}
				if err := os.WriteFile(cleaned, []byte(payload), privacy.OwnerFilePerm); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "Transparency audit written to %s\n", cleaned)
				return nil
			}
			_, err = os.Stdout.WriteString(payload)
			return err
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "Output format: text, markdown, json")
	cmd.Flags().StringVar(&outPath, "output", "", "Write audit report to file instead of stdout")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output file")
	cmd.Flags().BoolVar(&noRecord, "no-record", false, "Do not save this audit to SQLite policy history")
	return cmd
}

func newPoliciesCmd(opts *globalOpts) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policies",
		Short: "Inspect historical network policy audits and compare authorized networks",
	}
	cmd.AddCommand(
		newPoliciesListCmd(opts),
		newPoliciesDiffCmd(opts),
	)
	return cmd
}

func newPoliciesListCmd(opts *globalOpts) *cobra.Command {
	var (
		limit   int
		jsonOut bool
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List stored network policy audits",
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := openStore(opts)
			if err != nil {
				return err
			}
			defer store.Close()
			list, err := store.ListPolicyAudits(limit)
			if err != nil {
				return err
			}
			if jsonOut {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(list)
			}
			if len(list) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "No policy audits recorded yet. Run 'netwatch audit'.")
				return nil
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%-22s %-18s %-12s %-12s %s\n",
				"AUDIT ID", "NETWORK", "FINGERPRINT", "DNS", "CAPTIVE")
			for _, a := range list {
				fmt.Fprintf(cmd.OutOrStdout(), "%-22s %-18s %-12s %-12s %v\n",
					a.ID,
					privacy.SanitizeTerminal(a.NetworkLabel),
					a.PolicyFingerprint,
					a.DNS.FilteringStatus,
					a.CaptivePortal.Detected,
				)
			}
			return nil
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 25, "Maximum audits to list")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON output")
	return cmd
}

func newPoliciesDiffCmd(opts *globalOpts) *cobra.Command {
	var (
		format  string
		outPath string
		force   bool
	)
	cmd := &cobra.Command{
		Use:   "diff <audit-a> <audit-b>",
		Short: "Compare two stored network policy audits (supports 'latest' and 'previous')",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := openStore(opts)
			if err != nil {
				return err
			}
			defer store.Close()
			a, err := store.GetPolicyAudit(args[0])
			if err != nil {
				return err
			}
			b, err := store.GetPolicyAudit(args[1])
			if err != nil {
				return err
			}

			var payload string
			switch strings.ToLower(strings.TrimSpace(format)) {
			case "json":
				raw, err := json.MarshalIndent(map[string]any{
					"audit_a": a,
					"audit_b": b,
					"diffs":   transparency.CompareAudits(a, b),
				}, "", "  ")
				if err != nil {
					return err
				}
				payload = string(raw) + "\n"
			case "markdown", "md":
				payload = report.RenderPolicyComparisonMarkdown(a, b)
			case "text", "":
				payload = report.RenderPolicyComparisonText(a, b)
			default:
				return withCode(ExitUsage, fmt.Errorf("unsupported format %q (valid: text, markdown, json)", format))
			}

			if outPath != "" {
				cleaned, err := privacy.ValidateOutputPath(outPath, force)
				if err != nil {
					return err
				}
				if err := os.WriteFile(cleaned, []byte(payload), privacy.OwnerFilePerm); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "Policy comparison written to %s\n", cleaned)
				return nil
			}
			_, err = os.Stdout.WriteString(payload)
			return err
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "Output format: text, markdown, json")
	cmd.Flags().StringVar(&outPath, "output", "", "Write comparison to file")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output file")
	return cmd
}
