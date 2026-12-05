package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/report"
	"github.com/Jamels/netwatch/internal/statistics"
)

func newSessionsCmd(opts *globalOpts) *cobra.Command {
	var (
		limit          int
		pruneOlderThan string
		applyRetention bool
		jsonOut        bool
	)
	cmd := &cobra.Command{
		Use:   "sessions",
		Short: "List or prune recorded sessions in SQLite",
		RunE: func(cmd *cobra.Command, args []string) error {
			rt, err := loadRuntime(cmd, opts)
			if err != nil {
				return err
			}
			store, err := openStore(opts)
			if err != nil {
				return err
			}
			defer store.Close()

			if pruneOlderThan != "" || applyRetention {
				days := rt.cfg.General.RetentionDays
				if pruneOlderThan != "" {
					days, err = parseRetentionDays(pruneOlderThan)
					if err != nil {
						return withCode(ExitUsage, err)
					}
				}
				if days > 0 {
					cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
					deleted, err := store.PruneOlderThan(cutoff)
					if err != nil {
						return err
					}
					if !jsonOut {
						fmt.Fprintf(os.Stderr, "Pruned %d session(s) older than %d day(s).\n", deleted, days)
					}
				}
			}

			sessions, err := store.ListSessions(limit)
			if err != nil {
				return err
			}
			if jsonOut {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(sessions)
			}
			if len(sessions) == 0 {
				fmt.Fprintln(os.Stdout, "No recorded sessions found.")
				return nil
			}
			fmt.Fprintf(os.Stdout, "%-24s %-20s %-9s %-11s %-7s %-8s %s\n",
				"ID", "NAME", "MODE", "STATUS", "SAMPLES", "DURATION", "STARTED")
			for _, s := range sessions {
				name := privacy.SanitizeTerminal(s.Name)
				if s.IsDemo {
					name += " [demo]"
				}
				if len(name) > 20 {
					name = name[:17] + "..."
				}
				fmt.Fprintf(os.Stdout, "%-24s %-20s %-9s %-11s %-7d %-8s %s\n",
					s.ID, name, s.Mode, s.Status, s.SampleCount,
					fmt.Sprintf("%.1fs", float64(s.DurationMs)/1000.0),
					s.StartedAt.Local().Format("2006-01-02 15:04"))
			}
			return nil
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 50, "Maximum number of sessions to show")
	cmd.Flags().StringVar(&pruneOlderThan, "prune-older-than", "", "Delete finished sessions older than N days (e.g. 90d)")
	cmd.Flags().BoolVar(&applyRetention, "prune", false, "Prune finished sessions older than configured general.retention_days")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON array")
	return cmd
}

func parseRetentionDays(s string) (int, error) {
	trimmed := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), "d")
	days, err := strconv.Atoi(trimmed)
	if err != nil || days <= 0 {
		return 0, fmt.Errorf("invalid retention period %q (expected positive days like 90d)", s)
	}
	return days, nil
}

func newInspectCmd(opts *globalOpts) *cobra.Command {
	var (
		jsonOut      bool
		renameMarker string
		removeMarker int64
	)
	cmd := &cobra.Command{
		Use:   "inspect <session-id>",
		Short: "Inspect session statistics, markers, and events (supports 'latest' and 'previous')",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := openStore(opts)
			if err != nil {
				return err
			}
			defer store.Close()

			sess, err := store.ResolveSession(args[0])
			if err != nil {
				return err
			}

			if renameMarker != "" {
				parts := strings.SplitN(renameMarker, "=", 2)
				if len(parts) != 2 {
					return withCode(ExitUsage, errors.New("--rename-marker requires format <marker-id>=<new-label>"))
				}
				mid, err := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
				if err != nil {
					return withCode(ExitUsage, fmt.Errorf("invalid marker ID %q: %w", parts[0], err))
				}
				if err := store.RenameLocationMarker(sess.ID, mid, parts[1]); err != nil {
					return err
				}
			}
			if removeMarker > 0 {
				if err := store.RemoveLocationMarker(sess.ID, removeMarker); err != nil {
					return err
				}
			}

			data, err := store.GetSessionData(sess.ID)
			if err != nil {
				return err
			}
			sum := statistics.Summarize(data)

			if jsonOut {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{
					"session":      data.Session,
					"config":       data.Config,
					"capabilities": data.Capabilities,
					"markers":      data.Markers,
					"summary":      sum,
					"events":       data.Events,
				})
			}

			fmt.Fprintf(os.Stdout, "Session: %s (%s)\n", privacy.SanitizeTerminal(data.Session.Name), data.Session.ID)
			fmt.Fprintf(os.Stdout, "Mode: %s | Status: %s | Demo: %v | Raw IDs: %v\n",
				data.Session.Mode, data.Session.Status, data.Session.IsDemo, data.Session.RawIdentifiers)
			fmt.Fprintf(os.Stdout, "Platform: %s/%s | Interface: %s | Samples: %d | Duration: %.1fs\n",
				data.Session.OS, data.Session.Arch, data.Session.InterfaceName, sum.SampleCount, float64(sum.DurationMs)/1000.0)
			if len(sum.ObservedSSIDs) > 0 {
				fmt.Fprintf(os.Stdout, "Networks (SSID): %s\n", joinSanitizedTerminal(sum.ObservedSSIDs))
			}
			if len(sum.ObservedSecurity) > 0 {
				fmt.Fprintf(os.Stdout, "Wi-Fi Security:  %s\n", joinSanitizedTerminal(sum.ObservedSecurity))
			}
			if len(sum.ObservedAPVendors) > 0 {
				fmt.Fprintf(os.Stdout, "AP Makers:       %s\n", joinSanitizedTerminal(sum.ObservedAPVendors))
			}
			if len(sum.ObservedGateways) > 0 {
				fmt.Fprintf(os.Stdout, "Gateways:        %s\n", joinSanitizedTerminal(sum.ObservedGateways))
			}
			if len(sum.ObservedRouters) > 0 {
				fmt.Fprintf(os.Stdout, "Router Hardware: %s\n", joinSanitizedTerminal(sum.ObservedRouters))
			}
			if sum.RoamCount > 0 || sum.NetworkChangeCount > 0 || sum.GatewayChangeCount > 0 {
				fmt.Fprintf(os.Stdout, "Changes:         AP roams=%d | network=%d | gateway=%d\n",
					sum.RoamCount, sum.NetworkChangeCount, sum.GatewayChangeCount)
			}
			fmt.Fprintln(os.Stdout)

			if len(data.Markers) > 0 {
				fmt.Fprintln(os.Stdout, "Location Markers:")
				for _, m := range data.Markers {
					fmt.Fprintf(os.Stdout, "  #%d  %-20s (visit %d, start %.1fs)\n",
						m.ID, privacy.SanitizeTerminal(m.Label), m.VisitIndex, float64(m.ElapsedStartMs)/1000.0)
				}
				fmt.Fprintln(os.Stdout)
			}

			if len(sum.Observations) > 0 {
				fmt.Fprintln(os.Stdout, "Observations:")
				for _, o := range sum.Observations {
					fmt.Fprintf(os.Stdout, "  - %s\n", privacy.SanitizeTerminal(o))
				}
				fmt.Fprintln(os.Stdout)
			}

			if len(data.Events) > 0 {
				fmt.Fprintln(os.Stdout, "Events:")
				for _, ev := range data.Events {
					fmt.Fprintf(os.Stdout, "  %02d:%02d [%-4s] %s\n",
						ev.ElapsedMs/60000, (ev.ElapsedMs/1000)%60, ev.Severity, privacy.SanitizeTerminal(ev.Message))
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit machine-readable JSON inspection output")
	cmd.Flags().StringVar(&renameMarker, "rename-marker", "", "Rename a location marker: <id>=<label>")
	cmd.Flags().Int64Var(&removeMarker, "remove-marker", 0, "Remove a location marker ID without altering samples")
	return cmd
}

func newCompareCmd(opts *globalOpts) *cobra.Command {
	var (
		format  string
		outPath string
		force   bool
	)
	cmd := &cobra.Command{
		Use:   "compare <session-a> <session-b>",
		Short: "Compare two recorded sessions (supports 'latest' and 'previous')",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := openStore(opts)
			if err != nil {
				return err
			}
			defer store.Close()

			a, err := store.GetSessionData(args[0])
			if err != nil {
				return err
			}
			b, err := store.GetSessionData(args[1])
			if err != nil {
				return err
			}
			comp := statistics.Compare(a, b)

			var payload string
			switch strings.ToLower(strings.TrimSpace(format)) {
			case "json":
				raw, err := json.MarshalIndent(comp, "", "  ")
				if err != nil {
					return err
				}
				payload = string(raw) + "\n"
			case "markdown", "md":
				payload = report.RenderComparisonMarkdown(comp)
			case "text", "":
				payload = report.RenderComparisonText(comp)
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
				fmt.Fprintf(os.Stderr, "Comparison written to %s\n", cleaned)
				return nil
			}
			_, err = os.Stdout.WriteString(payload)
			return err
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "Output format: text, markdown, json")
	cmd.Flags().StringVar(&outPath, "output", "", "Write comparison to file instead of stdout")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output file")
	return cmd
}

func newTrendsCmd(opts *globalOpts) *cobra.Command {
	var (
		limit   int
		format  string
		outPath string
		force   bool
	)
	cmd := &cobra.Command{
		Use:   "trends",
		Short: "Analyze multi-session historical trends and detect regressions against baseline",
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := openStore(opts)
			if err != nil {
				return err
			}
			defer store.Close()

			if limit <= 0 {
				limit = 10
			}
			sessions, err := store.ListSessions(limit)
			if err != nil {
				return err
			}
			dataList := make([]network.SessionData, 0, len(sessions))
			for _, s := range sessions {
				sd, err := store.GetSessionData(s.ID)
				if err == nil {
					dataList = append(dataList, sd)
				}
			}
			rep := statistics.AnalyzeTrends(dataList)

			var payload string
			switch strings.ToLower(strings.TrimSpace(format)) {
			case "json":
				raw, err := json.MarshalIndent(rep, "", "  ")
				if err != nil {
					return err
				}
				payload = string(raw) + "\n"
			case "markdown", "md":
				payload = report.RenderTrendsMarkdown(rep)
			case "text", "":
				payload = report.RenderTrendsText(rep)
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
				fmt.Fprintf(os.Stderr, "Trends report written to %s\n", cleaned)
				return nil
			}
			_, err = os.Stdout.WriteString(payload)
			return err
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 10, "Maximum number of recent sessions to analyze")
	cmd.Flags().StringVar(&format, "format", "text", "Output format: text, markdown, json")
	cmd.Flags().StringVar(&outPath, "output", "", "Write trends report to file instead of stdout")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output file")
	return cmd
}

func newExportCmd(opts *globalOpts) *cobra.Command {
	var (
		format  string
		outPath string
		force   bool
	)
	cmd := &cobra.Command{
		Use:   "export <session-id>",
		Short: "Export a recorded session as markdown, csv, json, or bundle",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := openStore(opts)
			if err != nil {
				return err
			}
			defer store.Close()

			data, err := store.GetSessionData(args[0])
			if err != nil {
				return err
			}
			written, err := report.Export(data, format, outPath, force)
			if err != nil {
				return err
			}
			fmt.Fprintf(os.Stdout, "%s\n", written)
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "markdown", "Export format: markdown, csv, json, bundle")
	cmd.Flags().StringVar(&outPath, "output", "", "Output file or directory path")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output path")
	return cmd
}

func newDeleteCmd(opts *globalOpts) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "delete <session-id>",
		Short: "Delete a recorded session from SQLite (requires confirmation or --yes)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := openStore(opts)
			if err != nil {
				return err
			}
			defer store.Close()

			sess, err := store.ResolveSession(args[0])
			if err != nil {
				return err
			}
			if !yes {
				if !isTTY(os.Stdin) {
					return withCode(ExitUsage, fmt.Errorf("refusing to delete session %s non-interactively without --yes", sess.ID))
				}
				fmt.Fprintf(os.Stderr, "Delete session %s (%s, %d samples)? [y/N]: ",
					sess.ID, privacy.SanitizeTerminal(sess.Name), sess.SampleCount)
				reader := bufio.NewReader(os.Stdin)
				line, _ := reader.ReadString('\n')
				ans := strings.ToLower(strings.TrimSpace(line))
				if ans != "y" && ans != "yes" {
					fmt.Fprintln(os.Stderr, "Cancelled.")
					return nil
				}
			}
			if _, err := store.DeleteSession(sess.ID); err != nil {
				return err
			}
			fmt.Fprintf(os.Stdout, "Deleted session %s (%s)\n", sess.ID, privacy.SanitizeTerminal(sess.Name))
			return nil
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func joinSanitizedTerminal(items []string) string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, privacy.SanitizeTerminal(it))
	}
	return strings.Join(out, ", ")
}
