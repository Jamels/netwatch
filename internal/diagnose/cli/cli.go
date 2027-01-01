package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"charm.land/bubbletea/v2"
	"github.com/Jamels/netwatch/internal/diagnose/diagnostics"
	"github.com/Jamels/netwatch/internal/diagnose/reports"
	"github.com/Jamels/netwatch/internal/diagnose/storage"
	"github.com/Jamels/netwatch/internal/diagnose/tui"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var Version = "0.1.0"

type exitError int

func (e exitError) Error() string { return "diagnostic did not establish a successful outcome" }

func Execute(ctx context.Context) int {
	cmd := root()
	err := cmd.ExecuteContext(ctx)
	var status exitError
	switch {
	case err == nil || errors.Is(err, tea.ErrInterrupted):
		return 0
	case errors.As(err, &status):
		return int(status)
	default:
		fmt.Fprintln(os.Stderr, "tracr:", diagnostics.Clean(err.Error(), 512))
		return 1
	}
}

func openStore() (*storage.Store, storage.Settings, error) {
	dir, err := storage.Directory()
	if err != nil {
		return nil, storage.Settings{}, errors.New("could not determine a local storage directory")
	}
	s, err := storage.Open(dir)
	if err != nil {
		return nil, storage.Settings{}, errors.New("could not open local recordings")
	}
	cfg, err := s.Settings()
	if err == nil {
		err = s.Prune(cfg.Retention)
	}
	if err != nil {
		_ = s.Close()
		return nil, storage.Settings{}, errors.New("could not initialize local settings or retention")
	}
	return s, cfg, nil
}

// NewCommand embeds the diagnostics command tree in the NetWatch application.
func NewCommand() *cobra.Command {
	cmd := root()
	cmd.Use = "diagnose"
	cmd.Short = "Endpoint diagnostics, protocol surveys and diagnostic history"
	cmd.Long = "NetWatch Diagnose uses the TRACR engine for evidence-backed endpoint diagnostics. Diagnostic sessions are stored separately from monitoring sessions."
	cmd.Example = "  netwatch diagnose trace https://example.com/health\n  netwatch diagnose profile run ./profile.json\n  netwatch diagnose demo"
	cmd.PersistentPreRunE = func(c *cobra.Command, _ []string) error {
		for _, name := range []string{"db", "config", "raw-identifiers", "privacy", "upnp"} {
			if f := c.Flags().Lookup(name); f != nil && f.Changed {
				return fmt.Errorf("--%s is not supported in Diagnose mode; diagnostic history and privacy controls are separate", name)
			}
		}
		return nil
	}
	// The original nested command remains available as an alias.
	for _, sub := range cmd.Commands() {
		if sub.Name() == "diagnose" {
			sub.Use = strings.Replace(sub.Use, "diagnose", "network", 1)
			sub.Aliases = append(sub.Aliases, "diagnose")
		}
	}
	return cmd
}

// ExitCode preserves the diagnostic engine's success, unsuccessful and interruption status.
func ExitCode(err error) (int, bool) {
	var e exitError
	if errors.As(err, &e) {
		return int(e), true
	}
	return 0, false
}

func root() *cobra.Command {
	opts := tui.Options{}
	start := func(cmd *cobra.Command, demo bool) error {
		if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
			return errors.New("interactive mode requires a terminal; use --help for direct commands")
		}
		switch opts.Theme {
		case "", "grid", "light", "mono", "auto":
		default:
			return errors.New("theme must be grid, light, mono or auto")
		}
		opts.Demo = demo
		if demo {
			return tui.Run(nil, storage.Defaults(), opts)
		}
		s, cfg, err := openStore()
		if err != nil {
			return err
		}
		defer s.Close()
		return tui.Run(s, cfg, opts)
	}
	cmd := &cobra.Command{
		Use:   "tracr",
		Short: "Terminal network diagnostics",
		Long: "TRACR runs guided, evidence-backed network diagnostics in your terminal.\n" +
			"Run 'tracr' with no arguments for the interactive interface, or 'tracr demo' to try offline sample data.",
		Example:      "  tracr\n  tracr demo\n  tracr trace https://example.com/health\n  tracr survey --profile ./testdata/network-policy.survey.json",
		Version:      Version,
		SilenceUsage: true, SilenceErrors: true, Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error { return start(c, false) },
	}
	cmd.AddGroup(
		&cobra.Group{ID: "diagnostics", Title: "Diagnostic Commands:"},
		&cobra.Group{ID: "reports", Title: "Reports & Recordings:"},
		&cobra.Group{ID: "setup", Title: "Interactive & Environment:"},
	)
	cmd.PersistentFlags().StringVar(&opts.Theme, "theme", "", "terminal theme: grid, light, mono or auto")
	cmd.PersistentFlags().BoolVar(&opts.NoColor, "no-color", false, "disable terminal colors")
	cmd.PersistentFlags().BoolVar(&opts.ASCII, "ascii", false, "use ASCII interface glyphs")

	demoCmd := &cobra.Command{Use: "demo", GroupID: "setup", Short: "Open the interactive interface with offline sample data", Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error { return start(c, true) }}
	versionCmd := &cobra.Command{Use: "version", GroupID: "setup", Short: "Print the TRACR version", Args: cobra.NoArgs,
		Run: func(c *cobra.Command, _ []string) { fmt.Fprintln(c.OutOrStdout(), Version) }}
	doctorCmd := &cobra.Command{Use: "doctor", GroupID: "setup", Short: "Show local capabilities and storage path without network access", Args: cobra.NoArgs,
		Run: func(c *cobra.Command, _ []string) {
			dir, err := storage.Directory()
			if err != nil {
				dir = "unavailable"
			}
			fmt.Fprintf(c.OutOrStdout(), "TRACR %s (%s/%s)\nCapabilities: System DNS resolver, TCP, verified TLS, HTTP HEAD, HTTP/3 QUIC, WebSocket Upgrade, SQLite\nProxies:      HTTP(S) environment proxies supported; native system/PAC proxy routing unsupported\nStorage:      %s\n", Version, runtime.GOOS, runtime.GOARCH, dir)
		}}
	cmd.AddCommand(demoCmd, versionCmd, doctorCmd)

	surveyCmd := survey()
	surveyCmd.GroupID = "diagnostics"
	traceCmd := probe("trace", "Trace connection", "Trace DNS, TCP, TLS and HTTP for a target", false)
	traceCmd.GroupID = "diagnostics"
	diagnoseCmd := probe("diagnose", "Diagnose network", "Inspect local network settings and trace a target", true)
	diagnoseCmd.GroupID = "diagnostics"
	certCmd := probe("cert", "Inspect certificates", "Inspect TLS certificate chain and trust for an HTTPS target", false)
	certCmd.GroupID = "diagnostics"
	profiles := &cobra.Command{Use: "profile", GroupID: "diagnostics", Short: "Run an application endpoint profile"}
	profiles.AddCommand(&cobra.Command{Use: "run <profile.json>", Short: "Test every endpoint in a v1 application profile", Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			p, err := diagnostics.LoadProfile(args[0])
			if err != nil {
				return err
			}
			return measure(c, p)
		}})
	sessionsCmd := sessions()
	sessionsCmd.GroupID = "reports"
	cmd.AddCommand(surveyCmd, traceCmd, diagnoseCmd, certCmd, profiles, sessionsCmd)

	var format, path string
	export := &cobra.Command{Use: "export <id>", GroupID: "reports", Short: "Export a saved report as redacted Markdown or JSON", Args: cobra.ExactArgs(1), RunE: func(c *cobra.Command, a []string) error {
		s, _, err := openStore()
		if err != nil {
			return err
		}
		defer s.Close()
		r, err := s.Get(a[0])
		if err != nil {
			return errors.New("recording not found")
		}
		return output(c.OutOrStdout(), path, func(w io.Writer) error { return reports.Write(w, r, format, false) })
	}}
	export.Flags().StringVar(&format, "format", "markdown", "markdown or json")
	export.Flags().StringVar(&path, "output", "", "write to a new file instead of stdout")
	cmd.AddCommand(export)

	var cmpFormat, cmpPath string
	cmp := &cobra.Command{Use: "compare <baseline-id> <comparison-id>", GroupID: "reports", Short: "Compare two compatible saved reports", Args: cobra.ExactArgs(2), RunE: func(c *cobra.Command, a []string) error {
		s, _, err := openStore()
		if err != nil {
			return err
		}
		defer s.Close()
		one, e1 := s.Get(a[0])
		two, e2 := s.Get(a[1])
		if e1 != nil || e2 != nil {
			return errors.New("one or more recordings not found")
		}
		return output(c.OutOrStdout(), cmpPath, func(w io.Writer) error { return reports.WriteComparison(w, reports.Compare(one, two), cmpFormat) })
	}}
	cmp.Flags().StringVar(&cmpFormat, "format", "markdown", "markdown or json")
	cmp.Flags().StringVar(&cmpPath, "output", "", "write to a new file instead of stdout")
	cmd.AddCommand(cmp)
	return cmd
}

func probe(name, mode, short string, local bool) *cobra.Command {
	return &cobra.Command{Use: name + " <host-or-URL>", Short: short, Args: cobra.ExactArgs(1), RunE: func(c *cobra.Command, a []string) error {
		t, err := diagnostics.ParseTarget(a[0])
		if err != nil {
			return err
		}
		if name == "cert" && t.URL.Scheme != "https" {
			return errors.New("certificate inspection requires HTTPS")
		}
		return measure(c, diagnostics.Plan{Mode: mode, Targets: []diagnostics.Target{t}, Local: local})
	}}
}

func survey() *cobra.Command {
	var profile string
	cmd := &cobra.Command{Use: "survey", Short: "Run a network survey across protocol and policy checks", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		if profile != "" {
			p, err := diagnostics.LoadSurveyProfile(profile)
			if err != nil {
				return err
			}
			return measure(c, p)
		}
		return measure(c, diagnostics.Plan{Mode: diagnostics.SurveyMode})
	}}
	cmd.Flags().StringVar(&profile, "profile", "", "local survey profile (default: built-in survey)")
	return cmd
}

func measure(c *cobra.Command, p diagnostics.Plan) error {
	s, cfg, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()
	if p.Mode == diagnostics.SurveyMode {
		if len(p.Survey) == 0 {
			p, err = diagnostics.DefaultSurvey(cfg.Target, cfg.Timeout)
			if err != nil {
				return err
			}
		}
		fmt.Fprintf(c.ErrOrStderr(), "%s: %s (%d s per test)\n", p.Mode, p.Profile, int(p.Timeout.Seconds()))
		for _, check := range p.Survey {
			fmt.Fprintf(c.ErrOrStderr(), "%02d / %s — %s\n", check.Endpoint, check.Test, p.SurveyScope(check))
		}
	}
	if p.Timeout == 0 {
		p.Timeout = time.Duration(cfg.Timeout) * time.Second
	}
	record := diagnostics.NewSession(storage.ID(), p, s.Secret)
	if err := s.Save(record, cfg.Raw); err != nil {
		return errors.New("could not start local recording")
	}
	var saveErr error
	record = (diagnostics.Engine{}).Run(c.Context(), p, record, func(diagnostics.Event) {}, func(snap diagnostics.Session) {
		if err := s.Save(snap, cfg.Raw); err != nil {
			saveErr = err
		}
	})
	if err := reports.Write(c.OutOrStdout(), record, "json", false); err != nil {
		return err
	}
	if saveErr != nil {
		return errors.New("could not persist all recording stages")
	}
	if record.Partial {
		return exitError(130)
	}
	for _, p := range record.Probes {
		if p.Outcome != "" && p.Outcome != diagnostics.Available {
			return exitError(2)
		}
		if p.Status == diagnostics.Fail || p.Status == diagnostics.Denied || p.Status == diagnostics.Timeout || p.Status == diagnostics.Inconclusive || p.Status == diagnostics.Unavailable && p.Stage == "Route" {
			return exitError(2)
		}
	}
	return nil
}

func sessions() *cobra.Command {
	cmd := &cobra.Command{Use: "sessions", Short: "Read local recordings"}
	cmd.AddCommand(&cobra.Command{Use: "list", Short: "List recent local recordings", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		s, _, err := openStore()
		if err != nil {
			return err
		}
		defer s.Close()
		rows, err := s.List()
		if err != nil {
			return errors.New("could not list recordings")
		}
		return json.NewEncoder(c.OutOrStdout()).Encode(rows)
	}})
	cmd.AddCommand(&cobra.Command{Use: "inspect <id>", Short: "Print a redacted JSON session", Args: cobra.ExactArgs(1), RunE: func(c *cobra.Command, a []string) error {
		s, _, err := openStore()
		if err != nil {
			return err
		}
		defer s.Close()
		r, err := s.Get(a[0])
		if err != nil {
			return errors.New("recording not found")
		}
		return reports.Write(c.OutOrStdout(), r, "json", false)
	}})
	return cmd
}

func output(w io.Writer, path string, write func(io.Writer) error) error {
	if path == "" {
		return write(w)
	}
	if err := storage.WriteNew(path, write); err != nil {
		if errors.Is(err, os.ErrExist) {
			return errors.New("output already exists; nothing was overwritten")
		}
		return errors.New("could not write the report; check format and destination")
	}
	return nil
}
