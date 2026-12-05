package cli

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/spf13/cobra"

	"github.com/Jamels/netwatch/internal/privacy"
)

func newAliasCmd(opts *globalOpts) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "alias",
		Short: "Manage manual friendly names for access points and routers",
		Long: "Assign, inspect, or remove friendly names for access point BSSIDs and router/gateway MACs or IPs.\n" +
			"Aliases are stored locally in your NetWatch configuration file (0600) and are hidden in privacy-redacted exports by default.",
	}
	cmd.AddCommand(
		newAliasListCmd(opts),
		newAliasSetAPCmd(opts),
		newAliasSetRouterCmd(opts),
		newAliasRemoveCmd(opts),
	)
	return cmd
}

func newAliasListCmd(opts *globalOpts) *cobra.Command {
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List configured access point and router aliases",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, _, err := loadOrInitConfigForWrite(opts.configPath)
			if err != nil {
				return withCode(ExitUsage, err)
			}
			out := cmd.OutOrStdout()
			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{
					"access_points": cfg.Aliases.AccessPoints,
					"routers":       cfg.Aliases.Routers,
				})
			}

			apKeys := make([]string, 0, len(cfg.Aliases.AccessPoints))
			for k := range cfg.Aliases.AccessPoints {
				apKeys = append(apKeys, k)
			}
			sort.Strings(apKeys)

			rtKeys := make([]string, 0, len(cfg.Aliases.Routers))
			for k := range cfg.Aliases.Routers {
				rtKeys = append(rtKeys, k)
			}
			sort.Strings(rtKeys)

			if len(apKeys) == 0 && len(rtKeys) == 0 {
				fmt.Fprintln(out, "No access point or router aliases configured.")
				return nil
			}
			fmt.Fprintf(out, "%-8s %-20s %s\n", "TYPE", "KEY", "ALIAS")
			for _, k := range apKeys {
				fmt.Fprintf(out, "%-8s %-20s %s\n", "ap",
					privacy.SanitizeTerminal(k),
					privacy.SanitizeTerminal(cfg.Aliases.AccessPoints[k]))
			}
			for _, k := range rtKeys {
				fmt.Fprintf(out, "%-8s %-20s %s\n", "router",
					privacy.SanitizeTerminal(k),
					privacy.SanitizeTerminal(cfg.Aliases.Routers[k]))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit aliases as JSON")
	return cmd
}

func newAliasSetAPCmd(opts *globalOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "set-ap <bssid> <name>",
		Short: "Assign a friendly name to an access point BSSID / MAC address",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, path, err := loadOrInitConfigForWrite(opts.configPath)
			if err != nil {
				return withCode(ExitUsage, err)
			}
			if err := cfg.SetAPAlias(args[0], args[1]); err != nil {
				return withCode(ExitUsage, err)
			}
			if err := cfg.Save(path); err != nil {
				return err
			}
			resolved, _ := cfg.Aliases.ResolveAPAlias(args[0])
			fmt.Fprintf(cmd.OutOrStdout(), "Saved AP alias: %s -> %s (%s)\n",
				privacy.SanitizeTerminal(args[0]), privacy.SanitizeTerminal(resolved), path)
			return nil
		},
	}
}

func newAliasSetRouterCmd(opts *globalOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "set-router <mac-or-ip> <name>",
		Short: "Assign a friendly name to a router / gateway MAC or IP address",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, path, err := loadOrInitConfigForWrite(opts.configPath)
			if err != nil {
				return withCode(ExitUsage, err)
			}
			if err := cfg.SetRouterAlias(args[0], args[1]); err != nil {
				return withCode(ExitUsage, err)
			}
			if err := cfg.Save(path); err != nil {
				return err
			}
			resolved, _ := cfg.Aliases.ResolveRouterAlias(args[0], args[0])
			fmt.Fprintf(cmd.OutOrStdout(), "Saved router alias: %s -> %s (%s)\n",
				privacy.SanitizeTerminal(args[0]), privacy.SanitizeTerminal(resolved), path)
			return nil
		},
	}
}

func newAliasRemoveCmd(opts *globalOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "remove <mac-or-ip>",
		Short: "Remove an existing AP or router alias",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, path, err := loadOrInitConfigForWrite(opts.configPath)
			if err != nil {
				return withCode(ExitUsage, err)
			}
			if !cfg.RemoveAlias(args[0]) {
				return withCode(ExitNotFound, fmt.Errorf("no alias matching %q", args[0]))
			}
			if err := cfg.Save(path); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Removed alias for %s (%s)\n",
				privacy.SanitizeTerminal(args[0]), path)
			return nil
		},
	}
}
