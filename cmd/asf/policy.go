package main

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/ionix-labs/agent-sign-firewall/pkg/config"
)

func newPolicyCmd(opts *globalOpts) *cobra.Command {
	polCmd := &cobra.Command{
		Use:   "policy",
		Short: "Validate and inspect fail-closed firewall policy YAML",
	}

	validateCmd := &cobra.Command{
		Use:   "validate",
		Short: "Strictly parse, resolve env: references, and validate policy invariants",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pol, err := config.LoadPolicy(opts.configPath)
			if err != nil {
				return err
			}
			if opts.jsonOut {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
					"valid":           true,
					"version":         pol.Version,
					"allowedChainIds": pol.AllowedChainIDs,
					"assets":          len(pol.Assets),
					"agents":          len(pol.Agents),
				})
			}
			fmt.Fprintf(cmd.OutOrStdout(),
				"Policy OK (%s): chains=%v assets=%d agents=%d strictAllowlist=%v requireTrace=%v\n",
				opts.configPath, pol.AllowedChainIDs, len(pol.Assets), len(pol.Agents),
				pol.StrictAllowlist, pol.Simulation.RequireTraceSimulation)
			return nil
		},
	}

	inspectCmd := &cobra.Command{
		Use:   "inspect",
		Short: "Print sanitized policy summary (redacting all tokens and secrets)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pol, err := config.LoadPolicy(opts.configPath)
			if err != nil {
				return err
			}
			sanitized := pol.SanitizedCopy()
			return json.NewEncoder(cmd.OutOrStdout()).Encode(sanitized)
		},
	}

	polCmd.AddCommand(validateCmd, inspectCmd)
	return polCmd
}
