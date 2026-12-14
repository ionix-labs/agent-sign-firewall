package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"github.com/spf13/cobra"
	"github.com/ionix-labs/agent-sign-firewall/pkg/config"
	"github.com/ionix-labs/agent-sign-firewall/pkg/store"
)

func newAuditCmd(opts *globalOpts) *cobra.Command {
	audCmd := &cobra.Command{
		Use:   "audit",
		Short: "Inspect and cryptographically verify the HMAC-SHA256 audit log chain",
	}

	var limit int
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List most recent audit chain records from running daemon",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var res struct {
				Entries []store.AuditEntry `json:"entries"`
				Stats   map[string]int     `json:"stats"`
			}
			if err := opts.adminRequest(http.MethodGet, "/api/v1/audit?limit="+strconv.Itoa(limit), nil, &res); err != nil {
				return err
			}
			if opts.jsonOut {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(res)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Audit Summary: ALLOW=%d DENY=%d ESCALATE=%d SYSTEM=%d\n",
				res.Stats["ALLOW"], res.Stats["DENY"], res.Stats["ESCALATE"], res.Stats["SYSTEM"])
			for _, e := range res.Entries {
				macPref := e.EntryMAC
				if len(macPref) > 14 {
					macPref = macPref[:14]
				}
				fmt.Fprintf(cmd.OutOrStdout(), "#%-4d | %-8s | %-16s | %-26s | mac=%s.. | %s\n",
					e.Seq, e.Decision, e.AgentID, e.RuleCode, macPref, e.Summary)
			}
			return nil
		},
	}
	listCmd.Flags().IntVar(&limit, "limit", 30, "Number of recent entries to fetch")

	var offline bool
	verifyCmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify full HMAC-SHA256 audit chain integrity (via Admin API or --offline against stopped bbolt file)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if offline {
				pol, err := config.LoadPolicy(opts.configPath)
				if err != nil {
					return err
				}
				_, auditKey, err := loadSignerAndAuditKey(pol)
				if err != nil {
					return err
				}
				st, err := store.Open(opts.dbPath(), auditKey, true)
				if err != nil {
					return err
				}
				defer st.Close()

				total, tamperedSeq, verr := st.VerifyAuditChain()
				if verr != nil {
					return fmt.Errorf("TAMPER DETECTED at seq %d (scanned=%d): %w", tamperedSeq, total, verr)
				}
				if opts.jsonOut {
					return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
						"intact":       true,
						"mode":         "offline",
						"totalEntries": total,
					})
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Audit HMAC-SHA256 Chain INTACT (offline verified %d entries)\n", total)
				return nil
			}

			var res struct {
				Intact       bool   `json:"intact"`
				TotalEntries int    `json:"totalEntries"`
				TamperedSeq  uint64 `json:"tamperedSeq"`
				Error        string `json:"error"`
			}
			if err := opts.adminRequest(http.MethodGet, "/api/v1/audit/verify", nil, &res); err != nil {
				return err
			}
			if !res.Intact {
				return fmt.Errorf("TAMPER DETECTED at seq %d: %s", res.TamperedSeq, res.Error)
			}
			if opts.jsonOut {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(res)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Audit HMAC-SHA256 Chain INTACT (%d entries verified)\n", res.TotalEntries)
			return nil
		},
	}
	verifyCmd.Flags().BoolVar(&offline, "offline", false, "Directly open stopped bbolt file in read-only mode instead of calling Admin API")

	audCmd.AddCommand(listCmd, verifyCmd)
	return audCmd
}
