package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"github.com/spf13/cobra"
	"github.com/ionix-labs/agent-sign-firewall/pkg/store"
)

func newApprovalCmd(opts *globalOpts) *cobra.Command {
	appCmd := &cobra.Command{
		Use:   "approval",
		Short: "Inspect, approve, or reject escalated human-in-the-loop transactions via Admin API",
	}

	var statusFilter string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List pending or historical approval requests",
		RunE: func(cmd *cobra.Command, _ []string) error {
			path := "/api/v1/approvals"
			if statusFilter != "" {
				path += "?status=" + url.QueryEscape(statusFilter)
			}
			var res struct {
				Items []store.ApprovalItem `json:"items"`
			}
			if err := opts.adminRequest(http.MethodGet, path, nil, &res); err != nil {
				return err
			}
			if opts.jsonOut {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(res.Items)
			}
			if len(res.Items) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "No approval requests matching filter.")
				return nil
			}
			for _, it := range res.Items {
				fmt.Fprintf(cmd.OutOrStdout(), "%s | %-8s | agent=%s | %s\n",
					it.ID, it.Status, it.AgentID, it.HumanSummary)
			}
			return nil
		},
	}
	listCmd.Flags().StringVar(&statusFilter, "status", "PENDING", "Filter by status (PENDING, APPROVED, REJECTED, EXPIRED, or empty for all)")

	approveCmd := &cobra.Command{
		Use:   "approve <approval-id>",
		Short: "Re-verify stages 1-7 against live pending chain state and sign/broadcast an escalated request",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var res map[string]any
			if err := opts.adminRequest(http.MethodPost, "/api/v1/approvals/approve", map[string]string{"id": args[0]}, &res); err != nil {
				return err
			}
			if opts.jsonOut {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(res)
			}
			out, _ := res["outcome"].(map[string]any)
			ref := ""
			if tx, _ := out["txHash"].(string); tx != "" {
				ref = tx
			} else if sig, _ := out["signatureHex"].(string); sig != "" {
				ref = sig
			}
			fmt.Fprintf(cmd.OutOrStdout(), "APPROVED %s -> %s\n", args[0], ref)
			return nil
		},
	}

	var reason string
	rejectCmd := &cobra.Command{
		Use:   "reject <approval-id>",
		Short: "Reject a pending approval request and immediately release its reserved budget",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var res map[string]any
			if err := opts.adminRequest(http.MethodPost, "/api/v1/approvals/reject", map[string]string{
				"id":     args[0],
				"reason": reason,
			}, &res); err != nil {
				return err
			}
			if opts.jsonOut {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(res)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "REJECTED %s (%s)\n", args[0], reason)
			return nil
		},
	}
	rejectCmd.Flags().StringVar(&reason, "reason", "rejected via CLI", "Rejection audit note")

	appCmd.AddCommand(listCmd, approveCmd, rejectCmd)
	return appCmd
}
