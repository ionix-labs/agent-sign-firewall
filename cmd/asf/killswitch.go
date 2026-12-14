package main

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/spf13/cobra"
)

func newFreezeCmd(opts *globalOpts, freeze bool) *cobra.Command {
	use := "unfreeze"
	short := "Lift emergency kill switch (global or --agent <id>) via Admin API"
	if freeze {
		use = "freeze"
		short = "Activate emergency kill switch immediately (global or --agent <id>) via Admin API"
	}

	var (
		agentID string
		reason  string
	)
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var res map[string]any
			if err := opts.adminRequest(http.MethodPost, "/api/v1/killswitch", map[string]any{
				"agentId": agentID,
				"frozen":  freeze,
				"reason":  reason,
			}, &res); err != nil {
				return err
			}
			if opts.jsonOut {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(res)
			}
			scope := "GLOBAL"
			if agentID != "" {
				scope = "AGENT(" + agentID + ")"
			}
			state := "UNFROZEN"
			if freeze {
				state = "FROZEN"
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Kill Switch %s -> %s (auditSeq=%v)\n", scope, state, res["auditSeq"])
			return nil
		},
	}
	cmd.Flags().StringVar(&agentID, "agent", "", "Target specific agent ID (empty = GLOBAL freeze/unfreeze)")
	cmd.Flags().StringVar(&reason, "reason", "operator CLI command", "Audit reason for kill-switch change")
	return cmd
}
