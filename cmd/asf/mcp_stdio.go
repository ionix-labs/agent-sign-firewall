package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/ionix-labs/agent-sign-firewall/pkg/config"
	"github.com/ionix-labs/agent-sign-firewall/pkg/eth"
	"github.com/ionix-labs/agent-sign-firewall/pkg/firewall"
	"github.com/ionix-labs/agent-sign-firewall/pkg/mcp"
	"github.com/ionix-labs/agent-sign-firewall/pkg/store"
)

func newMCPStdioCmd(opts *globalOpts) *cobra.Command {
	var (
		agentID string
		mcpURL  string
	)
	cmd := &cobra.Command{
		Use:   "mcp-stdio",
		Short: "Run MCP over stdin/stdout (standalone single-process mode or --mcp-url bridge to running asf serve)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pol, err := config.LoadPolicy(opts.configPath)
			if err != nil {
				return err
			}
			agent, ok := pol.AgentByID(strings.TrimSpace(agentID))
			if !ok {
				return fmt.Errorf("agent %q not found in policy", agentID)
			}

			// Bridge mode (R3-02): avoids bbolt exclusive lock conflict when multiple IDEs share a running `asf serve`
			if strings.TrimSpace(mcpURL) != "" {
				return bridgeStdioToHTTP(cmd.Context(), strings.TrimSpace(mcpURL), agent, os.Stdin, os.Stdout)
			}

			sgn, auditKey, err := loadSignerAndAuditKey(pol)
			if err != nil {
				return err
			}
			st, err := store.Open(opts.dbPath(), auditKey, false)
			if err != nil {
				return err
			}
			defer st.Close()

			rpcClient := eth.NewQuorumRPCClient(pol.ReadRPCURLs(0), pol.BroadcastRPCURLForChain(0), 12*time.Second)
			eng := firewall.NewEngine(pol, sgn, rpcClient, st)
			defer eng.Close()

			bootCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_, _, berr := eng.StartupSelfCheck(bootCtx)
			cancel()
			if berr != nil {
				return berr
			}

			srv := mcp.NewServer(eng)
			return srv.ServeStdio(cmd.Context(), agent, os.Stdin, os.Stdout)
		},
	}
	cmd.Flags().StringVar(&agentID, "agent", "trading-agent-1", "Agent ID declared in policy.yaml")
	cmd.Flags().StringVar(&mcpURL, "mcp-url", "", "Optional HTTP /mcp endpoint of running `asf serve` to bridge into")
	return cmd
}

func bridgeStdioToHTTP(ctx context.Context, endpoint string, agent config.AgentPolicy, in io.Reader, out io.Writer) error {
	client := &http.Client{Timeout: 30 * time.Second}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), mcp.MaxMCPBodyBytes)

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(line))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", agent.ID)
		req.Header.Set("Authorization", "Bearer "+agent.Token)

		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "mcp bridge error: %v\n", err)
			continue
		}
		respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, mcp.MaxMCPBodyBytes))
		_ = resp.Body.Close()

		respBytes = bytes.TrimSpace(respBytes)
		if resp.StatusCode == http.StatusAccepted || len(respBytes) == 0 {
			continue
		}
		respBytes = append(respBytes, '\n')
		if _, err := out.Write(respBytes); err != nil {
			return err
		}
	}
	return scanner.Err()
}
