package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/ionix-labs/agent-sign-firewall/pkg/admin"
	"github.com/ionix-labs/agent-sign-firewall/pkg/config"
	"github.com/ionix-labs/agent-sign-firewall/pkg/eth"
	"github.com/ionix-labs/agent-sign-firewall/pkg/firewall"
	"github.com/ionix-labs/agent-sign-firewall/pkg/mcp"
	"github.com/ionix-labs/agent-sign-firewall/pkg/proxy"
	"github.com/ionix-labs/agent-sign-firewall/pkg/store"
)

func newServeCmd(opts *globalOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Start the single-writer Firewall Daemon (JSON-RPC Proxy + MCP Streamable HTTP + Web Console)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pol, err := config.LoadPolicy(opts.configPath)
			if err != nil {
				return err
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

			bootCtx, cancelBoot := context.WithTimeout(context.Background(), 10*time.Second)
			cid, delegatedTo, err := eng.StartupSelfCheck(bootCtx)
			cancelBoot()
			if err != nil {
				return err
			}

			proxyHandler := proxy.NewHandler(eng)
			mcpServer := mcp.NewServer(eng)
			adminServer, err := admin.NewServer(eng)
			if err != nil {
				return err
			}

			// Gateway mux serves Ethereum JSON-RPC on "/" and MCP 2026 Stateless Streamable HTTP on "/mcp"
			gatewayMux := http.NewServeMux()
			gatewayMux.Handle("/mcp", mcpServer)
			gatewayMux.Handle("/", proxyHandler)

			gwListener, err := net.Listen("tcp", pol.Server.RPCListenAddr)
			if err != nil {
				return fmt.Errorf("listen rpc_listen_addr %s: %w", pol.Server.RPCListenAddr, err)
			}
			admListener, err := net.Listen("tcp", pol.Server.AdminListenAddr)
			if err != nil {
				_ = gwListener.Close()
				return fmt.Errorf("listen admin_listen_addr %s: %w", pol.Server.AdminListenAddr, err)
			}

			gwHTTP := &http.Server{
				Handler:           gatewayMux,
				ReadHeaderTimeout: 5 * time.Second,
				ReadTimeout:       15 * time.Second,
				WriteTimeout:      30 * time.Second,
				IdleTimeout:       60 * time.Second,
			}
			admHTTP := &http.Server{
				Handler:           adminServer,
				ReadHeaderTimeout: 5 * time.Second,
				ReadTimeout:       15 * time.Second,
				WriteTimeout:      30 * time.Second,
				IdleTimeout:       60 * time.Second,
			}

			eipStatus := "CLEAN"
			if delegatedTo != "" {
				eipStatus = "DELEGATED_ALERT(" + delegatedTo + ")"
			}
			fmt.Fprintf(cmd.OutOrStdout(),
				"ASF v%s started | signer=%s | chainId=%d | eip7702=%s\n  JSON-RPC & MCP(/mcp) : %s\n  Admin API & Console  : %s\n  MCP Manifest Hash    : %s\n",
				Version, sgn.Address(), cid, eipStatus,
				gwListener.Addr().String(), admListener.Addr().String(), mcpServer.ManifestHash(),
			)

			errCh := make(chan error, 2)
			go func() {
				if serr := gwHTTP.Serve(gwListener); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
					errCh <- serr
				}
			}()
			go func() {
				if serr := admHTTP.Serve(admListener); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
					errCh <- serr
				}
			}()

			sigCh := make(chan os.Signal, 1)
			signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

			select {
			case sig := <-sigCh:
				fmt.Fprintf(os.Stderr, "\nReceived %s, shutting down gracefully...\n", sig)
			case serr := <-errCh:
				return serr
			}

			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = gwHTTP.Shutdown(shutCtx)
			_ = admHTTP.Shutdown(shutCtx)
			return nil
		},
	}
}
