package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"
	"github.com/ionix-labs/agent-sign-firewall/pkg/config"
	"github.com/ionix-labs/agent-sign-firewall/pkg/signer"
)

const Version = "0.1.0"

type globalOpts struct {
	configPath string
	dataDir    string
	adminURL   string
	jsonOut    bool
}

func newRootCmd() *cobra.Command {
	opts := &globalOpts{}
	root := &cobra.Command{
		Use:           "asf",
		Short:         "Agent Sign Firewall — Deterministic Pre-Sign Policy Engine & EIP-7702 Guard",
		SilenceUsage:  true,
		SilenceErrors: false,
	}

	root.PersistentFlags().StringVarP(&opts.configPath, "config", "c", "examples/policy.yaml", "Path to YAML policy configuration")
	root.PersistentFlags().StringVar(&opts.dataDir, "data-dir", "./data", "Directory for bbolt ACID database (asf.db)")
	root.PersistentFlags().StringVar(&opts.adminURL, "admin-url", "", "Admin API base URL (defaults to policy server.admin_listen_addr)")
	root.PersistentFlags().BoolVar(&opts.jsonOut, "json", false, "Output machine-readable JSON")

	root.AddCommand(
		&cobra.Command{
			Use:   "version",
			Short: "Print Agent Sign Firewall version",
			Run: func(cmd *cobra.Command, _ []string) {
				if opts.jsonOut {
					_ = json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]string{"version": Version})
					return
				}
				fmt.Fprintf(cmd.OutOrStdout(), "agent-sign-firewall v%s\n", Version)
			},
		},
		newKeygenCmd(opts),
		newKeyCmd(opts),
		newPolicyCmd(opts),
		newServeCmd(opts),
		newMCPStdioCmd(opts),
		newApprovalCmd(opts),
		newFreezeCmd(opts, true),
		newFreezeCmd(opts, false),
		newAuditCmd(opts),
	)
	return root
}

func (o *globalOpts) dbPath() string {
	return filepath.Join(o.dataDir, "asf.db")
}

// readSecretNoEcho reads a password/secret from envVar first, or prompts on terminal without echo (never CLI flags! R4-12).
func readSecretNoEcho(envVar, prompt string) ([]byte, error) {
	if v := strings.TrimSpace(os.Getenv(envVar)); v != "" {
		return []byte(v), nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimRight(string(raw), "\r\n")
		if trimmed == "" {
			return nil, fmt.Errorf("missing secret: set %s or run interactively", envVar)
		}
		return []byte(trimmed), nil
	}
	fmt.Fprint(os.Stderr, prompt)
	pw, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	return pw, nil
}

// loadSignerAndAuditKey unlocks the isolated signer from policy keystore_path or private_key_env,
// and resolves the 32-byte HMAC audit key.
func loadSignerAndAuditKey(pol *config.Policy) (*signer.IsolatedSigner, []byte, error) {
	var (
		sgn *signer.IsolatedSigner
		err error
	)
	if strings.TrimSpace(pol.Server.KeystorePath) != "" {
		pw, perr := readSecretNoEcho("ASF_KEYSTORE_PASSWORD", "Keystore password: ")
		if perr != nil {
			return nil, nil, fmt.Errorf("read keystore password: %w", perr)
		}
		sgn, err = signer.LoadKeystore(pol.Server.KeystorePath, pw)
		for i := range pw {
			pw[i] = 0
		}
		if err != nil {
			return nil, nil, err
		}
	} else if strings.TrimSpace(pol.Server.PrivateKeyEnv) != "" {
		pk := strings.TrimSpace(os.Getenv(pol.Server.PrivateKeyEnv))
		if pk == "" {
			return nil, nil, fmt.Errorf("environment variable %s is empty or unset", pol.Server.PrivateKeyEnv)
		}
		sgn, err = signer.NewSignerFromHex(pk)
		if err != nil {
			return nil, nil, err
		}
	} else {
		return nil, nil, fmt.Errorf("policy server must configure either keystore_path or private_key_env")
	}

	if strings.TrimSpace(pol.Server.AuditHMACSecret) != "" {
		sum := sha256.Sum256([]byte(pol.Server.AuditHMACSecret))
		return sgn, sum[:], nil
	}
	return sgn, sgn.AuditHMACKey(), nil
}

func (o *globalOpts) resolveAdminClient() (baseURL string, token string, err error) {
	baseURL = strings.TrimSpace(o.adminURL)
	token = strings.TrimSpace(os.Getenv("ASF_ADMIN_TOKEN"))

	if baseURL == "" || token == "" {
		if pol, perr := config.LoadPolicy(o.configPath); perr == nil {
			if baseURL == "" {
				addr := pol.Server.AdminListenAddr
				if strings.HasPrefix(addr, ":") {
					addr = "127.0.0.1" + addr
				}
				u := url.URL{Scheme: "http", Host: addr}
				baseURL = u.String()
			}
			if token == "" {
				token = pol.Server.AdminToken
			}
		}
	}
	if baseURL == "" {
		u := url.URL{Scheme: "http", Host: "127.0.0.1:18546"}
		baseURL = u.String()
	}
	baseURL = strings.TrimRight(baseURL, "/")
	if token == "" {
		return "", "", fmt.Errorf("admin token required (set ASF_ADMIN_TOKEN env or valid --config)")
	}
	return baseURL, token, nil
}

func (o *globalOpts) adminRequest(method, apiPath string, reqBody any, out any) error {
	base, tok, err := o.resolveAdminClient()
	if err != nil {
		return err
	}
	var bodyReader io.Reader
	if reqBody != nil {
		b, merr := json.Marshal(reqBody)
		if merr != nil {
			return merr
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, base+apiPath, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("admin API %s %s unreachable: %w", method, base+apiPath, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errMap map[string]any
		if json.Unmarshal(raw, &errMap) == nil {
			if msg, ok := errMap["error"].(string); ok && msg != "" {
				return fmt.Errorf("admin API HTTP %d: %s", resp.StatusCode, msg)
			}
		}
		return fmt.Errorf("admin API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}
