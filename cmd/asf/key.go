package main

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/ionix-labs/agent-sign-firewall/pkg/signer"
)

func newKeygenCmd(opts *globalOpts) *cobra.Command {
	var outPath string
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate a new isolated secp256k1 keypair encrypted with scrypt + AES-256-GCM",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pw, err := readSecretNoEcho("ASF_KEYSTORE_PASSWORD", "New keystore password (>= 8 chars): ")
			if err != nil {
				return err
			}
			defer func() {
				for i := range pw {
					pw[i] = 0
				}
			}()
			addr, err := signer.GenerateNewKeystore(outPath, pw)
			if err != nil {
				return err
			}
			if opts.jsonOut {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]string{
					"address":  addr,
					"keystore": outPath,
				})
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Generated encrypted keystore: %s\nSigner Address: %s\n", outPath, addr)
			return nil
		},
	}
	cmd.Flags().StringVarP(&outPath, "out", "o", "./data/keystore.json", "Destination path for encrypted keystore JSON")
	return cmd
}

func newKeyCmd(opts *globalOpts) *cobra.Command {
	keyRoot := &cobra.Command{
		Use:   "key",
		Short: "Manage encrypted signer keystores",
	}

	var outPath string
	importCmd := &cobra.Command{
		Use:   "import",
		Short: "Import a hex private key (from ASF_IMPORT_PRIVATE_KEY or hidden terminal prompt) into an encrypted keystore",
		RunE: func(cmd *cobra.Command, _ []string) error {
			rawHex, err := readSecretNoEcho("ASF_IMPORT_PRIVATE_KEY", "Private key hex (hidden): ")
			if err != nil {
				return err
			}
			defer func() {
				for i := range rawHex {
					rawHex[i] = 0
				}
			}()
			pw, err := readSecretNoEcho("ASF_KEYSTORE_PASSWORD", "Keystore encryption password (>= 8 chars): ")
			if err != nil {
				return err
			}
			defer func() {
				for i := range pw {
					pw[i] = 0
				}
			}()
			addr, err := signer.ImportPrivateKeyToKeystore(outPath, string(rawHex), pw)
			if err != nil {
				return err
			}
			if opts.jsonOut {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]string{
					"address":  addr,
					"keystore": outPath,
				})
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Imported encrypted keystore: %s\nSigner Address: %s\n", outPath, addr)
			return nil
		},
	}
	importCmd.Flags().StringVarP(&outPath, "out", "o", "./data/keystore.json", "Destination path for encrypted keystore JSON")

	keyRoot.AddCommand(importCmd)
	return keyRoot
}
