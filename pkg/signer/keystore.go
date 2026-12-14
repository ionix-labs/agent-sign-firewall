package signer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/crypto/scrypt"
	"github.com/ionix-labs/agent-sign-firewall/pkg/eth"
)

const (
	scryptN      = 1 << 15 // 32768 (fast enough for CLI/tests while strong against offline brute-force)
	scryptR      = 8
	scryptP      = 1
	scryptKeyLen = 32
)

// EncryptedKeystoreFile stores an AES-256-GCM + scrypt encrypted 32-byte secp256k1 private key.
type EncryptedKeystoreFile struct {
	Version    int    `json:"version"`
	Address    string `json:"address"`
	KDF        string `json:"kdf"`
	ScryptN    int    `json:"scryptN"`
	ScryptR    int    `json:"scryptR"`
	ScryptP    int    `json:"scryptP"`
	SaltHex    string `json:"salt"`
	NonceHex   string `json:"nonce"`
	CipherHex  string `json:"ciphertext"`
}

// GenerateNewKeystore generates a fresh cryptographically random secp256k1 keypair and writes an encrypted keystore file.
func GenerateNewKeystore(destPath string, password []byte) (address string, err error) {
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return "", fmt.Errorf("generate secp256k1 key: %w", err)
	}
	raw := priv.Serialize()
	defer zeroBytes(raw)
	return SaveKeystore(destPath, raw, password)
}

// ImportPrivateKeyToKeystore encrypts an existing hex private key into destPath.
func ImportPrivateKeyToKeystore(destPath string, privHex string, password []byte) (address string, err error) {
	raw, err := parsePrivateKeyHex(privHex)
	if err != nil {
		return "", err
	}
	defer zeroBytes(raw)
	return SaveKeystore(destPath, raw, password)
}

// SaveKeystore encrypts a 32-byte secp256k1 private key with scrypt + AES-256-GCM and writes it with 0600 permissions.
func SaveKeystore(destPath string, rawPriv32 []byte, password []byte) (string, error) {
	if len(rawPriv32) != 32 {
		return "", fmt.Errorf("keystore: private key must be exact 32 bytes")
	}
	if len(password) < 8 {
		return "", fmt.Errorf("keystore: password must be at least 8 characters")
	}
	priv := secp256k1.PrivKeyFromBytes(rawPriv32)
	if priv.Key.IsZero() {
		return "", fmt.Errorf("keystore: zero private key is invalid")
	}
	addr := eth.PubkeyToAddress(priv.PubKey())

	var salt [32]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return "", fmt.Errorf("keystore rand salt: %w", err)
	}
	derivedKey, err := scrypt.Key(password, salt[:], scryptN, scryptR, scryptP, scryptKeyLen)
	if err != nil {
		return "", fmt.Errorf("keystore scrypt: %w", err)
	}
	defer zeroBytes(derivedKey)

	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	aad := []byte("agent-sign-firewall:keystore:v1:" + strings.ToLower(addr))
	ct := gcm.Seal(nil, nonce, rawPriv32, aad)

	ks := EncryptedKeystoreFile{
		Version:   1,
		Address:   strings.ToLower(addr),
		KDF:       "scrypt",
		ScryptN:   scryptN,
		ScryptR:   scryptR,
		ScryptP:   scryptP,
		SaltHex:   hex.EncodeToString(salt[:]),
		NonceHex:  hex.EncodeToString(nonce),
		CipherHex: hex.EncodeToString(ct),
	}
	encoded, err := json.MarshalIndent(ks, "", "  ")
	if err != nil {
		return "", err
	}
	if dir := filepath.Dir(destPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(destPath, encoded, 0600); err != nil {
		return "", fmt.Errorf("write keystore %s: %w", destPath, err)
	}
	return ks.Address, nil
}

// LoadKeystore decrypts a keystore file and returns an initialized IsolatedSigner.
func LoadKeystore(path string, password []byte) (*IsolatedSigner, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read keystore %s: %w", path, err)
	}
	var ks EncryptedKeystoreFile
	if err := json.Unmarshal(data, &ks); err != nil {
		return nil, fmt.Errorf("parse keystore json: %w", err)
	}
	if ks.Version != 1 || ks.KDF != "scrypt" {
		return nil, fmt.Errorf("unsupported keystore version=%d kdf=%q", ks.Version, ks.KDF)
	}
	salt, err := hex.DecodeString(ks.SaltHex)
	if err != nil || len(salt) < 16 {
		return nil, fmt.Errorf("invalid keystore salt")
	}
	nonce, err := hex.DecodeString(ks.NonceHex)
	if err != nil {
		return nil, fmt.Errorf("invalid keystore nonce")
	}
	ct, err := hex.DecodeString(ks.CipherHex)
	if err != nil {
		return nil, fmt.Errorf("invalid keystore ciphertext")
	}
	if ks.ScryptN <= 0 || ks.ScryptR <= 0 || ks.ScryptP <= 0 {
		return nil, fmt.Errorf("invalid scrypt parameters")
	}
	derivedKey, err := scrypt.Key(password, salt, ks.ScryptN, ks.ScryptR, ks.ScryptP, scryptKeyLen)
	if err != nil {
		return nil, fmt.Errorf("keystore scrypt derive: %w", err)
	}
	defer zeroBytes(derivedKey)

	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("invalid gcm nonce size")
	}
	aad := []byte("agent-sign-firewall:keystore:v1:" + strings.ToLower(ks.Address))
	rawPriv, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("keystore decryption failed (wrong password or tampered file)")
	}
	defer zeroBytes(rawPriv)

	sgn, err := NewSignerFromBytes(rawPriv)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(sgn.Address(), ks.Address) {
		return nil, fmt.Errorf("keystore address mismatch: header=%s derived=%s", ks.Address, sgn.Address())
	}
	return sgn, nil
}

func parsePrivateKeyHex(privHex string) ([]byte, error) {
	s := strings.TrimSpace(privHex)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if len(s) != 64 {
		return nil, fmt.Errorf("private key must be 32 bytes (64 hex chars)")
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("invalid hex private key")
	}
	return b, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
