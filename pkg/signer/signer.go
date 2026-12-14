package signer

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"sync"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/ionix-labs/agent-sign-firewall/pkg/eth"
)

// secp256k1OrderBytes is the exact 32-byte big-endian curve order N, allowing pure byte-slice range checking
// without copying secret private-key bytes into non-wipeable Go math/big heap allocations.
var secp256k1OrderBytes = [32]byte{
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
	0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b,
	0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
}

// NonceRPC abstracts upstream pending nonce lookup (satisfied by *eth.RPCClient).
type NonceRPC interface {
	GetTransactionCount(ctx context.Context, addr string, blockTag string) (uint64, error)
}

// SignerBackend decouples the policy firewall engine from raw in-memory keys so production deployments can
// swap in Unix-socket sub-processes, AWS KMS, HashiCorp Vault, or AWS Nitro Enclaves (vsock) seamlessly.
type SignerBackend interface {
	Address() string
	AuditHMACKey() []byte
	SignDigest(digest [32]byte) (yParity uint8, r, s *big.Int, err error)
	SignDynamicFeeTx(tx *eth.DynamicFeeTx) (rawTx []byte, txHash string, err error)
	SignTypedData(td *eth.TypedData) (sigHex string, v uint8, rHex, sHex string, digest [32]byte, err error)
	SignPersonalMessage(msg []byte) (string, error)
	AcquireNonce(ctx context.Context, chainID uint64, rpc NonceRPC) (uint64, error)
	RollbackNonce(chainID uint64, failedNonce uint64)
	ResyncNonce(ctx context.Context, chainID uint64, rpc NonceRPC) (uint64, error)
	SyncNonceFloor(chainID uint64, floor uint64)
}

var _ SignerBackend = (*IsolatedSigner)(nil)

// IsolatedSigner implements SignerBackend inside process memory with zero-big.Int key parsing,
// domain-separated root audit key derivation, and per-chain singleflight two-phase nonce coordination.
type IsolatedSigner struct {
	privKey  *secp256k1.PrivateKey
	address  string // lowercase 0x...
	auditKey [32]byte

	mu          sync.Mutex
	initLocks   map[uint64]*sync.Mutex
	nextByChain map[uint64]uint64
	initByChain map[uint64]bool
	recycled    map[uint64][]uint64
}

// NewSignerFromHex creates an IsolatedSigner from a 32-byte 0x-prefixed (or raw 64-char) hex private key.
func NewSignerFromHex(privHex string) (*IsolatedSigner, error) {
	raw, err := parsePrivateKeyHex(privHex)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(raw)
	return NewSignerFromBytes(raw)
}

// NewSignerFromBytes initializes an IsolatedSigner from an exact 32-byte secp256k1 private key slice.
func NewSignerFromBytes(rawPriv32 []byte) (*IsolatedSigner, error) {
	if len(rawPriv32) != 32 {
		return nil, fmt.Errorf("signer: private key must be exact 32 bytes")
	}
	var zeroCheck byte
	for _, b := range rawPriv32 {
		zeroCheck |= b
	}
	if zeroCheck == 0 {
		return nil, fmt.Errorf("signer: zero private key is invalid")
	}
	// Pure 32-byte unsigned big-endian check: 1 <= rawPriv32 < N (zero math/big heap copy!)
	if bytes.Compare(rawPriv32, secp256k1OrderBytes[:]) >= 0 {
		return nil, fmt.Errorf("signer: private key scalar >= secp256k1 curve order N")
	}

	priv := secp256k1.PrivKeyFromBytes(rawPriv32)
	addr := strings.ToLower(eth.PubkeyToAddress(priv.PubKey()))

	// Domain-separated root HMAC-SHA256 seed derivation for forward-secure ratcheting audit chain
	mac := hmac.New(sha256.New, rawPriv32)
	_, _ = mac.Write([]byte("agent-sign-firewall:audit-root-seed:v2.3:" + addr))
	var auditKey [32]byte
	copy(auditKey[:], mac.Sum(nil))

	return &IsolatedSigner{
		privKey:     priv,
		address:     addr,
		auditKey:    auditKey,
		initLocks:   make(map[uint64]*sync.Mutex),
		nextByChain: make(map[uint64]uint64),
		initByChain: make(map[uint64]bool),
		recycled:    make(map[uint64][]uint64),
	}, nil
}

// String prevents accidental %v / %s logging of internal key material.
func (s *IsolatedSigner) String() string {
	if s == nil {
		return "<nil signer>"
	}
	return fmt.Sprintf("IsolatedSigner(%s)", s.address)
}

// GoString prevents accidental %#v logging of internal key material.
func (s *IsolatedSigner) GoString() string { return s.String() }

// Address returns the lowercase 0x-prefixed 20-byte Ethereum address of the isolated signer.
func (s *IsolatedSigner) Address() string { return s.address }

// AuditHMACKey returns a copy of the derived 32-byte root HMAC seed used to verify/ratchet the audit chain.
func (s *IsolatedSigner) AuditHMACKey() []byte {
	out := make([]byte, 32)
	copy(out, s.auditKey[:])
	return out
}

// SignDigest signs a 32-byte digest using RFC6979 deterministic secp256k1 ECDSA with enforced EIP-2 low-S.
func (s *IsolatedSigner) SignDigest(digest [32]byte) (yParity uint8, r, sigS *big.Int, err error) {
	compact := ecdsa.SignCompact(s.privKey, digest[:], false)
	if len(compact) != 65 {
		return 0, nil, nil, fmt.Errorf("signer: unexpected compact signature length %d", len(compact))
	}
	header := compact[0]
	if header < 27 || header > 34 {
		return 0, nil, nil, fmt.Errorf("signer: unexpected compact header byte %d", header)
	}
	recID := (header - 27) & 0x03
	if recID > 1 {
		return 0, nil, nil, fmt.Errorf("signer: unexpected recovery id %d", recID)
	}
	rVal := new(big.Int).SetBytes(compact[1:33])
	sVal := new(big.Int).SetBytes(compact[33:65])

	if sVal.Cmp(eth.Secp256k1HalfN()) > 0 {
		sVal.Sub(eth.Secp256k1N(), sVal)
		recID ^= 1
	}
	if !eth.IsLowSSignature(rVal, sVal) {
		return 0, nil, nil, fmt.Errorf("signer: produced signature failed low-S invariant")
	}
	return recID, rVal, sVal, nil
}

// SignDynamicFeeTx signs an EIP-1559 transaction (yParity = 0|1, low-S) and returns raw bytes + txHash.
func (s *IsolatedSigner) SignDynamicFeeTx(tx *eth.DynamicFeeTx) (rawTx []byte, txHash string, err error) {
	sigHash, err := tx.SigningHash()
	if err != nil {
		return nil, "", err
	}
	yp, r, sigS, err := s.SignDigest(sigHash)
	if err != nil {
		return nil, "", err
	}
	return tx.EncodeSigned(yp, r, sigS)
}

// SignTypedData signs an EIP-712 TypedData payload with v normalized to 27|28.
func (s *IsolatedSigner) SignTypedData(td *eth.TypedData) (sigHex string, v uint8, rHex, sHex string, digest [32]byte, err error) {
	digest, err = td.SignHash()
	if err != nil {
		return "", 0, "", "", digest, err
	}
	yp, r, sigS, err := s.SignDigest(digest)
	if err != nil {
		return "", 0, "", "", digest, err
	}
	v = 27 + yp
	var raw65 [65]byte
	rb := r.Bytes()
	sb := sigS.Bytes()
	copy(raw65[32-len(rb):32], rb)
	copy(raw65[64-len(sb):64], sb)
	raw65[64] = v

	var rPad, sPad [32]byte
	copy(rPad[32-len(rb):], rb)
	copy(sPad[32-len(sb):], sb)
	return "0x" + hex.EncodeToString(raw65[:]), v, "0x" + hex.EncodeToString(rPad[:]), "0x" + hex.EncodeToString(sPad[:]), digest, nil
}

// SignPersonalMessage signs an EIP-191 personal message with v = 27|28.
func (s *IsolatedSigner) SignPersonalMessage(msg []byte) (string, error) {
	prefix := fmt.Sprintf("\x19Ethereum Signed Message:\n%d", len(msg))
	digest := eth.Keccak256([]byte(prefix), msg)
	yp, r, sigS, err := s.SignDigest(digest)
	if err != nil {
		return "", err
	}
	var raw65 [65]byte
	rb := r.Bytes()
	sb := sigS.Bytes()
	copy(raw65[32-len(rb):32], rb)
	copy(raw65[64-len(sb):64], sb)
	raw65[64] = 27 + yp
	return "0x" + hex.EncodeToString(raw65[:]), nil
}

func (s *IsolatedSigner) chainInitMutex(chainID uint64) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.initLocks[chainID]
	if !ok {
		m = &sync.Mutex{}
		s.initLocks[chainID] = m
	}
	return m
}

// AcquireNonce implements singleflight per-chain initialization outside the hot mutex + fast O(1) monotonic allocation (HIGH-03).
func (s *IsolatedSigner) AcquireNonce(ctx context.Context, chainID uint64, rpc NonceRPC) (uint64, error) {
	s.mu.Lock()
	initialized := s.initByChain[chainID]
	s.mu.Unlock()

	if !initialized {
		initMu := s.chainInitMutex(chainID)
		initMu.Lock()
		s.mu.Lock()
		stillUninit := !s.initByChain[chainID]
		s.mu.Unlock()
		if stillUninit {
			if rpc == nil {
				initMu.Unlock()
				return 0, fmt.Errorf("signer: nonce rpc is nil for uninitialized chain %d", chainID)
			}
			n, err := rpc.GetTransactionCount(ctx, s.address, "pending")
			if err != nil {
				initMu.Unlock()
				return 0, fmt.Errorf("signer: fetch pending nonce: %w", err)
			}
			s.mu.Lock()
			if n > s.nextByChain[chainID] {
				s.nextByChain[chainID] = n
			}
			s.initByChain[chainID] = true
			s.mu.Unlock()
		}
		initMu.Unlock()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if pool := s.recycled[chainID]; len(pool) > 0 {
		minIdx := 0
		for i := 1; i < len(pool); i++ {
			if pool[i] < pool[minIdx] {
				minIdx = i
			}
		}
		n := pool[minIdx]
		s.recycled[chainID] = append(pool[:minIdx], pool[minIdx+1:]...)
		return n, nil
	}

	n := s.nextByChain[chainID]
	s.nextByChain[chainID] = n + 1
	return n, nil
}

// SyncNonceFloor ensures local nextNonce for chainID is at least `floor` (loaded from persistent bbolt ledger on boot
// or after relaying an externally signed raw transaction, preventing load-balanced RPC lag replacement).
func (s *IsolatedSigner) SyncNonceFloor(chainID uint64, floor uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if floor > s.nextByChain[chainID] {
		s.nextByChain[chainID] = floor
	}
	valid := s.recycled[chainID][:0]
	for _, rn := range s.recycled[chainID] {
		if rn >= floor {
			valid = append(valid, rn)
		}
	}
	s.recycled[chainID] = valid
}

// RollbackNonce returns an unused nonce back to the local pool ONLY after a deterministic node rejection.
func (s *IsolatedSigner) RollbackNonce(chainID uint64, failedNonce uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initByChain[chainID] {
		return
	}
	if failedNonce+1 == s.nextByChain[chainID] {
		s.nextByChain[chainID] = failedNonce
		return
	}
	s.recycled[chainID] = append(s.recycled[chainID], failedNonce)
}

// ResyncNonce forces the local nonce floor up to at least chainPendingNonce.
func (s *IsolatedSigner) ResyncNonce(ctx context.Context, chainID uint64, rpc NonceRPC) (uint64, error) {
	n, err := rpc.GetTransactionCount(ctx, s.address, "pending")
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initByChain[chainID] || n > s.nextByChain[chainID] {
		s.nextByChain[chainID] = n
		s.initByChain[chainID] = true
	}
	valid := s.recycled[chainID][:0]
	for _, rn := range s.recycled[chainID] {
		if rn >= n {
			valid = append(valid, rn)
		}
	}
	s.recycled[chainID] = valid
	return s.nextByChain[chainID], nil
}
