package eth

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

// Transaction types per EIP-2718.
const (
	TxTypeLegacy     byte = 0x00
	TxTypeAccessList byte = 0x01
	TxTypeDynamicFee byte = 0x02 // EIP-1559
	TxTypeBlob       byte = 0x03 // EIP-4844
	TxTypeSetCode    byte = 0x04 // EIP-7702
)

var (
	secp256k1N, _     = new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
	secp256k1HalfN    = new(big.Int).Rsh(new(big.Int).Set(secp256k1N), 1)
	EIP7702CodePrefix = []byte{0xef, 0x01, 0x00}
)

// Secp256k1N returns a copy of the secp256k1 curve order N.
func Secp256k1N() *big.Int { return new(big.Int).Set(secp256k1N) }

// Secp256k1HalfN returns a copy of N/2 for EIP-2 low-S normalization.
func Secp256k1HalfN() *big.Int { return new(big.Int).Set(secp256k1HalfN) }

// Keccak256 computes the Legacy Keccak-256 digest used across Ethereum.
func Keccak256(chunks ...[]byte) [32]byte {
	h := sha3.NewLegacyKeccak256()
	for _, c := range chunks {
		_, _ = h.Write(c)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// PubkeyToAddress derives the lowercase 0x-prefixed 20-byte Ethereum address from a secp256k1 public key.
func PubkeyToAddress(pub *secp256k1.PublicKey) string {
	uncompressed := pub.SerializeUncompressed() // 65 bytes: 0x04 || X(32) || Y(32)
	digest := Keccak256(uncompressed[1:])
	return "0x" + hex.EncodeToString(digest[12:])
}

// ParseHexBytes decodes an optional 0x-prefixed hex string.
func ParseHexBytes(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0x" || s == "0X" {
		return nil, nil
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if len(s)%2 != 0 {
		s = "0" + s
	}
	return hex.DecodeString(s)
}

// ParseExactAddress20 parses a 20-byte Ethereum address strictly (must be 42 chars with 0x prefix).
func ParseExactAddress20(addr string) ([20]byte, error) {
	var out [20]byte
	addr = strings.TrimSpace(addr)
	if len(addr) != 42 || (!strings.HasPrefix(addr, "0x") && !strings.HasPrefix(addr, "0X")) {
		return out, fmt.Errorf("invalid 20-byte address %q", addr)
	}
	b, err := hex.DecodeString(addr[2:])
	if err != nil || len(b) != 20 {
		return out, fmt.Errorf("invalid hex in address %q", addr)
	}
	copy(out[:], b)
	return out, nil
}

// IsLowSSignature verifies EIP-2 low-S malleability protection: 1 <= r < N and 1 <= s <= N/2.
func IsLowSSignature(r, s *big.Int) bool {
	if r == nil || s == nil {
		return false
	}
	if r.Sign() <= 0 || r.Cmp(secp256k1N) >= 0 {
		return false
	}
	if s.Sign() <= 0 || s.Cmp(secp256k1HalfN) > 0 {
		return false
	}
	return true
}

// RecoverAddress recovers the lowercase 0x Ethereum address from a 32-byte digest and (r, s, yParity 0|1).
// Strictly enforces EIP-2 low-S.
func RecoverAddress(digest [32]byte, r, s *big.Int, yParity uint8) (string, error) {
	if yParity > 1 {
		return "", fmt.Errorf("ecrecover: invalid yParity %d (must be 0 or 1)", yParity)
	}
	if !IsLowSSignature(r, s) {
		return "", fmt.Errorf("ecrecover: invalid or high-S malleable signature")
	}
	var compact [65]byte
	compact[0] = 27 + yParity
	rBytes := r.Bytes()
	sBytes := s.Bytes()
	copy(compact[1+32-len(rBytes):33], rBytes)
	copy(compact[33+32-len(sBytes):65], sBytes)

	pub, _, err := ecdsa.RecoverCompact(compact[:], digest[:])
	if err != nil {
		return "", fmt.Errorf("ecrecover failed: %w", err)
	}
	return PubkeyToAddress(pub), nil
}

// ExtractEIP7702Delegate inspects runtime code returned by eth_getCode.
// Per EIP-7702, a delegated EOA has exact 23-byte code: 0xef0100 || <20-byte delegate address>.
func ExtractEIP7702Delegate(code []byte) (delegateAddr string, isDelegated bool) {
	if len(code) == 23 && bytes.Equal(code[:3], EIP7702CodePrefix) {
		return "0x" + hex.EncodeToString(code[3:23]), true
	}
	if len(code) >= 3 && bytes.Equal(code[:3], EIP7702CodePrefix) {
		if len(code) >= 23 {
			return "0x" + hex.EncodeToString(code[3:23]), true
		}
		return "0x0000000000000000000000000000000000000000", true
	}
	return "", false
}

// DynamicFeeTx models an EIP-1559 (Type 0x02) transaction.
type DynamicFeeTx struct {
	ChainID              uint64
	Nonce                uint64
	MaxPriorityFeePerGas *big.Int
	MaxFeePerGas         *big.Int
	GasLimit             uint64
	To                   string // Empty string = contract creation
	Value                *big.Int
	Data                 []byte
}

func (tx *DynamicFeeTx) rlpFields() ([][]byte, error) {
	prioEnc, err := RLPEncodeBigInt(tx.MaxPriorityFeePerGas)
	if err != nil {
		return nil, err
	}
	maxFeeEnc, err := RLPEncodeBigInt(tx.MaxFeePerGas)
	if err != nil {
		return nil, err
	}
	valEnc, err := RLPEncodeBigInt(tx.Value)
	if err != nil {
		return nil, err
	}
	var toEnc []byte
	if strings.TrimSpace(tx.To) == "" {
		toEnc = []byte{0x80}
	} else {
		addr20, err := ParseExactAddress20(tx.To)
		if err != nil {
			return nil, err
		}
		toEnc = RLPEncodeBytes(addr20[:])
	}
	return [][]byte{
		RLPEncodeUint64(tx.ChainID),
		RLPEncodeUint64(tx.Nonce),
		prioEnc,
		maxFeeEnc,
		RLPEncodeUint64(tx.GasLimit),
		toEnc,
		valEnc,
		RLPEncodeBytes(tx.Data),
		RLPEncodeList(),
	}, nil
}

// SigningHash returns keccak256(0x02 || rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, accessList])).
func (tx *DynamicFeeTx) SigningHash() ([32]byte, error) {
	var zero [32]byte
	fields, err := tx.rlpFields()
	if err != nil {
		return zero, err
	}
	payload := RLPEncodeList(fields...)
	return Keccak256([]byte{TxTypeDynamicFee}, payload), nil
}

// EncodeSigned serializes 0x02 || rlp([..., yParity, r, s]) and computes the transaction hash.
func (tx *DynamicFeeTx) EncodeSigned(yParity uint8, r, s *big.Int) (rawTx []byte, txHash string, err error) {
	if yParity > 1 {
		return nil, "", fmt.Errorf("invalid yParity %d", yParity)
	}
	if !IsLowSSignature(r, s) {
		return nil, "", fmt.Errorf("signature failed low-S check")
	}
	fields, err := tx.rlpFields()
	if err != nil {
		return nil, "", err
	}
	rEnc, err := RLPEncodeBigInt(r)
	if err != nil {
		return nil, "", err
	}
	sEnc, err := RLPEncodeBigInt(s)
	if err != nil {
		return nil, "", err
	}
	fields = append(fields, RLPEncodeUint64(uint64(yParity)), rEnc, sEnc)
	body := RLPEncodeList(fields...)
	raw := make([]byte, 1+len(body))
	raw[0] = TxTypeDynamicFee
	copy(raw[1:], body)
	h := Keccak256(raw)
	return raw, "0x" + hex.EncodeToString(h[:]), nil
}

// EIP7702Auth represents one authorization tuple inside a Type 0x04 transaction.
type EIP7702Auth struct {
	ChainID uint64 `json:"chainId"`
	Address string `json:"address"`
	Nonce   uint64 `json:"nonce"`
	YParity uint8  `json:"yParity"`
	R       string `json:"r"`
	S       string `json:"s"`
}

// ParsedRawTx holds decoded fields and recovered sender from any raw signed transaction.
type ParsedRawTx struct {
	Type                 byte
	ChainID              uint64
	Nonce                uint64
	GasLimit             uint64
	GasPrice             *big.Int
	MaxPriorityFeePerGas *big.Int
	MaxFeePerGas         *big.Int
	To                   string // Lowercase 0x address, or "" for contract creation
	Value                *big.Int
	Data                 []byte
	Authorizations       []EIP7702Auth
	From                 string // Recovered via ecrecover
	TxHash               string
}

// ParseSignedRawTx decodes Legacy (EIP-155), EIP-2930 (0x01), EIP-1559 (0x02), and EIP-7702 (0x04)
// raw signed transactions and cryptographically recovers `From`.
func ParseSignedRawTx(raw []byte) (*ParsedRawTx, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty raw transaction")
	}
	h := Keccak256(raw)
	txHash := "0x" + hex.EncodeToString(h[:])

	if raw[0] < 0x80 {
		txType := raw[0]
		root, err := RLPDecode(raw[1:])
		if err != nil || !root.IsList {
			return nil, fmt.Errorf("decode typed tx 0x%02x rlp: %w", txType, err)
		}
		switch txType {
		case TxTypeDynamicFee:
			return parseDynamicFeeRLP(root.List, txHash)
		case TxTypeAccessList:
			return parseAccessListRLP(root.List, txHash)
		case TxTypeSetCode:
			return parseSetCode7702RLP(root.List, txHash)
		default:
			return nil, fmt.Errorf("unsupported EIP-2718 tx type 0x%02x", txType)
		}
	}

	root, err := RLPDecode(raw)
	if err != nil || !root.IsList || len(root.List) != 9 {
		return nil, fmt.Errorf("invalid legacy transaction RLP")
	}
	return parseLegacyRLP(root.List, txHash)
}

func decodeOptionalTo(it RLPItem) (string, error) {
	if it.IsList {
		return "", fmt.Errorf("tx 'to' cannot be RLP list")
	}
	if len(it.Bytes) == 0 {
		return "", nil
	}
	if len(it.Bytes) != 20 {
		return "", fmt.Errorf("invalid 'to' length %d (must be 0 or 20)", len(it.Bytes))
	}
	return "0x" + hex.EncodeToString(it.Bytes), nil
}

func reencodeUnsignedList(unsignedItems []RLPItem) []byte {
	parts := make([][]byte, len(unsignedItems))
	for i, it := range unsignedItems {
		parts[i] = reencodeItem(it)
	}
	return RLPEncodeList(parts...)
}

func reencodeItem(it RLPItem) []byte {
	if !it.IsList {
		return RLPEncodeBytes(it.Bytes)
	}
	parts := make([][]byte, len(it.List))
	for i, sub := range it.List {
		parts[i] = reencodeItem(sub)
	}
	return RLPEncodeList(parts...)
}

func parseDynamicFeeRLP(items []RLPItem, txHash string) (*ParsedRawTx, error) {
	if len(items) != 12 {
		return nil, fmt.Errorf("eip-1559 tx requires 12 fields, got %d", len(items))
	}
	cid, err := items[0].AsUint64()
	if err != nil {
		return nil, err
	}
	nonce, err := items[1].AsUint64()
	if err != nil {
		return nil, err
	}
	prio, err := items[2].AsBigInt()
	if err != nil {
		return nil, err
	}
	maxFee, err := items[3].AsBigInt()
	if err != nil {
		return nil, err
	}
	gasLim, err := items[4].AsUint64()
	if err != nil {
		return nil, err
	}
	to, err := decodeOptionalTo(items[5])
	if err != nil {
		return nil, err
	}
	val, err := items[6].AsBigInt()
	if err != nil {
		return nil, err
	}
	if items[7].IsList {
		return nil, fmt.Errorf("tx data cannot be list")
	}
	if !items[8].IsList {
		return nil, fmt.Errorf("accessList must be RLP list")
	}
	yp, err := items[9].AsUint64()
	if err != nil || yp > 1 {
		return nil, fmt.Errorf("invalid yParity in eip-1559 tx")
	}
	r, err := items[10].AsBigInt()
	if err != nil {
		return nil, err
	}
	s, err := items[11].AsBigInt()
	if err != nil {
		return nil, err
	}

	sigHash := Keccak256([]byte{TxTypeDynamicFee}, reencodeUnsignedList(items[:9]))
	from, err := RecoverAddress(sigHash, r, s, uint8(yp))
	if err != nil {
		return nil, err
	}
	return &ParsedRawTx{
		Type:                 TxTypeDynamicFee,
		ChainID:              cid,
		Nonce:                nonce,
		GasLimit:             gasLim,
		MaxPriorityFeePerGas: prio,
		MaxFeePerGas:         maxFee,
		To:                   to,
		Value:                val,
		Data:                 items[7].Bytes,
		From:                 from,
		TxHash:               txHash,
	}, nil
}

func parseAccessListRLP(items []RLPItem, txHash string) (*ParsedRawTx, error) {
	if len(items) != 11 {
		return nil, fmt.Errorf("eip-2930 tx requires 11 fields, got %d", len(items))
	}
	cid, err := items[0].AsUint64()
	if err != nil {
		return nil, err
	}
	nonce, err := items[1].AsUint64()
	if err != nil {
		return nil, err
	}
	gp, err := items[2].AsBigInt()
	if err != nil {
		return nil, err
	}
	gasLim, err := items[3].AsUint64()
	if err != nil {
		return nil, err
	}
	to, err := decodeOptionalTo(items[4])
	if err != nil {
		return nil, err
	}
	val, err := items[5].AsBigInt()
	if err != nil {
		return nil, err
	}
	if items[6].IsList || !items[7].IsList {
		return nil, fmt.Errorf("malformed eip-2930 data/accessList")
	}
	yp, err := items[8].AsUint64()
	if err != nil || yp > 1 {
		return nil, fmt.Errorf("invalid yParity in eip-2930 tx")
	}
	r, err := items[9].AsBigInt()
	if err != nil {
		return nil, err
	}
	s, err := items[10].AsBigInt()
	if err != nil {
		return nil, err
	}

	sigHash := Keccak256([]byte{TxTypeAccessList}, reencodeUnsignedList(items[:8]))
	from, err := RecoverAddress(sigHash, r, s, uint8(yp))
	if err != nil {
		return nil, err
	}
	return &ParsedRawTx{
		Type:                 TxTypeAccessList,
		ChainID:              cid,
		Nonce:                nonce,
		GasLimit:             gasLim,
		GasPrice:             gp,
		MaxFeePerGas:         gp,
		MaxPriorityFeePerGas: gp,
		To:                   to,
		Value:                val,
		Data:                 items[6].Bytes,
		From:                 from,
		TxHash:               txHash,
	}, nil
}

func parseSetCode7702RLP(items []RLPItem, txHash string) (*ParsedRawTx, error) {
	if len(items) != 13 {
		return nil, fmt.Errorf("eip-7702 tx requires 13 fields, got %d", len(items))
	}
	cid, err := items[0].AsUint64()
	if err != nil {
		return nil, err
	}
	nonce, err := items[1].AsUint64()
	if err != nil {
		return nil, err
	}
	prio, err := items[2].AsBigInt()
	if err != nil {
		return nil, err
	}
	maxFee, err := items[3].AsBigInt()
	if err != nil {
		return nil, err
	}
	gasLim, err := items[4].AsUint64()
	if err != nil {
		return nil, err
	}
	to, err := decodeOptionalTo(items[5])
	if err != nil {
		return nil, err
	}
	val, err := items[6].AsBigInt()
	if err != nil {
		return nil, err
	}
	if items[7].IsList || !items[8].IsList || !items[9].IsList {
		return nil, fmt.Errorf("malformed eip-7702 payload lists")
	}

	var auths []EIP7702Auth
	for _, aItem := range items[9].List {
		if !aItem.IsList || len(aItem.List) != 6 {
			return nil, fmt.Errorf("malformed eip-7702 authorization tuple")
		}
		acid, err := aItem.List[0].AsUint64()
		if err != nil {
			return nil, err
		}
		aAddr, err := decodeOptionalTo(aItem.List[1])
		if err != nil {
			return nil, err
		}
		anonce, err := aItem.List[2].AsUint64()
		if err != nil {
			return nil, err
		}
		ayp, err := aItem.List[3].AsUint64()
		if err != nil || ayp > 1 {
			return nil, fmt.Errorf("invalid auth yParity")
		}
		ar, err := aItem.List[4].AsBigInt()
		if err != nil {
			return nil, err
		}
		as, err := aItem.List[5].AsBigInt()
		if err != nil {
			return nil, err
		}
		auths = append(auths, EIP7702Auth{
			ChainID: acid,
			Address: aAddr,
			Nonce:   anonce,
			YParity: uint8(ayp),
			R:       "0x" + ar.Text(16),
			S:       "0x" + as.Text(16),
		})
	}

	yp, err := items[10].AsUint64()
	if err != nil || yp > 1 {
		return nil, fmt.Errorf("invalid yParity in eip-7702 tx")
	}
	r, err := items[11].AsBigInt()
	if err != nil {
		return nil, err
	}
	s, err := items[12].AsBigInt()
	if err != nil {
		return nil, err
	}

	sigHash := Keccak256([]byte{TxTypeSetCode}, reencodeUnsignedList(items[:10]))
	from, err := RecoverAddress(sigHash, r, s, uint8(yp))
	if err != nil {
		return nil, err
	}
	return &ParsedRawTx{
		Type:                 TxTypeSetCode,
		ChainID:              cid,
		Nonce:                nonce,
		GasLimit:             gasLim,
		MaxPriorityFeePerGas: prio,
		MaxFeePerGas:         maxFee,
		To:                   to,
		Value:                val,
		Data:                 items[7].Bytes,
		Authorizations:       auths,
		From:                 from,
		TxHash:               txHash,
	}, nil
}

func parseLegacyRLP(items []RLPItem, txHash string) (*ParsedRawTx, error) {
	nonce, err := items[0].AsUint64()
	if err != nil {
		return nil, err
	}
	gp, err := items[1].AsBigInt()
	if err != nil {
		return nil, err
	}
	gasLim, err := items[2].AsUint64()
	if err != nil {
		return nil, err
	}
	to, err := decodeOptionalTo(items[3])
	if err != nil {
		return nil, err
	}
	val, err := items[4].AsBigInt()
	if err != nil {
		return nil, err
	}
	if items[5].IsList {
		return nil, fmt.Errorf("legacy tx data cannot be list")
	}
	vVal, err := items[6].AsUint64()
	if err != nil {
		return nil, err
	}
	r, err := items[7].AsBigInt()
	if err != nil {
		return nil, err
	}
	s, err := items[8].AsBigInt()
	if err != nil {
		return nil, err
	}

	var (
		chainID uint64
		yParity uint8
		sigHash [32]byte
	)
	if vVal == 27 || vVal == 28 {
		yParity = uint8(vVal - 27)
		sigHash = Keccak256(reencodeUnsignedList(items[:6]))
	} else if vVal >= 35 {
		chainID = (vVal - 35) / 2
		yParity = uint8((vVal - 35) % 2)
		unsigned := make([][]byte, 0, 9)
		for i := 0; i < 6; i++ {
			unsigned = append(unsigned, reencodeItem(items[i]))
		}
		unsigned = append(unsigned, RLPEncodeUint64(chainID), []byte{0x80}, []byte{0x80})
		sigHash = Keccak256(RLPEncodeList(unsigned...))
	} else {
		return nil, fmt.Errorf("invalid legacy v value %d", vVal)
	}

	from, err := RecoverAddress(sigHash, r, s, yParity)
	if err != nil {
		return nil, err
	}
	return &ParsedRawTx{
		Type:                 TxTypeLegacy,
		ChainID:              chainID,
		Nonce:                nonce,
		GasLimit:             gasLim,
		GasPrice:             gp,
		MaxFeePerGas:         gp,
		MaxPriorityFeePerGas: gp,
		To:                   to,
		Value:                val,
		Data:                 items[5].Bytes,
		From:                 from,
		TxHash:               txHash,
	}, nil
}
