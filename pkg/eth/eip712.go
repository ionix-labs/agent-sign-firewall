package eth

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

// TypedDataField represents one field in an EIP-712 struct definition.
type TypedDataField struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// TypedData models a standard EIP-712 eth_signTypedData_v4 JSON payload.
type TypedData struct {
	Types       map[string][]TypedDataField `json:"types"`
	PrimaryType string                      `json:"primaryType"`
	Domain      map[string]any              `json:"domain"`
	Message     map[string]any              `json:"message"`
}

// RejectDuplicateJSONKeys recursively parses JSON via json.Decoder and rejects any object containing duplicate keys.
func RejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := checkJSONValue(dec); err != nil {
		return err
	}
	// Ensure no trailing non-whitespace tokens
	if tok, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("json: unexpected trailing token %v", tok)
	}
	return nil
}

func checkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kTok.(string)
			if !ok {
				return fmt.Errorf("json: expected string object key, got %T", kTok)
			}
			if seen[key] {
				return fmt.Errorf("json: duplicate object key %q rejected (anti-smuggling)", key)
			}
			seen[key] = true
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return fmt.Errorf("json: expected closing '}'")
		}
	case '[':
		for dec.More() {
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return fmt.Errorf("json: expected closing ']'")
		}
	}
	return nil
}

// ParseTypedData parses an EIP-712 JSON payload while strictly rejecting duplicate JSON keys.
func ParseTypedData(raw []byte) (*TypedData, error) {
	if err := RejectDuplicateJSONKeys(raw); err != nil {
		return nil, fmt.Errorf("eip712 json check: %w", err)
	}
	var td TypedData
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&td); err != nil {
		return nil, fmt.Errorf("eip712 unmarshal: %w", err)
	}
	if td.PrimaryType == "" || len(td.Types) == 0 {
		return nil, fmt.Errorf("eip712: missing primaryType or types")
	}
	if _, ok := td.Types["EIP712Domain"]; !ok {
		return nil, fmt.Errorf("eip712: types.EIP712Domain definition is mandatory")
	}
	if _, ok := td.Types[td.PrimaryType]; !ok {
		return nil, fmt.Errorf("eip712: primaryType %q missing from types map", td.PrimaryType)
	}
	return &td, nil
}

// DomainChainIDAndContract validates that EIP712Domain explicitly binds both chainId and verifyingContract,
// and returns their canonical values.
func (td *TypedData) DomainChainIDAndContract() (uint64, string, error) {
	domFields := td.Types["EIP712Domain"]
	hasChainID := false
	hasContract := false
	for _, f := range domFields {
		if f.Name == "chainId" && f.Type == "uint256" {
			hasChainID = true
		}
		if f.Name == "verifyingContract" && f.Type == "address" {
			hasContract = true
		}
	}
	if !hasChainID || !hasContract {
		return 0, "", fmt.Errorf("eip712: EIP712Domain must explicitly include uint256 chainId and address verifyingContract")
	}
	rawCID, ok := td.Domain["chainId"]
	if !ok {
		return 0, "", fmt.Errorf("eip712: domain.chainId is missing")
	}
	cidBig, err := coerceBigInt(rawCID)
	if err != nil || !cidBig.IsUint64() || cidBig.Uint64() == 0 {
		return 0, "", fmt.Errorf("eip712: invalid domain.chainId %v", rawCID)
	}

	rawVC, ok := td.Domain["verifyingContract"]
	if !ok {
		return 0, "", fmt.Errorf("eip712: domain.verifyingContract is missing")
	}
	vcStr, ok := rawVC.(string)
	if !ok {
		return 0, "", fmt.Errorf("eip712: domain.verifyingContract must be string")
	}
	vc20, err := ParseExactAddress20(vcStr)
	if err != nil {
		return 0, "", fmt.Errorf("eip712: invalid verifyingContract: %w", err)
	}
	return cidBig.Uint64(), "0x" + hex.EncodeToString(vc20[:]), nil
}

// EIP3009AuthClaims holds validated fields extracted from an EIP-3009 authorization.
type EIP3009AuthClaims struct {
	From        string
	To          string
	Value       *big.Int
	ValidAfter  uint64
	ValidBefore uint64
	NonceHex    string
}

// ValidateCanonicalEIP3009 enforces exact 6-field EIP-3009 TransferWithAuthorization / ReceiveWithAuthorization schema
// and extracts its typed values.
func (td *TypedData) ValidateCanonicalEIP3009() (*EIP3009AuthClaims, error) {
	if td.PrimaryType != "TransferWithAuthorization" && td.PrimaryType != "ReceiveWithAuthorization" {
		return nil, fmt.Errorf("not an EIP-3009 primaryType: %q", td.PrimaryType)
	}
	expected := []TypedDataField{
		{Name: "from", Type: "address"},
		{Name: "to", Type: "address"},
		{Name: "value", Type: "uint256"},
		{Name: "validAfter", Type: "uint256"},
		{Name: "validBefore", Type: "uint256"},
		{Name: "nonce", Type: "bytes32"},
	}
	got := td.Types[td.PrimaryType]
	if len(got) != len(expected) {
		return nil, fmt.Errorf("eip3009 schema mismatch: expected 6 fields, got %d", len(got))
	}
	for i := range expected {
		if got[i].Name != expected[i].Name || got[i].Type != expected[i].Type {
			return nil, fmt.Errorf("eip3009 schema field[%d] mismatch: got (%s %s), expected (%s %s)",
				i, got[i].Type, got[i].Name, expected[i].Type, expected[i].Name)
		}
	}

	fromStr, _ := td.Message["from"].(string)
	from20, err := ParseExactAddress20(fromStr)
	if err != nil {
		return nil, fmt.Errorf("eip3009 invalid from: %w", err)
	}
	toStr, _ := td.Message["to"].(string)
	to20, err := ParseExactAddress20(toStr)
	if err != nil {
		return nil, fmt.Errorf("eip3009 invalid to: %w", err)
	}
	val, err := coerceBigInt(td.Message["value"])
	if err != nil || val.Sign() < 0 {
		return nil, fmt.Errorf("eip3009 invalid value: %v", err)
	}
	va, err := coerceBigInt(td.Message["validAfter"])
	if err != nil || !va.IsUint64() {
		return nil, fmt.Errorf("eip3009 invalid validAfter")
	}
	vb, err := coerceBigInt(td.Message["validBefore"])
	if err != nil || !vb.IsUint64() {
		return nil, fmt.Errorf("eip3009 invalid validBefore")
	}
	nonceStr, _ := td.Message["nonce"].(string)
	nb, err := ParseHexBytes(nonceStr)
	if err != nil || len(nb) != 32 {
		return nil, fmt.Errorf("eip3009 nonce must be exact 32-byte 0x hex string")
	}

	return &EIP3009AuthClaims{
		From:        "0x" + hex.EncodeToString(from20[:]),
		To:          "0x" + hex.EncodeToString(to20[:]),
		Value:       val,
		ValidAfter:  va.Uint64(),
		ValidBefore: vb.Uint64(),
		NonceHex:    "0x" + hex.EncodeToString(nb),
	}, nil
}

// SignHash computes the canonical EIP-712 signing digest: keccak256("\x19\x01" || domainSeparator || hashStruct(primaryType, message)).
func (td *TypedData) SignHash() ([32]byte, error) {
	var zero [32]byte
	domSep, err := td.HashStruct("EIP712Domain", td.Domain)
	if err != nil {
		return zero, fmt.Errorf("hash EIP712Domain: %w", err)
	}
	msgHash, err := td.HashStruct(td.PrimaryType, td.Message)
	if err != nil {
		return zero, fmt.Errorf("hash %s: %w", td.PrimaryType, err)
	}
	return Keccak256([]byte{0x19, 0x01}, domSep[:], msgHash[:]), nil
}

// EncodeType builds the canonical EIP-712 type string: Primary(t1 n1,t2 n2...)ReferencedA(...)ReferencedB(...).
func (td *TypedData) EncodeType(primary string) (string, error) {
	if _, ok := td.Types[primary]; !ok {
		return "", fmt.Errorf("eip712: unknown struct type %q", primary)
	}
	deps := make(map[string]bool)
	if err := td.collectDeps(primary, deps); err != nil {
		return "", err
	}
	delete(deps, primary)
	sortedDeps := make([]string, 0, len(deps))
	for d := range deps {
		sortedDeps = append(sortedDeps, d)
	}
	sort.Strings(sortedDeps)

	ordered := append([]string{primary}, sortedDeps...)
	var sb strings.Builder
	for _, tName := range ordered {
		fList := td.Types[tName]
		sb.WriteString(tName)
		sb.WriteByte('(')
		for i, f := range fList {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(f.Type)
			sb.WriteByte(' ')
			sb.WriteString(f.Name)
		}
		sb.WriteByte(')')
	}
	return sb.String(), nil
}

func (td *TypedData) collectDeps(tName string, visited map[string]bool) error {
	base := stripArraySuffix(tName)
	fields, ok := td.Types[base]
	if !ok {
		return nil
	}
	if visited[base] {
		return nil
	}
	visited[base] = true
	for _, f := range fields {
		depBase := stripArraySuffix(f.Type)
		if _, isStruct := td.Types[depBase]; isStruct {
			if err := td.collectDeps(depBase, visited); err != nil {
				return err
			}
		}
	}
	return nil
}

func stripArraySuffix(t string) string {
	if idx := strings.IndexByte(t, '['); idx != -1 {
		return t[:idx]
	}
	return t
}

// HashStruct computes keccak256(typeHash || encodeData(typeName, data)).
func (td *TypedData) HashStruct(typeName string, data map[string]any) ([32]byte, error) {
	var zero [32]byte
	encType, err := td.EncodeType(typeName)
	if err != nil {
		return zero, err
	}
	typeHash := Keccak256([]byte(encType))
	fields := td.Types[typeName]

	buf := make([]byte, 0, 32*(1+len(fields)))
	buf = append(buf, typeHash[:]...)

	for _, f := range fields {
		val, exists := data[f.Name]
		if !exists || val == nil {
			return zero, fmt.Errorf("eip712: missing required field %s.%s", typeName, f.Name)
		}
		word, err := td.encodeFieldValue(f.Type, val)
		if err != nil {
			return zero, fmt.Errorf("eip712 field %s.%s (%s): %w", typeName, f.Name, f.Type, err)
		}
		buf = append(buf, word[:]...)
	}
	return Keccak256(buf), nil
}

func (td *TypedData) encodeFieldValue(fieldType string, val any) ([32]byte, error) {
	var word [32]byte

	// 1. Array types: T[] or T[N]
	if bracket := strings.LastIndexByte(fieldType, '['); bracket != -1 && strings.HasSuffix(fieldType, "]") {
		elemType := fieldType[:bracket]
		sizeSpec := fieldType[bracket+1 : len(fieldType)-1]
		arr, ok := val.([]any)
		if !ok {
			return word, fmt.Errorf("expected array value, got %T", val)
		}
		if sizeSpec != "" {
			n, err := strconv.Atoi(sizeSpec)
			if err != nil || len(arr) != n {
				return word, fmt.Errorf("fixed array length mismatch: expected %s, got %d", sizeSpec, len(arr))
			}
		}
		concat := make([]byte, 0, 32*len(arr))
		for i, item := range arr {
			ew, err := td.encodeFieldValue(elemType, item)
			if err != nil {
				return word, fmt.Errorf("index %d: %w", i, err)
			}
			concat = append(concat, ew[:]...)
		}
		return Keccak256(concat), nil
	}

	// 2. Custom struct type
	if _, isStruct := td.Types[fieldType]; isStruct {
		m, ok := val.(map[string]any)
		if !ok {
			return word, fmt.Errorf("expected object for struct %s, got %T", fieldType, val)
		}
		return td.HashStruct(fieldType, m)
	}

	// 3. Dynamic atomic types: string, bytes
	switch fieldType {
	case "string":
		s, ok := val.(string)
		if !ok {
			return word, fmt.Errorf("expected string, got %T", val)
		}
		return Keccak256([]byte(s)), nil

	case "bytes":
		s, ok := val.(string)
		if !ok {
			return word, fmt.Errorf("expected 0x hex string for bytes, got %T", val)
		}
		b, err := ParseHexBytes(s)
		if err != nil {
			return word, err
		}
		return Keccak256(b), nil

	case "bool":
		switch b := val.(type) {
		case bool:
			if b {
				word[31] = 1
			}
			return word, nil
		default:
			return word, fmt.Errorf("expected bool, got %T", val)
		}

	case "address":
		s, ok := val.(string)
		if !ok {
			return word, fmt.Errorf("expected address string, got %T", val)
		}
		a20, err := ParseExactAddress20(s)
		if err != nil {
			return word, err
		}
		copy(word[12:], a20[:])
		return word, nil
	}

	// 4. bytes1 .. bytes32 (right-padded in EIP-712)
	if strings.HasPrefix(fieldType, "bytes") {
		n, err := strconv.Atoi(strings.TrimPrefix(fieldType, "bytes"))
		if err != nil || n < 1 || n > 32 {
			return word, fmt.Errorf("unsupported bytes type %q", fieldType)
		}
		s, ok := val.(string)
		if !ok {
			return word, fmt.Errorf("expected hex string for %s, got %T", fieldType, val)
		}
		b, err := ParseHexBytes(s)
		if err != nil || len(b) != n {
			return word, fmt.Errorf("expected exact %d bytes for %s, got %d", n, fieldType, len(b))
		}
		copy(word[:n], b)
		return word, nil
	}

	// 5. uint8..uint256
	if strings.HasPrefix(fieldType, "uint") {
		bits := 256
		if fieldType != "uint" {
			b, err := strconv.Atoi(strings.TrimPrefix(fieldType, "uint"))
			if err != nil || b < 8 || b > 256 || b%8 != 0 {
				return word, fmt.Errorf("unsupported uint type %q", fieldType)
			}
			bits = b
		}
		bi, err := coerceBigInt(val)
		if err != nil || bi.Sign() < 0 || bi.BitLen() > bits {
			return word, fmt.Errorf("invalid %s value %v", fieldType, val)
		}
		b := bi.Bytes()
		copy(word[32-len(b):], b)
		return word, nil
	}

	// 6. int8..int256 (two's complement 256-bit word)
	if strings.HasPrefix(fieldType, "int") {
		bits := 256
		if fieldType != "int" {
			b, err := strconv.Atoi(strings.TrimPrefix(fieldType, "int"))
			if err != nil || b < 8 || b > 256 || b%8 != 0 {
				return word, fmt.Errorf("unsupported int type %q", fieldType)
			}
			bits = b
		}
		bi, err := coerceBigInt(val)
		if err != nil {
			return word, err
		}
		minVal := new(big.Int).Neg(new(big.Int).Lsh(big.NewInt(1), uint(bits-1)))
		maxVal := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(bits-1)), big.NewInt(1))
		if bi.Cmp(minVal) < 0 || bi.Cmp(maxVal) > 0 {
			return word, fmt.Errorf("int%d overflow: %s", bits, bi.String())
		}
		if bi.Sign() < 0 {
			two256 := new(big.Int).Lsh(big.NewInt(1), 256)
			bi = new(big.Int).Add(two256, bi)
		}
		b := bi.Bytes()
		copy(word[32-len(b):], b)
		return word, nil
	}

	return word, fmt.Errorf("unsupported EIP-712 atomic type %q", fieldType)
}

func coerceBigInt(v any) (*big.Int, error) {
	switch x := v.(type) {
	case *big.Int:
		if x == nil {
			return nil, fmt.Errorf("nil *big.Int")
		}
		return new(big.Int).Set(x), nil
	case json.Number:
		return parseStringBigInt(x.String())
	case string:
		return parseStringBigInt(x)
	case int:
		return big.NewInt(int64(x)), nil
	case int64:
		return big.NewInt(x), nil
	case uint64:
		return new(big.Int).SetUint64(x), nil
	default:
		// Floating-point numbers (float32/float64) are strictly rejected to prevent precision loss or int64 overflow (HIGH-05)
		return nil, fmt.Errorf("cannot convert %T to exact big.Int (floats forbidden)", v)
	}
}

func parseStringBigInt(s string) (*big.Int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty integer string")
	}
	bi := new(big.Int)
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		if _, ok := bi.SetString(s[2:], 16); !ok {
			return nil, fmt.Errorf("invalid hex big.Int %q", s)
		}
		return bi, nil
	}
	if _, ok := bi.SetString(s, 10); !ok {
		return nil, fmt.Errorf("invalid decimal big.Int %q", s)
	}
	return bi, nil
}
