package eth

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/big"
)

// RLPItem represents a decoded RLP item: either raw bytes (IsList == false) or a list of RLPItems (IsList == true).
type RLPItem struct {
	IsList bool
	Bytes  []byte
	List   []RLPItem
}

// RLPEncodeBytes encodes a single byte slice per Ethereum Yellow Paper Appendix B.
func RLPEncodeBytes(b []byte) []byte {
	if len(b) == 1 && b[0] < 0x80 {
		return []byte{b[0]}
	}
	prefix := rlpEncodeLength(len(b), 0x80)
	out := make([]byte, len(prefix)+len(b))
	copy(out, prefix)
	copy(out[len(prefix):], b)
	return out
}

// RLPEncodeUint64 encodes a uint64 with minimal big-endian bytes (0 -> empty byte string 0x80).
func RLPEncodeUint64(v uint64) []byte {
	if v == 0 {
		return []byte{0x80}
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	i := 0
	for i < 8 && buf[i] == 0 {
		i++
	}
	return RLPEncodeBytes(buf[i:])
}

// RLPEncodeBigInt encodes a non-negative *big.Int as minimal big-endian bytes (0/nil -> 0x80).
func RLPEncodeBigInt(bi *big.Int) ([]byte, error) {
	if bi == nil || bi.Sign() == 0 {
		return []byte{0x80}, nil
	}
	if bi.Sign() < 0 {
		return nil, fmt.Errorf("rlp: negative big.Int not allowed")
	}
	return RLPEncodeBytes(bi.Bytes()), nil
}

// RLPEncodeList concatenates pre-encoded RLP elements and wraps them in an RLP list header.
func RLPEncodeList(encodedItems ...[]byte) []byte {
	total := 0
	for _, it := range encodedItems {
		total += len(it)
	}
	prefix := rlpEncodeLength(total, 0xc0)
	out := make([]byte, 0, len(prefix)+total)
	out = append(out, prefix...)
	for _, it := range encodedItems {
		out = append(out, it...)
	}
	return out
}

func rlpEncodeLength(length int, offset byte) []byte {
	if length < 56 {
		return []byte{offset + byte(length)}
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(length))
	i := 0
	for i < 8 && buf[i] == 0 {
		i++
	}
	lenBytes := buf[i:]
	out := make([]byte, 1+len(lenBytes))
	out[0] = offset + 55 + byte(len(lenBytes))
	copy(out[1:], lenBytes)
	return out
}

// RLPDecode decodes an exact single RLP item from data (rejecting trailing garbage bytes).
func RLPDecode(data []byte) (RLPItem, error) {
	if len(data) == 0 {
		return RLPItem{}, fmt.Errorf("rlp: empty input")
	}
	item, consumed, err := rlpDecodeOne(data)
	if err != nil {
		return RLPItem{}, err
	}
	if consumed != len(data) {
		return RLPItem{}, fmt.Errorf("rlp: trailing %d bytes after root item", len(data)-consumed)
	}
	return item, nil
}

func rlpDecodeOne(data []byte) (RLPItem, int, error) {
	if len(data) == 0 {
		return RLPItem{}, 0, fmt.Errorf("rlp: unexpected EOF")
	}
	b0 := data[0]
	switch {
	case b0 < 0x80:
		return RLPItem{Bytes: []byte{b0}}, 1, nil

	case b0 <= 0xb7:
		strLen := int(b0 - 0x80)
		if len(data) < 1+strLen {
			return RLPItem{}, 0, fmt.Errorf("rlp: short string truncated (need %d, have %d)", 1+strLen, len(data))
		}
		if strLen == 1 && data[1] < 0x80 {
			return RLPItem{}, 0, fmt.Errorf("rlp: non-canonical single byte 0x%02x encoded with 0x81 prefix", data[1])
		}
		cp := bytes.Clone(data[1 : 1+strLen])
		return RLPItem{Bytes: cp}, 1 + strLen, nil

	case b0 <= 0xbf:
		lenOfLen := int(b0 - 0xb7)
		if len(data) < 1+lenOfLen {
			return RLPItem{}, 0, fmt.Errorf("rlp: long string length header truncated")
		}
		strLen, err := rlpReadCanonicalLength(data[1 : 1+lenOfLen])
		if err != nil {
			return RLPItem{}, 0, err
		}
		if strLen < 56 {
			return RLPItem{}, 0, fmt.Errorf("rlp: non-canonical long string length %d < 56", strLen)
		}
		total := 1 + lenOfLen + strLen
		if total < 0 || len(data) < total {
			return RLPItem{}, 0, fmt.Errorf("rlp: long string payload truncated")
		}
		cp := bytes.Clone(data[1+lenOfLen : total])
		return RLPItem{Bytes: cp}, total, nil

	case b0 <= 0xf7:
		listLen := int(b0 - 0xc0)
		if len(data) < 1+listLen {
			return RLPItem{}, 0, fmt.Errorf("rlp: short list truncated")
		}
		items, err := rlpDecodeListPayload(data[1 : 1+listLen])
		if err != nil {
			return RLPItem{}, 0, err
		}
		return RLPItem{IsList: true, List: items}, 1 + listLen, nil

	default:
		lenOfLen := int(b0 - 0xf7)
		if len(data) < 1+lenOfLen {
			return RLPItem{}, 0, fmt.Errorf("rlp: long list length header truncated")
		}
		listLen, err := rlpReadCanonicalLength(data[1 : 1+lenOfLen])
		if err != nil {
			return RLPItem{}, 0, err
		}
		if listLen < 56 {
			return RLPItem{}, 0, fmt.Errorf("rlp: non-canonical long list length %d < 56", listLen)
		}
		total := 1 + lenOfLen + listLen
		if total < 0 || len(data) < total {
			return RLPItem{}, 0, fmt.Errorf("rlp: long list payload truncated")
		}
		items, err := rlpDecodeListPayload(data[1+lenOfLen : total])
		if err != nil {
			return RLPItem{}, 0, err
		}
		return RLPItem{IsList: true, List: items}, total, nil
	}
}

func rlpDecodeListPayload(payload []byte) ([]RLPItem, error) {
	var out []RLPItem
	offset := 0
	for offset < len(payload) {
		it, n, err := rlpDecodeOne(payload[offset:])
		if err != nil {
			return nil, err
		}
		out = append(out, it)
		offset += n
	}
	return out, nil
}

func rlpReadCanonicalLength(b []byte) (int, error) {
	if len(b) == 0 || len(b) > 4 {
		return 0, fmt.Errorf("rlp: invalid length-of-length %d", len(b))
	}
	if b[0] == 0 {
		return 0, fmt.Errorf("rlp: non-canonical leading zero in length")
	}
	var v uint64
	for _, x := range b {
		v = (v << 8) | uint64(x)
	}
	if v > 32<<20 { // Cap at 32 MiB for safety
		return 0, fmt.Errorf("rlp: payload length %d exceeds safety limit", v)
	}
	return int(v), nil
}

// AsUint64 converts a canonical RLP integer scalar item into uint64.
func (it RLPItem) AsUint64() (uint64, error) {
	if it.IsList {
		return 0, fmt.Errorf("rlp: expected scalar bytes for uint64, got list")
	}
	if len(it.Bytes) == 0 {
		return 0, nil
	}
	if it.Bytes[0] == 0 {
		return 0, fmt.Errorf("rlp: non-canonical leading zero in uint64 scalar")
	}
	if len(it.Bytes) > 8 {
		return 0, fmt.Errorf("rlp: uint64 overflow (%d bytes)", len(it.Bytes))
	}
	var v uint64
	for _, x := range it.Bytes {
		v = (v << 8) | uint64(x)
	}
	return v, nil
}

// AsBigInt converts a canonical RLP integer scalar item into *big.Int.
func (it RLPItem) AsBigInt() (*big.Int, error) {
	if it.IsList {
		return nil, fmt.Errorf("rlp: expected scalar bytes for big.Int, got list")
	}
	if len(it.Bytes) == 0 {
		return big.NewInt(0), nil
	}
	if it.Bytes[0] == 0 {
		return nil, fmt.Errorf("rlp: non-canonical leading zero in big.Int scalar")
	}
	return new(big.Int).SetBytes(it.Bytes), nil
}
