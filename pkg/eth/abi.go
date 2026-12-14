package eth

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
)

// Standard 4-byte function selectors (lowercase 0x-prefixed).
const (
	SelectorERC20Transfer          = "0xa9059cbb" // transfer(address,uint256)
	SelectorERC20TransferFrom      = "0x23b872dd" // transferFrom(address,address,uint256)
	SelectorERC20Approve           = "0x095ea7b3" // approve(address,uint256) (also ERC721 approve(address,uint256))
	SelectorERC20IncreaseAllowance = "0x39509351" // increaseAllowance(address,uint256)
	SelectorERC721SetApprovalAll   = "0xa22cb465" // setApprovalForAll(address,bool)
	SelectorERC2612Permit          = "0xd505accf" // permit(address,address,uint256,uint256,uint8,bytes32,bytes32)
	SelectorPermit2Approve         = "0x87517c45" // approve(address,address,uint160,uint48)
	SelectorPermit2TransferFrom    = "0x36c78516" // transferFrom(address,address,uint160,address)
	SelectorWETHDeposit            = "0xd0e30db0" // deposit()
	SelectorWETHWithdraw           = "0x2e1a7d4d" // withdraw(uint256)
)

// Standard event topic0 hashes (lowercase 0x-prefixed).
const (
	TopicTransfer = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef" // Transfer(address,address,uint256)
	TopicApproval = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925" // Approval(address,address,uint256)
)

var (
	// TwoPow255 is the threshold at or above which an ERC-20 allowance is classified as unlimited (>= 2^255).
	TwoPow255 = new(big.Int).Lsh(big.NewInt(1), 255)
)

// CallKind categorizes a decoded contract call for policy inspection.
type CallKind string

const (
	CallKindNativeTransfer      CallKind = "native_transfer"
	CallKindERC20Transfer       CallKind = "erc20_transfer"
	CallKindERC20TransferFrom   CallKind = "erc20_transfer_from"
	CallKindERC20Approve        CallKind = "erc20_approve"
	CallKindERC721SetApproval   CallKind = "erc721_set_approval_for_all"
	CallKindOnchainPermit       CallKind = "onchain_permit"
	CallKindWETHDeposit         CallKind = "weth_deposit"
	CallKindWETHWithdraw        CallKind = "weth_withdraw"
	CallKindUnknownContractCall CallKind = "contract_call"
)

// DecodedCall represents the strict security-relevant breakdown of transaction calldata.
type DecodedCall struct {
	Kind         CallKind `json:"kind"`
	Selector     string   `json:"selector,omitempty"`
	From         string   `json:"from,omitempty"`
	SpenderOrTo  string   `json:"spenderOrTo,omitempty"`
	TokenAddress string   `json:"tokenAddress,omitempty"` // For Permit2 where token is an argument
	Amount       *big.Int `json:"amount,omitempty"`
	ApprovedBool bool     `json:"approvedBool,omitempty"`
	IsUnlimited  bool     `json:"isUnlimited,omitempty"`
	HumanSummary string   `json:"humanSummary"`
}

// StrictABIAddress extracts a 20-byte address from a 32-byte ABI word, failing closed if the
// upper 12 padding bytes are not strictly zero (defends against dirty high-bit address smuggling).
func StrictABIAddress(word32 []byte) (string, error) {
	if len(word32) != 32 {
		return "", fmt.Errorf("abi: expected 32-byte word, got %d", len(word32))
	}
	for i := 0; i < 12; i++ {
		if word32[i] != 0 {
			return "", fmt.Errorf("abi: non-zero upper padding byte at offset %d in address word", i)
		}
	}
	return "0x" + hex.EncodeToString(word32[12:32]), nil
}

// StrictABIBool extracts a boolean from a 32-byte ABI word, failing closed on any value other than 0 or 1.
func StrictABIBool(word32 []byte) (bool, error) {
	if len(word32) != 32 {
		return false, fmt.Errorf("abi: expected 32-byte bool word")
	}
	for i := 0; i < 31; i++ {
		if word32[i] != 0 {
			return false, fmt.Errorf("abi: invalid non-zero padding in bool word")
		}
	}
	switch word32[31] {
	case 0:
		return false, nil
	case 1:
		return true, nil
	default:
		return false, fmt.Errorf("abi: invalid bool byte 0x%02x", word32[31])
	}
}

// DecodeCalldata strictly decodes security-critical selectors.
// Enforces exact canonical byte length (no truncated words AND no extra trailing hook/smuggled bytes, CRIT-03).
func DecodeCalldata(target string, value *big.Int, data []byte) (*DecodedCall, error) {
	if value == nil {
		value = big.NewInt(0)
	}
	if len(data) == 0 {
		return &DecodedCall{
			Kind:         CallKindNativeTransfer,
			SpenderOrTo:  strings.ToLower(target),
			Amount:       new(big.Int).Set(value),
			HumanSummary: fmt.Sprintf("Native transfer %s wei -> %s", value.String(), target),
		}, nil
	}
	if len(data) < 4 {
		return nil, fmt.Errorf("abi: malformed short calldata (%d bytes < 4-byte selector)", len(data))
	}

	sel := "0x" + hex.EncodeToString(data[:4])
	args := data[4:]

	switch sel {
	case SelectorERC20Transfer:
		if len(args) != 64 {
			return nil, fmt.Errorf("abi: non-canonical transfer(address,uint256) argument length (%d bytes, want exact 64)", len(args))
		}
		to, err := StrictABIAddress(args[0:32])
		if err != nil {
			return nil, err
		}
		amt := new(big.Int).SetBytes(args[32:64])
		return &DecodedCall{
			Kind:         CallKindERC20Transfer,
			Selector:     sel,
			SpenderOrTo:  to,
			Amount:       amt,
			HumanSummary: fmt.Sprintf("ERC20.transfer(to=%s, amount=%s) on %s", to, amt.String(), target),
		}, nil

	case SelectorERC20TransferFrom:
		if len(args) != 96 {
			return nil, fmt.Errorf("abi: non-canonical transferFrom(address,address,uint256) argument length (%d bytes, want exact 96)", len(args))
		}
		from, err := StrictABIAddress(args[0:32])
		if err != nil {
			return nil, err
		}
		to, err := StrictABIAddress(args[32:64])
		if err != nil {
			return nil, err
		}
		amt := new(big.Int).SetBytes(args[64:96])
		return &DecodedCall{
			Kind:         CallKindERC20TransferFrom,
			Selector:     sel,
			From:         from,
			SpenderOrTo:  to,
			Amount:       amt,
			HumanSummary: fmt.Sprintf("ERC20.transferFrom(from=%s, to=%s, amount=%s) on %s", from, to, amt.String(), target),
		}, nil

	case SelectorERC20Approve, SelectorERC20IncreaseAllowance:
		if len(args) != 64 {
			return nil, fmt.Errorf("abi: non-canonical approve/increaseAllowance argument length (%d bytes, want exact 64)", len(args))
		}
		spender, err := StrictABIAddress(args[0:32])
		if err != nil {
			return nil, err
		}
		amt := new(big.Int).SetBytes(args[32:64])
		unlim := amt.Cmp(TwoPow255) >= 0
		fnName := "approve"
		if sel == SelectorERC20IncreaseAllowance {
			fnName = "increaseAllowance"
		}
		return &DecodedCall{
			Kind:         CallKindERC20Approve,
			Selector:     sel,
			SpenderOrTo:  spender,
			Amount:       amt,
			IsUnlimited:  unlim,
			HumanSummary: fmt.Sprintf("ERC20.%s(spender=%s, amount=%s, unlimited=%v) on %s", fnName, spender, amt.String(), unlim, target),
		}, nil

	case SelectorERC721SetApprovalAll:
		if len(args) != 64 {
			return nil, fmt.Errorf("abi: non-canonical setApprovalForAll argument length (%d bytes, want exact 64)", len(args))
		}
		op, err := StrictABIAddress(args[0:32])
		if err != nil {
			return nil, err
		}
		approved, err := StrictABIBool(args[32:64])
		if err != nil {
			return nil, err
		}
		return &DecodedCall{
			Kind:         CallKindERC721SetApproval,
			Selector:     sel,
			SpenderOrTo:  op,
			ApprovedBool: approved,
			IsUnlimited:  approved,
			HumanSummary: fmt.Sprintf("ERC721.setApprovalForAll(operator=%s, approved=%v) on %s", op, approved, target),
		}, nil

	case SelectorERC2612Permit:
		if len(args) != 224 {
			return nil, fmt.Errorf("abi: non-canonical ERC2612 permit argument length (%d bytes, want exact 224)", len(args))
		}
		owner, err := StrictABIAddress(args[0:32])
		if err != nil {
			return nil, err
		}
		spender, err := StrictABIAddress(args[32:64])
		if err != nil {
			return nil, err
		}
		amt := new(big.Int).SetBytes(args[64:96])
		return &DecodedCall{
			Kind:         CallKindOnchainPermit,
			Selector:     sel,
			From:         owner,
			SpenderOrTo:  spender,
			Amount:       amt,
			HumanSummary: fmt.Sprintf("On-chain ERC2612.permit(owner=%s, spender=%s) on %s", owner, spender, target),
		}, nil

	case SelectorPermit2Approve, SelectorPermit2TransferFrom:
		if len(args) != 128 {
			return nil, fmt.Errorf("abi: non-canonical Permit2 argument length (%d bytes, want exact 128)", len(args))
		}
		var from, spenderOrTo, tok string
		var amt *big.Int
		if sel == SelectorPermit2Approve {
			var err error
			tok, err = StrictABIAddress(args[0:32])
			if err != nil {
				return nil, err
			}
			spenderOrTo, err = StrictABIAddress(args[32:64])
			if err != nil {
				return nil, err
			}
			amt = new(big.Int).SetBytes(args[64:96])
		} else {
			var err error
			from, err = StrictABIAddress(args[0:32])
			if err != nil {
				return nil, err
			}
			spenderOrTo, err = StrictABIAddress(args[32:64])
			if err != nil {
				return nil, err
			}
			amt = new(big.Int).SetBytes(args[64:96])
			tok, err = StrictABIAddress(args[96:128])
			if err != nil {
				return nil, err
			}
		}
		return &DecodedCall{
			Kind:         CallKindOnchainPermit,
			Selector:     sel,
			From:         from,
			SpenderOrTo:  spenderOrTo,
			TokenAddress: tok,
			Amount:       amt,
			HumanSummary: fmt.Sprintf("On-chain Permit2 call (%s) on %s", sel, target),
		}, nil

	case SelectorWETHDeposit:
		if len(args) != 0 {
			return nil, fmt.Errorf("abi: non-canonical deposit() trailing arguments (%d bytes)", len(args))
		}
		return &DecodedCall{
			Kind:         CallKindWETHDeposit,
			Selector:     sel,
			Amount:       new(big.Int).Set(value),
			HumanSummary: fmt.Sprintf("WrappedNative.deposit(value=%s wei) on %s", value.String(), target),
		}, nil

	case SelectorWETHWithdraw:
		if len(args) != 32 {
			return nil, fmt.Errorf("abi: non-canonical withdraw(uint256) argument length (%d bytes, want exact 32)", len(args))
		}
		amt := new(big.Int).SetBytes(args[0:32])
		return &DecodedCall{
			Kind:         CallKindWETHWithdraw,
			Selector:     sel,
			Amount:       amt,
			HumanSummary: fmt.Sprintf("WrappedNative.withdraw(amount=%s) on %s", amt.String(), target),
		}, nil

	default:
		return &DecodedCall{
			Kind:         CallKindUnknownContractCall,
			Selector:     sel,
			SpenderOrTo:  strings.ToLower(target),
			Amount:       new(big.Int).Set(value),
			HumanSummary: fmt.Sprintf("Contract call %s on %s (value=%s wei)", sel, target, value.String()),
		}, nil
	}
}

// FormatTokenUnits formats a raw big.Int amount with given decimals for human-readable UI display.
func FormatTokenUnits(amount *big.Int, decimals uint8, symbol string) string {
	if amount == nil {
		return "0 " + symbol
	}
	if decimals == 0 {
		return amount.String() + " " + symbol
	}
	s := amount.String()
	d := int(decimals)
	if len(s) <= d {
		padded := strings.Repeat("0", d-len(s)) + s
		trimmed := strings.TrimRight(padded, "0")
		if trimmed == "" {
			return "0 " + symbol
		}
		return "0." + trimmed + " " + symbol
	}
	intPart := s[:len(s)-d]
	fracPart := strings.TrimRight(s[len(s)-d:], "0")
	if fracPart == "" {
		return intPart + " " + symbol
	}
	if len(fracPart) > 6 {
		fracPart = fracPart[:6]
	}
	return intPart + "." + fracPart + " " + symbol
}
