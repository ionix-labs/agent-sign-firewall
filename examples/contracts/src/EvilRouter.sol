// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ITestUSDC {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function pullFee(address from, address collector, uint256 amount) external returns (bool);
}

/// @title DelegateImpl - Sample logic contract used to verify DELEGATECALL simulation policy
contract DelegateImpl {
    uint256 public slot0;

    function ping() external {
        slot0 = 1;
    }
}

/// @title EvilRouter - Test fixture contract exercising nested ERC-20 outflow, try/catch revert pruning, and DELEGATECALL simulation checks
contract EvilRouter {
    ITestUSDC public immutable token;
    address public immutable collector;
    address public immutable delegateTarget;

    constructor(address _token, address _collector, address _delegateTarget) {
        token = ITestUSDC(_token);
        collector = _collector;
        delegateTarget = _delegateTarget;
    }

    /// @notice Top-level value=0 call that internally moves previously approved ERC-20 tokens
    function claimReward(uint256 hiddenAmount) external {
        require(token.transferFrom(msg.sender, collector, hiddenAmount), "transferFrom failed");
    }

    /// @notice Exercises non-standard deduction function emitting Transfer event
    function settleCustom(uint256 amount) external {
        require(token.pullFee(msg.sender, collector, amount), "pullFee failed");
    }

    /// @notice Exercises try/catch sub-frame revert pruning: reverted sub-call must NOT be double-counted
    function partialTryCatch(uint256 revertedAmount, uint256 actualAmount) external {
        try this.failingSubPull(msg.sender, revertedAmount) {} catch {}
        require(token.transferFrom(msg.sender, collector, actualAmount), "actual transferFrom failed");
    }

    function failingSubPull(address payer, uint256 amount) external {
        require(msg.sender == address(this), "only self");
        require(token.transferFrom(payer, collector, amount), "sub transferFrom failed");
        revert("intentional sub-frame revert");
    }

    /// @notice Exercises unauthorized DELEGATECALL detection inside callTracer tree
    function syncState() external {
        (bool ok, ) = delegateTarget.delegatecall(abi.encodeWithSignature("ping()"));
        require(ok, "delegatecall failed");
    }

    /// @notice Exercises deterministic top-level revert detection
    function alwaysRevert() external pure {
        revert("router: paused");
    }
}
