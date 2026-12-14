<div align="center">

# agent-sign-firewall (`asf`)

[![CI](https://github.com/ionix-labs/agent-sign-firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/ionix-labs/agent-sign-firewall/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Self-Hosted Deterministic Pre-Sign Policy Firewall & EIP-7702 Anti-Hijack Signer for AI Agents and Hot Wallets**

*Prompts are never a security boundary. Isolate private keys outside the LLM runtime, simulate every internal call frame before signing, and stop EIP-7702 sweepers, Permit phishing, and hidden `transferFrom` drains cold.*

`Go 1.25+` · `12.3 MB Single Binary (Zero CGo / Zero go-ethereum Bloat)` · `MCP 2026 + Ethereum JSON-RPC` · `Embedded Web Ops Console` · `100% Zero-Mock Live Anvil Prague E2E (-race)` · `MIT License`

</div>

---

## The Problem: Why 2026 Agent Wallets & Hot Wallets Keep Getting Drained

Autonomous AI agents (x402 micropayments, MCP tool-calling, DeFi bots) and team hot wallets settle on-chain where transactions are **irreversible**. Six real-world attack vectors repeatedly bypass conventional wallet wrappers and prompt guardrails:

1. **EIP-7702 Delegation Hijacking (Oct 29, 2026 $6.34B Hot-Wallet Incident Pattern)** — Attackers do not need to steal your private key. A single Type `0x04` authorization (`value = 0`, bypassing amount filters) or `eth_sign` digest signature implants a persistent 23-byte `0xef0100 || <sweeper>` delegation on the EOA—or turns a whitelisted recipient EOA into a malicious forwarding proxy.
2. **Indirect Prompt Injection & MCP Tool Poisoning** — Malicious webpage text, social feeds, or poisoned MCP tool schemas trick LLMs into calling transfer/approve tools. Any agent runtime holding a raw private key is one prompt away from total loss.
3. **Hidden Internal Outflows (`transferFrom` & `DELEGATECALL` Bypass)** — A top-level call to a whitelisted router has `value = 0` and innocent calldata, while an internal sub-call silently drains legacy ERC-20 allowances via `transferFrom` or executes an unauthorized `DELEGATECALL`.
4. **Unlimited Approvals & EIP-712 Offline Phishing (`Permit` / `Permit2`)** — Agents need controlled **EIP-3009 `TransferWithAuthorization`** for x402 stablecoin settlement, but signing `ERC-2612 Permit`, `Permit2`, or 10-year TTL authorizations hands attackers blank checks.
5. **Multi-Agent Race Drains, Gas Griefing & TOCTOU Drift** — Concurrent agents racing against a shared daily budget overshoot limits without ACID reservations; `gas = 30M * 500 gwei` burns native balance even when `value = 0`; and human approval queues without live re-simulation suffer Time-of-Check to Time-of-Use (TOCTOU) exploits.
6. **JSON-RPC Downgrade & Node Privilege Escape** — Blacklist-based RPC proxies leak `eth_signTypedData` (v1/v3), `wallet_sendCalls` (EIP-5792), or upstream `debug_*` / `admin_*` / `anvil_*` methods to compromised clients.

---

## Why `agent-sign-firewall`? (Comparison vs. Existing Stacks)

| Capability | Cloud Custodial MPC (`Turnkey` / `Privy` / `CDP`) | `Safe` + `Zodiac Roles` | **`agent-sign-firewall` (`asf`)** |
| :--- | :--- | :--- | :--- |
| **Custody & Vendor Lock-In** | Closed-source cloud SaaS; vendor holds key shares & bills per signature | Smart-contract account only; every policy edit costs on-chain gas | **100% Open-Source & Self-Hosted Single Binary**; keys never leave your host |
| **Protected Targets** | Vendor-provisioned wallets | Safe multisigs only | **Any existing EOA hot wallet, trading bot, viem/ethers app, or MCP AI Agent** |
| **EIP-7702 Live Defense** | Basic protocol flags | N/A for plain EOAs | **Triple Guard**: blocks Type `0x04` + live `eth_getCode(signer & to, "pending")` 23-byte `0xef0100` check |
| **Hidden Drain Accounting** | Mostly top-level calldata / allowlist rules | Top-level calldata only | **`debug_traceCall(callTracer, withLog=true)`** dual-source (CallTree + Event Logs) accounting + reverted sub-frame pruning |
| **Native MCP 2026 Security** | None | None | **Built-in MCP `stdio` + Stateless Streamable HTTP (`/mcp`)** with `Origin` DNS-rebinding block (`403`) & SHA-256 tool manifest pinning |
| **Ops UI & Tamper Audit** | Proprietary cloud dashboard | Safe web queue | **Embedded zero-build Web Console** + **Key-Anchored HMAC-SHA256 Audit Chain** (`asf audit verify --offline`) |

---

## Architecture & 8-Stage Fail-Closed Pipeline

```mermaid
flowchart TB
    subgraph Untrusted["Untrusted Agent & Application Runtime (ZERO PRIVATE KEY ACCESS)"]
        MCP_C["AI Agents / IDE Clients\n(MCP stdio or Streamable HTTP /mcp)"]
        RPC_C["Trading Bots / Wallet Backends\n(Standard Ethereum JSON-RPC)"]
    end

    subgraph ASF["agent-sign-firewall (Isolated Single Go Binary ~12.3 MB)"]
        GW["Fail-Closed Gateways (pkg/proxy & pkg/mcp)\n• Mandatory Constant-Time Token Auth on ALL calls\n• 17-Method Read-Only Allowlist · Origin 403 & Content-Type 415 Guards"]
        ENG["8-Stage Deterministic Firewall Engine (pkg/firewall)\n1. Kill Switch, Auth & Forbidden Client Nonce\n2. Blind-Sign & Downgrade Block (eth_sign / v1 / v3 / 7702-Auth)\n3. Live EIP-7702 Triple Guard (0x04 + 23B eth_getCode on Signer & Target)\n4. Chain Allowlist · No Deploy · Selector Gate · Gas Griefing Hard Caps\n5. Strict ABI Decode (Anti-Smuggling Padding · Approval & WETH Guards)\n6. EIP-712 Firewall (Anti-Dup-Key JSON · Permit Block · Canonical 6-Field EIP-3009)\n7. Pending-State EVM Trace Simulator (CallTree + Logs Dual Accounting · Revert Pruning)\n8. Per-Asset big.Int ACID Budget · Escalation Queue · Two-Phase Nonce Coordinator"]
        SGN["Isolated Signer (pkg/signer)\ndecred/secp256k1/v4 · RFC6979 Low-S\nscrypt + AES-256-GCM Keystore"]
        DB["bbolt ACID Store (pkg/store)\n• Rolling 24h Per-Asset Ledger\n• Anti-TOCTOU Approval Queue\n• HMAC-SHA256 Audit Log Chain"]
        ADM["Hardened Admin API & Embedded Web Console (pkg/admin)\nCSP + X-Frame-Options: DENY · Live Re-Verification Approve/Reject · Kill Switch"]
    end

    EVM["Upstream EVM Node\n(Ethereum / BNB Chain / Base / Arbitrum / Anvil Prague)"]

    MCP_C --> GW
    RPC_C --> GW
    GW --> ENG
    ADM --> ENG
    ENG -->|ALLOW| SGN
    ENG <-->|Reserve / Commit / Audit| DB
    SGN -->|Signed EIP-1559 / EIP-3009| EVM
    ENG -->|eth_call + debug_traceCall + eth_getCode| EVM
```

---

## Real Verification Output (100% Zero-Mock Against Live Foundry Anvil Prague)

Every test suite launches a **real `anvil --hardfork prague` EVM node**, compiles and deploys real Solidity contracts (`TestUSDC.sol` with on-chain EIP-3009 `ecrecover` and `EvilRouter.sol` with hidden internal `transferFrom`, `try/catch` sub-reverts, and unauthorized `DELEGATECALL`), and verifies real on-chain state transitions under Go's `-race` detector:

```console
$ go test -race -count=1 ./...
ok      github.com/ionix-labs/agent-sign-firewall/pkg/firewall   6.922s
ok      github.com/ionix-labs/agent-sign-firewall/pkg/mcp        5.987s
ok      github.com/ionix-labs/agent-sign-firewall/pkg/signer     8.136s
ok      github.com/ionix-labs/agent-sign-firewall/pkg/simulator  5.543s
ok      github.com/ionix-labs/agent-sign-firewall/pkg/store      4.829s
ok      github.com/ionix-labs/agent-sign-firewall/test/e2e       8.677s
```

---

## 60-Second Quick Start

### 1. Build the Single Binary (~12.3 MB, Zero CGo)
```bash
# Clone the repository and enter the directory
git clone https://github.com/ionix-labs/agent-sign-firewall.git
cd agent-sign-firewall

go build -o bin/asf ./cmd/asf
./bin/asf version
```

### 2. Create an Encrypted Keystore (`scrypt + AES-256-GCM`, Zero Plaintext Secrets in CLI History)
```bash
# Prompts interactively without terminal echo (or reads ASF_KEYSTORE_PASSWORD)
./bin/asf keygen --out ./data/signer.keystore.json

# Or import an existing hot-wallet key securely (hidden prompt or ASF_IMPORT_PRIVATE_KEY)
./bin/asf key import --out ./data/signer.keystore.json
```

### 3. Validate Policy & Start the Firewall Daemon
```bash
export ASF_UPSTREAM_RPC_URL="<your-evm-rpc-endpoint>"
export ASF_ADMIN_TOKEN="replace-with-strong-admin-token"
export ASF_AGENT1_TOKEN="replace-with-agent1-secret-token"
export ASF_AGENT2_TOKEN="replace-with-agent2-secret-token"

# Validate fail-closed policy invariants
./bin/asf --config examples/policy.yaml policy validate

# Launch JSON-RPC Proxy + MCP Streamable HTTP (/mcp) + Embedded Web Console
./bin/asf --config examples/policy.yaml --data-dir ./data serve
```

Startup performs three mandatory **Fail-Closed Boot Self-Checks** before accepting traffic:
1. Full **HMAC-SHA256 audit log chain verification** (aborts boot if a single byte on disk was tampered with);
2. Upstream `eth_chainId` alignment against `allowed_chain_ids`;
3. Live `eth_getCode(signer, "pending")` probe for unauthorized 23-byte `0xef0100` EIP-7702 delegations.

---

## Connecting AI Agents (MCP) & Existing Bots (JSON-RPC)

### Option A: Connect Claude / Cursor / Custom AI Agents via MCP
- **Stateless Streamable HTTP**: Point your MCP client to `/mcp` on `rpc_listen_addr` with header `Authorization: Bearer trading-agent-1:<token>`.
- **Local `stdio` Bridge Mode** (allows multiple IDE agents to share one running `asf serve` budget ledger and serialized nonce lock without `bbolt` file-lock contention):
  ```bash
  ./bin/asf --config examples/policy.yaml mcp-stdio --agent trading-agent-1 --mcp-url <rpc-gateway-url>/mcp
  ```
- **7 Pinned MCP Tools Exposed** (private key is never reachable):
  `wallet_info` · `policy_check` · `simulate_tx` · `request_transfer` · `request_contract_call` · `request_eip3009_auth` · `approval_status`

### Option B: Connect Any EVM SDK (`viem`, `ethers`, `cast`, Go/Python Bots) via JSON-RPC
Point your existing application's RPC URL to `rpc_listen_addr` with headers `X-Agent-ID: trading-agent-1` and `X-Agent-Token: <token>` (or `Authorization: Bearer trading-agent-1:<token>`):
- Safe `eth_sendTransaction` calls within `escalate_above` are simulated, accounted, signed with a serialized two-phase nonce, and broadcast automatically.
- High-value transfers between `escalate_above` and `hard_per_tx_limit` reserve budget atomically and return JSON-RPC error `-32020` with `approvalId` for human sign-off.
- All dangerous/blind/unlisted methods (`eth_sign`, `eth_signAuthorization`, `eth_signTypedData` v1/v3, `wallet_sendCalls`, Type `0x04`, `debug_*`, `admin_*`) are deterministically rejected with `-32010`.

---

## Operations CLI & Human-in-the-Loop Controls

Open the embedded Web Operations Console in your browser at `admin_listen_addr`, or manage everything from the CLI:

```bash
# List & approve/reject escalated high-value transactions (triggers full Stage 1-7 anti-TOCTOU live re-simulation!)
./bin/asf --config examples/policy.yaml approval list
./bin/asf --config examples/policy.yaml approval approve <approval-id>
./bin/asf --config examples/policy.yaml approval reject <approval-id> --reason "unexpected counterparty"

# Instant Emergency Kill Switch (global or per-agent, persisted across restarts)
./bin/asf --config examples/policy.yaml freeze --reason "incident investigation"
./bin/asf --config examples/policy.yaml freeze --agent trading-agent-1
./bin/asf --config examples/policy.yaml unfreeze

# Verify forward-secure ratcheted HMAC-SHA256 audit log integrity (online via daemon or --offline directly against stopped asf.db)
./bin/asf --config examples/policy.yaml audit list --limit 30
./bin/asf --config examples/policy.yaml audit verify
./bin/asf --config examples/policy.yaml --data-dir ./data audit verify --offline
```

---

## Threat Model & Trust Assumptions (V2.3 Architecture Hardening)

`agent-sign-firewall` explicitly addresses underlying EVM, network, and OS runtime boundaries rather than relying on implicit trust:

1. **Untrusted Upstream RPC Defense (Multi-RPC Quorum Consensus)** — Configure `upstream_rpc_urls` (or per-chain `chain_rpcs`) across 2-of-2 / 2-of-3 heterogeneous providers. `eth_chainId`, `eth_getCode("pending")` (on signer, top-level target, and every internal sub-call target), and `debug_traceCall(callTracer, withLog=true)` execute in parallel across replicas; any bytecode or asset-outflow discrepancy triggers an immediate fail-closed `RULE_RPC_QUORUM_MISMATCH` circuit break.
2. **Simulation-to-Execution Mempool Drift (Private Orderflow Split)** — Pre-sign trace simulation reflects `"pending"` block state. To prevent public-mempool sandwich front-running from mutating router storage slots between simulation and block inclusion, configure `broadcast_rpc_url` / `chain_broadcast_rpcs` to route signed transactions exclusively through private orderflow endpoints (Flashbots Protect, BNB Puissant, 48Club, or TEE gateways).
3. **Key Isolation, `SignerBackend` Abstraction & Forward-Secure Ratcheting Audit Logs** — Private key curve validation operates on fixed 32-byte slices with zero `math/big` heap copies. The firewall engine depends solely on the `SignerBackend` interface (ready for Unix-socket privilege separation, AWS KMS, HashiCorp Vault, or Nitro Enclave `vsock`). Audit entries use **length-prefixed binary framing (`uint32_be(len) || field`)** anchored by a **one-way SHA-256 key ratchet ($K_{i+1} = \text{SHA256}(\text{domain} \parallel K_i)$)**, wiping the root seed from `Store` memory immediately after boot self-check so runtime store dumps cannot forge historical records.
4. **Agent Retry Idempotency & Uncertain Broadcast Conservation** — Native `X-Idempotency-Key` (JSON-RPC) and `idempotencyKey` (MCP tools) persist outcomes in `bbolt` so timeout retries return cached `txHash`/`approvalId` with zero double-spend (`RULE_IDEMPOTENCY_CONFLICT` on mutated payloads). Ambiguous upstream transport timeouts/EOFs return `RULE_BROADCAST_UNCERTAIN` and conservatively retain both the `RESERVED` 24h budget and persistent `nonce_floors` watermark.

---

## Engineering Deep-Dive Documentation

- [01 — Requirements Analysis & 2026 Threat Model](docs/01-requirements-analysis.md)
- [02 — System Architecture & 8-Stage Pipeline Specification](docs/02-architecture-design.md)
- [03 — Work Breakdown & Zero-Mock Verification Matrix](docs/03-task-breakdown-and-test-plan.md)
- [04 — Five-Round Red-Team Critical Review & Hardening Log (32 Mitigations)](docs/04-critical-review-log.md)

---

## License

Released under the [MIT License](LICENSE).
