# `agent-sign-firewall` 系统架构设计（Architecture Design · V2 终审定稿）

> 仓库路径：`github.com/ionix-labs/agent-sign-firewall`
> 语言与工具链：Go 1.25+（纯 Go 零 CGo 单二进制 CLI + 内嵌 Web Console + 可复用 Go SDK）
> 核心依赖红线：严禁引入 `go-ethereum` 全家桶；仅使用 Go 标准库 + `spf13/cobra` + `github.com/decred/dcrd/dcrec/secp256k1/v4` + `golang.org/x/crypto` + `gopkg.in/yaml.v3` + `go.etcd.io/bbolt`。
> 测试底座：100% 零 Mock — 直连本机真实 **Foundry `anvil --hardfork prague`** + **Solc 0.8.37** 编译部署真实 Solidity 合约并核验真实链上状态。

---

## 一、安全边界与总体架构

核心铁律：**私钥与确定性策略引擎永远物理隔离在 AI Agent / 业务进程之外（Out-of-Runtime Signing Boundary）**，且全链路默认 **Fail-Closed**。

```text
┌─────────────────────────────┐      ┌──────────────────────────────────┐
│  AI Agents / MCP Clients    │      │  Trading Bots / Hot Wallet Apps  │
│  (Claude / OpenClaw / Auto) │      │  (ethers / viem / cast / Go SDK) │
│  [ZERO PRIVATE KEY ACCESS]  │      │  [ZERO PRIVATE KEY ACCESS]       │
└──────────────┬──────────────┘      └────────────────┬─────────────────┘
               │ MCP (stdio / Streamable HTTP /mcp)   │ Ethereum JSON-RPC
               │ Strict Origin Check + Bearer Token   │ Read-Only Allowlist + Auth
               ▼                                      ▼
┌────────────────────────────────────────────────────────────────────────┐
│            agent-sign-firewall (Isolated Single Go Binary)             │
│                                                                        │
│  ┌──────────────────────┐         ┌─────────────────────────────────┐  │
│  │  Adapter Layer       │         │  Admin API + Embedded Web UI    │  │
│  │  pkg/mcp & pkg/proxy │         │  (127.0.0.1:8546, Strict Auth)  │  │
│  └──────────┬───────────┘         │  Approvals · Kill Switch · Audit│  │
│             ▼                     └────────────────┬────────────────┘  │
│  ┌─────────────────────────────────────────────────▼────────────────┐  │
│  │            8-Stage Deterministic Firewall Core (pkg/firewall)    │  │
│  │  1. Kill Switch, Auth & From-Match   5. Strict ABI & Approval    │  │
│  │  2. Method & Blind-Sign Gate         6. EIP-712 Schema Firewall  │  │
│  │  3. EIP-7702 Anti-Hijack Gate        7. Trace-Driven Simulation  │  │
│  │     (0x04 block + 23B eth_getCode)      (eth_call + callTracer)  │  │
│  │  4. Chain/Allowlist/Gas-Cap/NoDeploy 8. Per-Asset Atomic Budget  │  │
│  │                                         + Escalate / Late Nonce  │  │
│  └──────────┬─────────────────────────┬─────────────────────────────┘  │
│             │ ALLOW                   │ ESCALATE (Budget Reserved)     │
│             ▼                         ▼                                │
│  ┌────────────────────────┐   ┌─────────────────────────────────────┐  │
│  │ Serialized Nonce Coord │   │ bbolt ACID Store (pkg/store)        │  │
│  │ + Isolated Signer      │   │ • Per-Asset big.Int 24h Ledger      │  │
│  │ (secp256k1/v4 + Keyst) │   │ • Pending Approvals (Late Nonce)    │  │
│  └──────────┬─────────────┘   │ • Persistent Kill Switch            │  │
│             │                 │ • SHA-256 Hash-Chained Audit Log    │  │
└─────────────┼─────────────────┴─────────────────────────────────────┘──┘
              │ Signed Raw Tx / eth_call / debug_traceCall / eth_getCode
              ▼
┌────────────────────────────────────────────────────────────────────────┐
│       Upstream EVM RPC (Anvil Prague / BSC / Base / BNB New L1)        │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 二、目录结构规划

```text
agent-sign-firewall/
├── cmd/
│   └── asf/
│       ├── main.go               # CLI 入口
│       ├── root.go               # 全局 flags (--config, --data-dir, --admin-url, --admin-token, --json) + version
│       ├── key.go                # asf keygen / asf key import (scrypt + AES-256-GCM Keystore)
│       ├── serve.go              # 启动自检 + JSON-RPC Proxy + MCP Streamable HTTP + Web Console（唯一 bbolt 写持有者）
│       ├── mcp_stdio.go          # MCP stdio 模式（支持独立单机模式，或 --mcp-url 桥接至运行中的 asf serve 防 bbolt 锁冲突）
│       ├── policy.go             # asf policy validate / inspect
│       ├── approval.go           # asf approval list / approve <id> / reject <id>（走 Admin API 与运行中守护进程交互）
│       ├── killswitch.go         # asf freeze / unfreeze [--agent <id>]（走 Admin API 实时生效）
│       └── audit.go              # asf audit list / verify（默认走 Admin API；支持 --offline 直验停机 bbolt 文件）
├── pkg/
│   ├── config/
│   │   └── policy.go             # YAML 强类型策略（分资产 big.Int 限额、Gas 上限、env:VAR 密钥解析、Fail-Closed 校验）
│   ├── eth/
│   │   ├── rlp.go                # 规范 RLP 编解码器（零外部依赖）
│   │   ├── tx.go                 # EIP-1559 (0x02) / Legacy 构造签名与 RawTx 解析（含 Type 0x04 EIP-7702 识别与 ecrecover）
│   │   ├── abi.go                # 严苛 ABI 解码（ERC-20/721/Permit2/ERC-2612 识别、长度与地址高位零校验、人类可读格式化）
│   │   ├── eip712.go             # 完整 EIP-712 哈希引擎 + 标准 EIP-3009 6 字段 Schema 校验
│   │   └── rpc.go                # 轻量上游 EVM JSON-RPC 客户端 (eth_getCode, debug_traceCall, eth_call, sendRawTransaction 等)
│   ├── signer/
│   │   ├── signer.go             # 物理隔离 secp256k1/v4 签名器 + 延迟绑定串行 Nonce 协调器
│   │   └── keystore.go           # scrypt + AES-256-GCM 加密 Keystore 读写（零明文落盘）
│   ├── simulator/
│   │   └── simulator.go          # 交易前 EVM 深度仿真（eth_call + debug_traceCall 递归子调用审计 + 真实资产外流汇总）
│   ├── store/
│   │   └── bbolt_store.go        # bbolt ACID 存储：分资产 big.Int 原子预扣、待审批队列、Kill Switch、SHA-256 哈希链审计
│   ├── firewall/
│   │   └── engine.go             # 8 道确定性拦截引擎（EvaluateTx / EvaluateRawTx / EvaluateTypedData / ApprovePending 防 TOCTOU）
│   ├── proxy/
│   │   └── jsonrpc.go            # Fail-Closed JSON-RPC 代理（17 个只读白名单方法透传 + Agent 鉴权 + 写入拦截）
│   ├── mcp/
│   │   └── server.go             # MCP 2026 Stateless Streamable HTTP (/mcp) + stdio（Origin 403 防护 + 工具清单 SHA-256 锁定）
│   └── admin/
│       ├── server.go             # 管理 REST API（安全头加固、恒定时间鉴权、异步 Webhook 告警）
│       └── web/                  # //go:embed 零构建单页安全控制台 (index.html, app.js, style.css)
├── examples/
│   ├── policy.yaml               # 生产级多 Agent 策略样例（分资产限额 + Gas 上限 + EIP-7702/Permit 封杀 + EIP-3009 白名单）
│   └── contracts/
│       ├── foundry.toml
│       └── src/
│           ├── TestUSDC.sol      # 真实 ERC-20 + 标准 EIP-712 / EIP-3009 transferWithAuthorization (ecrecover 验签)
│           └── EvilRouter.sol    # 真实攻击演示合约（隐蔽 transferFrom 盗刷 + 隐蔽未授权 DELEGATECALL）
├── test/
│   └── e2e/
│       └── anvil_e2e_test.go     # 零 Mock：拉起真实 anvil --hardfork prague，forge 编译部署合约，黑盒跑通 10 条闭环
├── docs/
│   ├── 01-requirements-analysis.md
│   ├── 02-architecture-design.md
│   ├── 03-task-breakdown-and-test-plan.md
│   └── 04-critical-review-log.md
├── .github/workflows/ci.yml      # Linux + Windows CI（安装 Foundry，执行 go mod verify + go vet + go test -race + build）
├── LICENSE                       # MIT License
├── go.mod / go.sum
├── Makefile
└── README.md
```

---

## 三、核心模块详细设计（V2 全部红队缺陷闭环）

### 1. 八道确定性策略拦截流水线 (`pkg/firewall/engine.go`)

每一次签名/发送请求严格按以下 **8 道确定性关卡** 顺序评估，任意失败即 `DENY` 并写入 HMAC-SHA256 哈希链审计日志：

1. **阶段 1 — 鉴权、Kill Switch、请求限流与发件人一致性**：
   - 所有 HTTP 入口强制 `http.MaxBytesReader(1 MB)` 防大包 OOM；JSON-RPC Batch 数组长度封顶 `<= 16`；
   - **所有请求（含只读透传）强制恒定时间校验 `X-Agent-Token` / `Bearer` Token**（`subtle.ConstantTimeCompare`）；
   - 检查 bbolt 持久化 Kill Switch（全局或该 Agent 冻结 → `DENY / RULE_KILL_SWITCH_ACTIVE`）；
   - 若请求显式传入 `from`，必须与防火墙托管签名地址一致（`RULE_SIGNER_MISMATCH`）；**默认禁止客户端显式指定 `nonce`**（`RULE_CLIENT_NONCE_FORBIDDEN`，防故意传跳号 `nonce+50` 卡死整个钱包管道）。
2. **阶段 2 — 危险 RPC 与盲签封杀**：
   - 硬拒 `eth_sign`、`eth_signAuthorization`、`wallet_signAuthorization`、`eth_signTypedData`（v1）、`eth_signTypedData_v3`、`wallet_sendCalls`；
   - `personal_sign` 默认硬拒，仅当策略开启 `allow_siwe_only: true` 且消息严格匹配指定域名 SIWE 模板时才放行。
3. **阶段 3 — EIP-7702 三重防劫持（直击 2026-10-29 币安事故与白名单借权漏洞）**：
   - **静态拦截**：硬拒 Type `0x04` 交易、`authorizationList` 非空请求或 `chain_id == 0` 授权；
   - **发件人现态强检**：调用上游 `eth_getCode(signerAddress, "pending")`，精确检查 23 字节委托指示符 `0xef0100 || <delegate_20B>`。只要发现签名 EOA 已被植入非白名单委托地址，立即 **`DENY / RULE_7702_SENDER_DELEGATED`** 并触发 `CRITICAL` 告警；
   - **目标地址（含收款人与白名单目标）委托态强检**：调用 `eth_getCode(to, "pending")`，无论是否带 calldata，只要目标 `to` 返回 `0xef0100...` 且委托实现地址不在 `allowed_7702_delegates`，一律 **`DENY / RULE_TARGET_7702_DELEGATED`**（封堵白名单 EOA 被攻陷后通过 EIP-7702 变成恶意跳板代理的攻击）。
4. **阶段 4 — 链 ID、禁部署、白/黑名单、选择器与 Gas Griefing 防护**：
   - 校验 `chainId` 在 `allowed_chain_ids`；
   - `to == ""`（合约部署）默认硬拒（`RULE_CONTRACT_DEPLOY_BLOCKED`）；
   - 黑名单地址一票否决（`RULE_BLACKLISTED_TARGET`）；
   - 严格白名单模式（默认开启）：`to` 必须在 `allowed_recipients` 或 `allowed_contracts` 中；带 calldata 调用的 4 字节 selector 必须命中合约允许列表；
   - **Gas Griefing 硬顶**：校验 `gas <= max_gas_limit`、`maxFeePerGas <= max_fee_per_gas_gwei`、`maxPriorityFeePerGas <= max_priority_fee_per_gas_gwei`，超出直接 `DENY / RULE_GAS_CAP_EXCEEDED`；同时计算最坏矿工费 `worstGasWei = gas * maxFeePerGas` 并入原生币预算账本。
5. **阶段 5 — 严苛 ABI 解码与授权/包装资产护栏 (`pkg/eth/abi.go`)**：
   - 精确解码并严格校验字节长度与地址字高 12 字节全零（截断或畸形编码直接 Fail-Closed `DENY / RULE_MALFORMED_CALLDATA`）：
     - `approve(address,uint256)` (`0x095ea7b3`) / `increaseAllowance` (`0x39509351`)：同时覆盖 ERC-20 额度授权与同选择器的 **ERC-721 `approve(to, tokenId)`**（若 `to` 非受管 ERC-20 代币合约，默认按 NFT 授权拦截 `RULE_NFT_APPROVAL_BLOCKED`）；对受管 ERC-20 拦截无限授权（`>= 2^255`）与超 `max_approval`，**非零授权额度同步计入该代币敞口预算**（`approve(spender, 0)` 撤回为 0 成本）；
     - `ERC721.setApprovalForAll(address,bool)` (`0xa22cb465`)：只要 `approved == true` 一律硬拒（`RULE_SET_APPROVAL_FOR_ALL`）；
     - 链上 `ERC2612.permit` (`0xd505accf`)、`Permit2.approve` (`0x87517c45`)、`Permit2.transferFrom` (`0x36c78516`)：默认硬拒（`RULE_ONCHAIN_PERMIT_BLOCKED`）；
     - WETH/WBNB `deposit()` (`0xd0e30db0`) 包装与 `withdraw(uint256)` (`0x2e1a7d4d`)：除非合约显式声明为受管包装资产且原生 `value` 全额计入预算，否则默认拦截（防止把原生币包装成未配置 WETH 后无限制转走）；
     - `ERC20.transfer` (`0xa9059cbb`) / `transferFrom` (`0x23b872dd`)：提取收款人与精确 `big.Int` 金额并校验收款人白/黑名单。
6. **阶段 6 — EIP-712 Schema 防火墙与反 JSON 走私 (`pkg/eth/eip712.go`)**：
   - 使用流式 `json.Decoder` **拒绝包含重复键（Duplicate Keys）的畸形 JSON 载荷**（防止解析歧义走私），并由防火墙独立重算 `keccak256(0x1901 || domainSeparator || hashStruct(message))`；
   - 强制校验 `types["EIP712Domain"]` 必须显式包含 `chainId` 与 `verifyingContract`（拒绝弱域分隔符防跨合约/跨链重放），且 `domain.chainId` 在白名单；
   - 默认硬拒 `Permit`、`PermitSingle`、`PermitBatch`、`PermitTransferFrom`、`OrderComponents` 及任何未授权 `primaryType`；
   - **受控放行 EIP-3009 (`TransferWithAuthorization` / `ReceiveWithAuthorization`)**：
     1. 强制校验 `types[primaryType]` 精确匹配 6 字段标准 Schema（`from: address`, `to: address`, `value: uint256`, `validAfter: uint256`, `validBefore: uint256`, `nonce: bytes32`）；
     2. 强制 `message.from == signerAddress`；
     3. 强制 `validBefore > now && validBefore - now <= max_eip3009_ttl_sec`（默认 3600s）；
     4. 强制 `domain.verifyingContract` 命中受信任稳定币白名单且 `message.to` 命中收款白名单；
     5. **防重放与预算双花锁定**：在 `bbolt` 中校验并记录 `(chainId, verifyingContract, nonce)` 唯一性（同一 EIP-3009 nonce 拒绝重复签发），并将 `message.value` 纳入该稳定币原子预算预扣。
     6. **签名的 `v` 值规范化**：EIP-712 / EIP-3009 返回传统 Solidity `ecrecover` 要求的 `v = 27 / 28`（而 EIP-1559 交易内部使用 `yParity = 0 / 1`），并强制低 S（`s <= secp256k1n/2`）防延展性。
7. **阶段 7 — `"pending"` 态双源（CallTree + Event Logs）真实 EVM 深度仿真 (`pkg/simulator`)**：
   - 统一针对 **`"pending"` 块标签** 执行 `eth_call` 与 `debug_traceCall(tx, "pending", {"tracer":"callTracer","tracerConfig":{"withLog":true}})`（感知同账户尚未打包的在途交易状态）；
   - 根帧 `Error != ""` 直接 `DENY / RULE_SIMULATION_REVERT`；
   - 递归遍历调用树（经本机 Anvil Prague `withLog:true` 实测验证）：
     - **危险指令优先熔断**：在任意子帧（即便该子帧最终 Revert）只要出现 `CALLCODE` / `SELFDESTRUCT` / 未授权 `CREATE`/`CREATE2` → `DENY / RULE_SIMULATION_DANGEROUS_OPCODE`；出现目标不在 `allowed_delegatecall_targets` 的 `DELEGATECALL` → `DENY / RULE_SIMULATION_DELEGATECALL`；
     - **已回滚子树精准裁剪**：若某子调用帧 `frame.Error != ""`（例如内部 `try/catch` 捕获的失败子调用），**跳过该回滚子树及其子帧的资金外流累加**（不计假外流，且已回滚帧本身不会在 `logs` 中留下事件）；
     - **Calldata + Event Logs 双源取最大计费**：对所有未回滚帧，同时解析：① 调用帧 `CALL` 原生币外流与标准 ERC-20 calldata 外流；② 真实落盘日志中的 `Transfer(topic0=0xddf252ad..., from==signer)` 与 `Approval(topic0=0x8c5be1e5..., owner==signer)`（覆盖非标准函数名内部扣款！），对同一资产取 `max(callFrameSum, logEventSum)`；
     - **未知资产外流 Fail-Closed**：若仿真日志或调用帧显示 `signer` 转出或授权了**未在 `policy.assets` 中配置的未知代币/NFT 合约**，立即 **`DENY / RULE_UNCONFIGURED_ASSET_OUTFLOW`**（彻底封堵“换成陌生代币转走”的逃逸路径）！
8. **阶段 8 — 分资产 `big.Int` 原子预算、审批队列限流与两阶段 Nonce 广播 (`pkg/store` + `pkg/signer`)**：
   - 合并外流：对每个涉及资产取 `effectiveSpend[asset] = max(declaredOutflow[asset], simulatedOutflow[asset])`（`native` 额外加上 `worstGasWei`）；
   - 在 **单一 `bbolt` 写事务 (`db.Update`)** 内原子检查：
     1. Agent 每分钟速率限制（`max_tx_per_minute`）；
     2. 对每个涉及资产，校验 `hard_per_tx_limit`、Agent 24h 滚动限额 `agent_daily_limit` 与全局共享金库 24h 滚动限额 `global_daily_limit` → 超限即 `DENY / RULE_BUDGET_EXCEEDED`；
     3. 若超过 `escalate_above`：先检查该 Agent 当前 `PENDING` 审批单数 `< max_pending_approvals_per_agent`（默认 5，防队列洪泛与预算锁死 DoS），通过则**原子写入 `PENDING_APPROVAL` 并立即 `Reserve` 预算（不分配 Nonce）**，返回 `ESCALATE` + `approval_id`；
     4. 若自动放行：原子 `Reserve` 预算后退出 DB 事务，进入**两阶段 Nonce 分配与广播**：
        - **防网络阻塞死锁**：若本地 Nonce 尚未初始化，先在锁外带 3s 超时读取上游 `eth_getTransactionCount(signer, "pending")`；随后在轻量内存互斥锁内完成单调分配与内存签名，锁外发起 `eth_sendRawTransaction`；
        - 广播成功 → `Commit` 预算；广播明确失败 → 标记该 Nonce 槽位可回收并 `Release` 预算；`eth_signTransaction` 直接 `Commit` 预算与 Nonce 防离线囤签。

---

### 2. 防 TOCTOU 人工审批全量复核流程 (`ApprovePending`)

当管理员在 Web Console 或 CLI 点击 **Approve** 时：
1. 在 `bbolt` 中原子校验审批单处于 `PENDING` 且未超过 `expiresAt`（过期则转 `EXPIRED` 并 `Release` 预扣额度）；
2. **重新完整执行阶段 1 → 阶段 7 全套校验**（不仅重跑 Kill Switch、`eth_getCode("pending")` 与实时 `"pending"` EVM 仿真，同时重新校验当前最新策略白/黑名单与合约选择器，防止等待期间黑名单更新被绕过）；
3. 核验 `requestDigest` 一致，且最新实时仿真外流未超过入队时已预扣的各资产额度；
4. 此刻执行两阶段延迟 Nonce 绑定、签名并广播 → 成功则 `Commit` 预扣并追加 HMAC-SHA256 审计链；复核拒绝或广播失败则 `Release` 预扣并写审计。

---

### 3. JSON-RPC 代理 Fail-Closed 只读白名单 (`pkg/proxy`)

- **只读透传白名单（仅此 17 个方法）**：
  `eth_chainId`、`eth_blockNumber`、`eth_getBalance`、`eth_getCode`、`eth_call`、`eth_estimateGas`、`eth_gasPrice`、`eth_maxPriorityFeePerGas`、`eth_feeHistory`、`eth_getTransactionCount`、`eth_getTransactionByHash`、`eth_getTransactionReceipt`、`eth_getBlockByNumber`、`eth_getBlockByHash`、`eth_getLogs`、`net_version`、`web3_clientVersion`。
- **受控身份查询**：`eth_accounts` 直接返回防火墙托管的 `[signerAddress]`（不透传上游节点内置解锁账号）。
- **防火墙拦截处理方法**：`eth_sendTransaction`、`eth_signTransaction`、`eth_signTypedData_v4`、`personal_sign`、`eth_sign`、`eth_signAuthorization`、`wallet_signAuthorization`、`eth_signTypedData`、`eth_signTypedData_v3`、`wallet_sendCalls`、及仅当 `allow_raw_tx_relay: true` 才允许的 `eth_sendRawTransaction`（强制 `ecrecover` 提取 `from` 后走全套 8 道检查）。
- **其余一切方法**（含 `anvil_*`、`debug_*`、`admin_*`、`miner_*`、未知方法）：一律硬拒返回 JSON-RPC `-32010`（Firewall Denied）并记录审计日志。

---

### 4. 单写进程并发模型、启动 Fail-Closed 自检与崩溃恢复安全

- **单写持有者原则（规避 `bbolt` 跨进程文件锁冲突）**：
  - `bbolt` 在 Windows/Linux 上采用独占文件锁。因此 `asf serve` 作为**唯一长期持有 `bbolt`、内存已解锁签名器与串行 Nonce 协调器的守护进程**；
  - 所有在线运维 CLI 命令（`asf approval list|approve|reject`、`asf freeze|unfreeze`、`asf audit list|verify`）统一通过经 Bearer Token 鉴权的 **Admin HTTP API (`--admin-url`)** 与 `asf serve` 通信，确保 `Approve` 能直接复用内存签名器、Nonce 锁与实时仿真；`asf audit verify --offline` 仅在停机核验磁盘文件时直接只读打开 `bbolt`；
  - `asf mcp-stdio` 同时支持单机独占模式（无后台服务时直开 `bbolt`）与 `--mcp-url` 桥接模式（多 IDE/Agent 共享同一运行中的 `asf serve` 预算账本与 Nonce 锁）。

`asf serve` 启动前必须通过 3 项硬校验，任一失败拒绝启动：
1. **审计链完整性自检**：执行 `store.VerifyAuditChain()`，若检测到磁盘审计日志被篡改立即中止启动；
2. **上游链 ID 对齐**：调用上游 `eth_chainId` 确认其命中 `policy.allowed_chain_ids`，防止配置错链导致主网热钱包误签；
3. **EIP-7702 初始健康探针**：立即跨所有 Quorum 节点读取 `eth_getCode(signer, "pending")`，将 `CLEAN` 或 `DELEGATED_ALERT(<delegate>)` 状态写入首条审计记录并在 Web Console 顶部高亮展示。
- **崩溃与未决广播保守记账**：若进程在广播瞬间遭遇 `SIGKILL` 或上游广播发生网络超时/EOF（`RULE_BROADCAST_UNCERTAIN`），遗留在 `bbolt` 中的 `RESERVED` 预扣记录与持久化的 `nonce_floors` 水位在重启后**依然保守计入 24h 已用额度与起始 Nonce**（Fail-Closed 保守原则，不静默回滚），彻底杜绝通过网络抖动或反复强杀进程刷预算、覆写在途交易的风险。

---

### 5. 底层威胁模型、信任假设与演进边界（Threat Model & Trust Assumptions · V2.3 架构审计增补）

1. **防上游不可信 RPC 欺骗（Multi-RPC Quorum Consensus）**：
   - 支持配置异构节点商数组 `upstream_rpc_urls`（或分链 `chain_rpcs`）。`eth_chainId`、`eth_getCode("pending")` 与 `debug_traceCall(callTracer, withLog=true)` 并发在所有 Quorum 节点执行交叉核验：一旦任意节点试图隐瞒 `0xef0100` 委托字节码或篡改仿真外流金额，立即触发 `RULE_RPC_QUORUM_MISMATCH` **Fail-Closed 熔断**。
2. **防公开 Mempool 仿真至上链漂移（Private Orderflow / MEV-Protected Broadcast）**：
   - `debug_traceCall` 证明的是签名瞬间的 `"pending"` 状态。为防止交易进入公开 Mempool 后遭恶意三明治抢跑篡改路由存储槽，支持配置独立的 `broadcast_rpc_url` / `chain_broadcast_rpcs`（如 Flashbots Protect / BNB Puissant / 48Club / TEE 网关），实现“多源公开/私有节点仲裁读 + 私有防抢跑通道写”读写分离。
3. **进程内存边界、`SignerBackend` 抽象与前向安全棘轮审计链（Forward-Secure Ratcheting Audit）**：
   - 私钥解析全程采用固定 32 字节无符号字节序校验，零 `math/big` 堆残留；核心引擎仅依赖最小化的 `SignerBackend` 接口，允许高敏生产环境无缝替换为独立 Unix Socket 特权隔离进程、AWS KMS、HashiCorp Vault 或 Nitro Enclave (`vsock`)；
   - 审计链采用 **无歧义长度前缀帧 (`uint32_be(len) || field`) + 单向 SHA-256 密钥棘轮 ($K_{i+1} = \text{SHA256}(\text{domain} \parallel K_i)$)**，且启动自检后立即调用 `WipeRootSeed()` 擦除 `Store` 内存根种子——即便运行中 `Store` 内存状态暴露，攻击者也无法反推历史密钥伪造过往审计日志。
4. **防 AI Agent 重试双付与持久化在途自愈衔接**：
   - JSON-RPC (`X-Idempotency-Key`) 与 MCP 写工具 (`idempotencyKey`) 原生落盘 `bbolt` 幂等状态机，网络超时重试 100% 返回原 `txHash`/`approvalId` 零双付，篡改参数复用同一幂等键直接拒绝（`RULE_IDEMPOTENCY_CONFLICT`）；
   - 在途卡单自动 RBF 提价加速与链重组（Reorg）回执确认属于异步广播状态机职责，可通过下游串联专用中继组件（`tx-relayer-guard`）形成完整生产闭环。
