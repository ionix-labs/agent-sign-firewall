# `agent-sign-firewall` 深入需求分析（Requirements Analysis · V2 终审定稿）

> 项目代号：`agent-sign-firewall`（Phase 1 · 投资轨第 1 个项目）
> 文档状态：**V2.0 终审定稿**（2026-12-12，已完成三轮红队批判审核与本机 Foundry Anvil Prague / Solc 0.8.37 实证核验）
> 目标资金与商业定位：开源核心自托管（零托管信任死穴）+ 企业策略云 / 威胁规则库 / 审计合规 SaaS 订阅（$99–$999/月）；同步瞄准 **BNB Chain AI/Builder Grants、Base Builder Grants、Tether AI Grants 与 AI × Crypto 早期 VC**。

---

## 一、市场背景与 2026 年六大真实致命威胁

2026 年，自主 AI Agent（交易、套利、x402 机器微支付、MCP 工具调用）与团队热钱包已进入大规模链上实盘阶段。链上结算**不可逆、无拒付、无撤回**，一旦签名链路被突破，损失在秒级成为永久事实。现有钱包与 Agent 框架面临六类经过真实事件验证的致命攻击：

### 威胁 1：EIP-7702 委托劫持（2026-10-29 币安 $6.34B 事故机理）
- **真实事实**：攻击者无需窃取私钥，仅凭被攻陷的签名通道获取预签名 EIP-7702 Authorization，通过 Type `0x04` 交易将热钱包 EOA 的账户代码改写为 23 字节委托指示符 `0xef0100 || <attacker_sweeper_20B>`。
- **传统风控失效原因**：
  1. EIP-7702 授权交易本身 `value = 0`，绕过全部转账金额阈值；
  2. `chain_id = 0` 的授权可在**所有 EVM 链跨链重放**；
  3. 链上 `0xef0100...` 状态在应用重启后持久生效；
  4. `eth_sign`（任意 32 字节摘要盲签）可直接伪造 EIP-7702 授权哈希；
  5. 普通收款人 EOA 也可能被劫持为 EIP-7702 委托合约，在收到原生币时执行恶意 fallback。

### 威胁 2：间接提示词注入（Indirect Prompt Injection）与 MCP 工具投毒
- **真实事实**：2026 年已多次出现攻击者通过摩斯电码/网页隐蔽文本/投毒 MCP 工具描述（MCPTox 实测成功率 36.5%）诱导 AI Agent 发起恶意转账。
- **核心原则**：**Prompt 永远不是安全边界**。私钥与确定性策略引擎必须**物理隔离在 LLM 运行时之外**，Agent 永不接触私钥，且 MCP 本地服务必须防范 DNS Rebinding（`Origin` 强校验）与工具描述篡改。

### 威胁 3：无限授权、拆分授权与 EIP-712 离线签名钓鱼（Permit / Permit2 / 伪造 EIP-3009）
- **真实事实**：攻击者诱导 Agent 调用 `approve(MAX)`、`setApprovalForAll(true)`、链上 Permit2 `approve(token, spender, amount, exp)`，或借 `eth_signTypedData_v4` 签署 **ERC-2612 `Permit` / `Permit2`**，甚至伪造 `primaryType="TransferWithAuthorization"` 的畸形 Schema 或超长有效期（10 年）授权。
- **精细业务需求**：x402 / Agent 支付必须放行受控的 **标准 EIP-3009 `TransferWithAuthorization`**（校验精确 6 字段 Schema、短 TTL、受信任稳定币合约、收款白名单并计入原子预算），同时默认封杀 `Permit` / `Permit2` / 未知结构，并将非零 ERC-20 `approve` 额度同步计入代币敞口预算。

### 威胁 4：隐蔽内部子调用盗刷（`transferFrom` 绕过与恶意 `DELEGATECALL`）
- **真实事实**：Agent 调用看似无害的白名单 Router/Vault（顶层 `value = 0`、非 `ERC20.transfer`），但合约内部在执行时发起 `token.transferFrom(signer, attacker, 50000)` 抽干历史授权额度，或发起未授权 `DELEGATECALL` / `CALLCODE` / `SELFDESTRUCT`。
- **防线需求**：签名前必须以真实 `debug_traceCall(callTracer)` 穿透整棵调用树，按**仿真真实资产外流**记账（取 `max(顶层声明支出, 仿真实际资产外流)`），杜绝靠隐蔽子调用绕过限额。

### 威胁 5：Gas Griefing 矿工费烧空攻击与多 Agent 并发掏空（TOCTOU / Nonce 碰撞）
- **真实事实**：
  1. 即使 `value = 0`，被劫持的 Agent 仍可设置 `gas = 30,000,000` 与 `maxFeePerGas = 100,000 gwei` 一笔烧光数千 ETH 矿工费；
  2. 10 个并发 Agent 同抢共享金库日限额，若缺少单事务原子预扣与串行 Nonce 协调，将导致超支与 Nonce 碰撞；
  3. Agent 调 `eth_signTransaction` 若不扣预算，可连签 100 笔离线广播绕过日限额；
  4. 人工审批等待期间链上状态/冻结开关可能变化（TOCTOU）。

### 威胁 6：JSON-RPC 代理方法降级与上游特权方法透传
- **真实事实**：黑名单式代理容易漏掉 `eth_signTypedData`（v1/v3）、`wallet_sendCalls`（EIP-5792），或把上游节点的 `anvil_*` / `debug_*` / `admin_*` 暴露给被注入的 Agent。必须采用**只读方法严格白名单透传 + 其余默认拒绝（Fail-Closed）**。

---

## 二、产品定位与竞品差异化护城河（面向投资人与生态 Grant）

### 产品定位
**`agent-sign-firewall` 是一款开源、自托管、零 CGo 单二进制（`< 16 MB`）的 AI Agent & 团队热钱包确定性交易前签名防火墙。**

### 为什么现有巨头方案替代不了我们？

| 维度 | Turnkey / Privy / Coinbase CDP | Safe + Zodiac Roles | **`agent-sign-firewall`（本项目）** |
|---|---|---|---|
| **部署与托管信任** | 闭源云托管 MPC / SaaS，强绑定云厂商密钥与按量付费 | 仅限 Safe 智能合约钱包，每次改策略需付 Gas 上链 | **100% 开源自托管单二进制**，私钥永不离机，零厂商锁定 |
| **保护对象** | 厂商体系内新建托管钱包 | 仅多签智能账号 | **任意现有 EOA 热钱包、交易 Bot、MCP AI Agent**（10 秒旁路接入） |
| **EIP-7702 现态防劫持** | 多仅限协议层基础开关 | 不覆盖普通 EOA 委托态 | **静态阻断 `0x04` + 签名前实时 `eth_getCode` 23 字节 `0xef0100` 现态拦截** |
| **仿真穿透防隐蔽外流** | 普遍停留在顶层参数/白名单规则 | 仅校验顶层 calldata | **签名前 `debug_traceCall` 穿透子调用树 + 分资产 `big.Int` 实际外流记账** |
| **MCP 2026 原生防护** | 无原生本地 MCP 防护网关 | 无 | **内置 MCP `stdio` + Streamable HTTP（防 DNS Rebinding + 工具清单指纹锁定）** |
| **审批与可观测体验** | 闭源商业后台 | 需走 Safe 前端队列 | **单二进制内嵌 Web 控制台（人类可读解码 + 一键 Kill Switch + SHA-256 防篡改审计链）** |

### 商业化变现路径
- **开源社区版（MIT，本期完整交付）**：自托管确定性防火墙核心、JSON-RPC + MCP 双协议、加密 Keystore CLI、内嵌 Web 审批/熔断控制台、SHA-256 哈希链审计日志。
- **商业增值 SaaS / Enterprise 层（后续演进）**：多团队策略云同步、实时恶意 Sweeper / 钓鱼地址威胁情报订阅（$99–$499/月）、Slack/Telegram 多人多签审批流、AWS KMS/Nitro Enclaves HSM 插件与 SOC2 合规导出（$999+/月）。

---

## 三、功能需求清单（MVP v0.1 严格交付边界）

| 模块 | 核心能力 | 验收指标（全部零 Mock 实链核验） |
|---|---|---|
| **M1. 物理隔离签名与 Keystore (`pkg/signer`)** | `asf keygen` / `asf key import` + 纯 Go 隔离签名 | 1. 基于审计库 `decred/dcrd/dcrec/secp256k1/v4` + `scrypt + AES-256-GCM` 加密本地 Keystore（同时支持 `env:VAR` 引用防 Git 泄密）；<br>2. 原生支持 EIP-1559（Type `0x02`）、Legacy EIP-155、完整 EIP-712 `signTypedData_v4` 及域锁定 SIWE；<br>3. 严禁私钥或原始 Token 出现在任何日志、响应或审计记录中。 |
| **M2. 8 道确定性拦截引擎 (`pkg/firewall`)** | 全维度 Fail-Closed 策略流水线 | 1. Kill Switch（全局/单 Agent 持久化冻结）与恒定时间鉴权 + `from` 地址一致性校验；<br>2. 危险 RPC 封杀（`eth_sign` / `eth_signAuthorization` / 降级 `eth_signTypedData` v1/v3 / 任意 `personal_sign`）与 JSON-RPC Batch 数组封顶；<br>3. **EIP-7702 三重防劫持**（静态拒 Type `0x04` / `authorizationList` / `chain_id=0`；签名前实时 `eth_getCode(signer, "pending")` 与 `eth_getCode(to, "pending")` 精确检查 23 字节 `0xef0100`，防止白名单合约/收款人 EOA 被植入委托代理绕过白名单）；<br>4. 链 ID、合约部署拦截（`to == ""`）、黑名单一票否决、严格白名单、4 字节选择器白名单；<br>5. 严苛 ABI 解码护栏（防截断/脏高位地址；拦截 `approve(MAX)`、`setApprovalForAll(true)`、ERC-721 单笔 `approve`、链上 Permit2 `approve/transferFrom`、ERC-2612 `permit`、WETH `deposit` 包装逃逸；非零授权计入敞口预算）；<br>6. EIP-712 精细防火墙（拒绝重复键 JSON 走私；默认硬拒 `Permit` / `Permit2` / 未知类型；严格校验 `EIP712Domain` + 6 字段标准 Schema + 短 TTL 后受控放行 `EIP-3009` 并记录 `(verifyingContract, nonce)` 防重放去重）；<br>7. Gas Griefing 防护（硬顶 `max_gas_limit`、`max_fee_per_gas_gwei`、`max_priority_fee_per_gas_gwei`，最坏矿工费计入原生币预算，且禁止客户端显式指定乱序 `nonce`）；<br>8. 分资产精确 `big.Int` 原子预算（`native` + 每受管 ERC-20 独立配额）+ 频率限制 + 人工审批升级（`ESCALATE`）+ **两阶段 Nonce 协调（锁外读 RPC、锁内内存分配，杜绝死锁）**。 |
| **M3. 真实 EVM 穿透仿真 (`pkg/simulator`)** | `eth_call` + `debug_traceCall(callTracer, withLog=true)` | 1. 固定在 `"pending"` 块态仿真（感知在途交易状态变化）并提前拦下根帧 Revert；<br>2. **准确裁剪已回滚子调用帧（`frame.Error != ""` 整棵子树跳过外流累加）**，防止 `try/catch` 回滚帧被虚增记账，同时保留恶意 `DELEGATECALL`/`SELFDESTRUCT` 拦截；<br>3. **Calldata + Event Logs 双源交叉计费**：同时汇总未回滚调用帧与真实 `Transfer(from==signer)` / `Approval(owner==signer)` 事件日志（覆盖非标准函数名扣款），拦截**未知/未配置资产外流（Fail-Closed）**及流向黑名单的内部转账；<br>4. 上游不支持 trace 时默认 Fail-Closed 拒绝。 |
| **M4. ACID 存储与防篡改审计 (`pkg/store`)** | `bbolt` 单文件事务引擎 | 1. 单写事务原子预扣 `Reserve → Commit / Release`（支持多 Agent 并发共享金库不超支；待审批单同步预扣；崩溃遗留 `RESERVED` 保守计入并支持管理员显式核查释放）；<br>2. 持久化人工审批队列（含 TTL、`requestDigest` 防篡改锁定与单 Agent 最大挂起单上限 `max_pending_approvals_per_agent` 防队列洪泛）与 Kill Switch；<br>3. **HMAC-SHA256 密钥锚定哈希链审计日志**（绑定 keystore 派生审计密钥，杜绝攻击者改库后重算整条普通 SHA-256 哈希链），启动自动自检，篡改 1 字节即拒启动并被 `asf audit verify` 精准定位。 |
| **M5. 双协议安全网关 (`pkg/proxy` + `pkg/mcp`)** | JSON-RPC Proxy + MCP Server | 1. JSON-RPC Proxy（強制 `MaxBytesReader` 1MB 请求体上限）：**所有请求（含 17 个只读白名单方法）均强制校验 Agent Token**；仅放行 17 个只读白名单方法透传，敏感写入方法进 8 道引擎，其余未知方法默认拒绝；Batch 数组上限 ≤ 16；默认隔离模式禁用 `eth_sendRawTransaction`（热钱包二次防线模式需显式开启 `allow_raw_tx_relay` 并经低 S 校验 + `ecrecover` 核验）；<br>2. MCP Server（`stdio` + Streamable HTTP `/mcp`）：强制 `Origin` 校验 + `Content-Type: application/json` 校验防跨站 Simple POST + Bearer Token + 7 个受控工具 + 工具清单 SHA-256 指纹锁定。 |
| **M6. 内嵌 Web 控制台与运维 CLI (`pkg/admin` + `cmd/asf`)** | 单二进制零依赖可视化审批台 | 1. `//go:embed` 零 npm 构建单页控制台：安全头加固（`CSP` / `X-Frame-Options: DENY` / 禁 CORS `*`）、`sessionStorage` 鉴权 + 失败限速、分类拦截统计、人类可读交易解码、一键 Approve/Reject（触发**完整阶段 1–7 二次重跑**防策略热更/黑名单变更 TOCTOU）、一键 Kill Switch、预算水位与 HMAC 哈希链验证；<br>2. 通用异步有界 Worker Webhook 告警推送（强制公网/显式白名单 URL 校验防 SSRF）；<br>3. 完整 CLI：`serve` / `mcp-stdio` / `keygen` / `key import` / `policy validate` / `approval list|approve|reject` / `freeze` / `unfreeze` / `audit list|verify` / `version`（口令通过终端隐藏输入或环境变量读取，禁命令行明文参数）。 |

---

## 四、非功能性红线

1. **100% 零 Mock 测试铁律**：禁止任何假 RPC 或假签名器；全部 5 大模块集成与整机黑盒 E2E 直连本机真实 **`anvil --hardfork prague`**（Foundry 1.5.1 / Solc 0.8.37）部署真实合约并核验链上真实资金变化。
2. **极简纯 Go 零 CGo**：单二进制 `< 16 MB`，常驻内存 `< 50 MB`，1C1G VPS 可稳定运行（可通过 `GOCACHE`/`GOMODCACHE` 独立隔离构建与模块缓存）。
3. **默认 Fail-Closed**：配置非法、审计链被篡改、上游 `chainId` 不匹配、节点不可达、仿真报错、未知方法/类型一律安全拒绝。
