# `agent-sign-firewall` 任务细化与零 Mock 端到端测试方案（V2 终审定稿）

> 对应仓库：`github.com/ionix-labs/agent-sign-firewall`
> 基准日期：2026-12-12（已完成两轮红队批判审核 + 本机 Foundry `anvil 1.5.1 --hardfork prague` & `forge 1.5.1 / Solc 0.8.37` 实机验证）
> 核心红线：
> 1. **100% 禁止 Mock**：禁止任何假 RPC 服务器或假签名器；全部 5 大模块集成测试与黑盒整机 E2E 均启动真实 **`anvil --hardfork prague`**，由 `forge` 编译部署真实 Solidity 合约，真实广播签名并验证链上余额与存储状态变更。
> 2. **零 CGo / 零 `go-ethereum`**：仅依赖 Go 标准库 + `cobra` + `decred/secp256k1/v4` + `x/crypto` + `yaml.v3` + `bbolt`（支持通过 `GOCACHE`/`GOMODCACHE` 独立隔离构建缓存）。
> 3. **粗粒度大模块集成 + 编译级黑盒 E2E**：不做碎片化微单测，集中覆盖全部真实攻击绕过面与高并发竞态。

---

## 一、精细化开发任务拆解（7 个工作包，严格按依赖顺序交付）

### WP-1：工程底座、Fail-Closed 策略模型与真实 Solidity 测试合约
- **交付物**：
  - `go.mod`、`Makefile`、`.gitignore`、`LICENSE`（MIT）、`.github/workflows/ci.yml`（Linux + Windows，含 `foundry-rs/foundry-toolchain@v1`）；
  - `pkg/config/policy.go` & `examples/policy.yaml`：分资产 `big.Int` 预算配置（`native` + 每 ERC-20 合约独立限额）、Gas Griefing 硬顶、EIP-7702/EIP-712 规则、17 只读白名单、`env:VAR` 密钥解析与严格合法性校验；
  - `examples/contracts/`：
    - `TestUSDC.sol`：真实 6 位小数 ERC-20 + 完整标准 EIP-712 / EIP-3009 `transferWithAuthorization`（链上 `ecrecover` 验签 + 防重放 nonce）；
    - `EvilRouter.sol`：真实可盗币攻击合约（① 表面 `claimReward()` 内部执行 `token.transferFrom(msg.sender, attacker, amount)` 盗刷历史授权；② 表面 `sync()` 内部对攻击者实现合约发起 `DELEGATECALL`；③ 必然 Revert 函数）。
- **验收**：`forge build --root examples/contracts` 编译成功且 `go vet ./...` 通过。

### WP-2：轻量纯 Go EVM 密码学、ABI、EIP-712 与加密 Keystore (`pkg/eth` + `pkg/signer`)
- **交付物**：
  - `pkg/eth/rlp.go`：规范 RLP 编解码器；
  - `pkg/eth/tx.go`：EIP-1559 (Type `0x02`) 与 Legacy EIP-155 交易构造/序列化/签名，以及任意 RawTx（含 Type `0x04` EIP-7702 与 `authorizationList`）解析 + `ecrecover` 签名者还原；
  - `pkg/eth/abi.go`：严苛 ABI 解码（`transfer`/`transferFrom`/`approve`/`increaseAllowance`/`setApprovalForAll`/链上 `permit`/Permit2 `approve`），强制字节长度与地址高位 12 字节全零校验，附人类可读交易摘要格式化；
  - `pkg/eth/eip712.go`：完整 EIP-712 `domainSeparator` + `hashStruct` + `SignHash` 实现，及标准 EIP-3009 6 字段 Schema 强校验；
  - `pkg/eth/rpc.go`：轻量上游 EVM JSON-RPC 客户端；
  - `pkg/signer/keystore.go` & `pkg/signer/signer.go`：`scrypt + AES-256-GCM` 加密 Keystore 读写、基于 `decred/secp256k1/v4` 的物理隔离签名器与按 `(chainId, signer)` 加锁的延迟绑定串行 Nonce 协调器。

### WP-3：Trace + Logs 双源真实 EVM 深度仿真器 (`pkg/simulator`)
- **交付物**：`pkg/simulator/simulator.go`
- **要点**：
  - 统一针对 **`"pending"` 块标签** 执行 `eth_call` 与 `debug_traceCall(tx, "pending", {"tracer":"callTracer","tracerConfig":{"withLog":true}})`；
  - 递归遍历调用树：
    - 任意子帧（含回滚子帧）发现 `DELEGATECALL`（非白名单）、`CALLCODE`、`SELFDESTRUCT`、未授权 `CREATE`/`CREATE2` 立即拦截；
    - **已回滚子树裁剪**：对 `frame.Error != ""` 的回滚子树跳过资金外流累加（不把 `try/catch` 回滚子调用误算进预算）；
    - **Calldata + Event Logs 双源计费**：对未回滚帧同时汇总调用帧与 `Transfer`/`Approval` 事件日志外流（覆盖非标准函数名内部扣款），并对**未配置未知资产外流默认 Fail-Closed 拦截 (`RULE_UNCONFIGURED_ASSET_OUTFLOW`)**；
  - 对所有交易目标 `to`（含收款人与白名单合约地址）执行 `eth_getCode(to, "pending")` 检测 23 字节 `0xef0100...` EIP-7702 委托劫持。

### WP-4：ACID 持久化账本、审批限流、Kill Switch 与 HMAC 哈希链审计 (`pkg/store`)
- **交付物**：`pkg/store/bbolt_store.go`
- **要点**：
  - 纯 Go `bbolt` 单写事务原子实现分资产 `big.Int` 滚动 24h 预算（`Reserve → Commit / Release`，崩溃遗留 `RESERVED` 保守计入并支持管理员显式清理）；
  - Agent 速率限制计数器 + EIP-3009 `(chainId, verifyingContract, nonce)` 防重放去重表；
  - 待人工审批队列（含 TTL、`requestDigest` 锁定、单 Agent 最大挂起单上限 `max_pending_approvals_per_agent` 防洪泛锁死）；
  - 持久化全局/单 Agent Kill Switch；
  - **HMAC-SHA256 密钥锚定哈希链审计日志**（绑定 keystore 派生审计密钥，防改库后重算整条哈希链）与 `VerifyAuditChain()` 篡改检测。

### WP-5：8 道确定性防火墙核心引擎 (`pkg/firewall`)
- **交付物**：`pkg/firewall/engine.go`
- **要点**：完整串联 8 道关卡（含 `eth_getCode` 23 字节 `0xef0100` 现态拦截、Gas Griefing 封顶并计入原生预算、非零 `approve` 敞口记账、`eth_signTransaction` 同步扣预算防离线绕过、审批 `ApprovePending` 防 TOCTOU 二次复核与 Late Nonce Binding、以及非阻塞 Webhook 告警）。

### WP-6：双协议安全网关、内嵌 Web 控制台与完整 CLI (`pkg/proxy`, `pkg/mcp`, `pkg/admin`, `cmd/asf`)
- **交付物**：
  - `pkg/proxy/jsonrpc.go`：仅透传 17 个只读白名单方法，敏感方法走防火墙，其余未知/降级方法（`eth_signTypedData` v1/v3、`wallet_sendCalls`、`anvil_*`、`debug_*`）一律 Fail-Closed 拒绝；
  - `pkg/mcp/server.go`：MCP 2026 Stateless Streamable HTTP (`/mcp`，强制 `Origin` 防 DNS Rebinding 403 + Bearer Token) 与 `stdio` 双传输，暴露 7 个受控工具并锁定工具清单 SHA-256 指纹；
  - `pkg/admin/server.go` + `pkg/admin/web/*`（`//go:embed`）：安全头加固的 REST API 与零构建 Web 控制台（总览、分类拦截统计、人类可读交易解码、人工审批、Kill Switch、预算水位、哈希链状态灯）；
  - `cmd/asf/*`：单写守护进程模型 + 启动自检（审计链 + `chainId` + `eth_getCode`）+ 全套子命令（`serve`, `mcp-stdio [--mcp-url]`, `keygen`, `key import`, `policy validate`, `approval list|approve|reject`, `freeze`, `unfreeze`, `audit list|verify [--offline]`, `version`；在线运维命令统一走 Admin HTTP API 避免 `bbolt` 跨进程文件锁冲突）。

### WP-7：零 Mock 全量测试验证与高转化开源文档
- **交付物**：
  - 共享实链测试辅助包 `internal/anviltest`（仅负责拉起/清理真实 `anvil --hardfork prague` 进程与调用真实 `forge build` 部署 `TestUSDC` / `EvilRouter` 合约——**绝非 Mock**）；
  - 五大核心模块实链集成套件 + 10 链路编译级黑盒 E2E；
  - 极强商业与技术说服力的英文 `README.md`（带真实实链输出、架构图、竞品对比表、MCP/JSON-RPC 接入示例）。

---

## 二、零 Mock 测试验证体系（100% 真实 Anvil Prague + Solc 0.8.37）

### 层级 1：五大核心大模块实链集成测试（`go test -race -v ./pkg/...`）

| 测试套件 | 覆盖模块 | 必须通过的真实攻击与并发场景（全部在真实 Anvil Prague 链上跑通） |
|---|---|---|
| **Suite A：密码学、Keystore 与 EIP-712 实链验签** | `pkg/eth` + `pkg/signer` | 1. 生成加密 Keystore（`scrypt+AES-GCM`）并解密加载，错误口令拒解；<br>2. 签发 EIP-1559 交易广播至真实 Anvil，核验链上收款人真实余额增量；<br>3. 部署真实 `TestUSDC.sol`，用 `SignTypedData` 签发 EIP-3009 并在链上调用 `transferWithAuthorization` 触发 Solidity `ecrecover`，核验真实 USDC 余额转移；<br>4. 真实解析 Type `0x04` EIP-7702 原始交易与 `chain_id=0` 授权，并验证 `ecrecover` 还原签名者与异常短 calldata 拒解。 |
| **Suite B：真实 EVM 穿透仿真拦截** | `pkg/simulator` | 1. 在真实 Anvil 部署 `TestUSDC` 与 `EvilRouter` 并预先给 `EvilRouter` 留存 USDC 授权；<br>2. 调用表面无害的 `EvilRouter.claimReward()`，验证 `debug_traceCall(callTracer)` 真实穿透抓出内部 `transferFrom(signer, attacker, 500 USDC)` 实际外流；<br>3. 调用 `EvilRouter.sync()`，验证抓出内部未授权 `DELEGATECALL`；<br>4. 调用必然 Revert 方法与被 `anvil_setCode` 植入 23 字节 `0xef0100` 的收款人，验证精准拦截。 |
| **Suite C：高并发分资产原子账本与哈希链审计** | `pkg/store` | 1. `-race` 下 30 并发 goroutine（3 个 Agent 并发抢共享金库 ETH 与 USDC 独立日限额），验证 0 超支、拒绝回滚释放额度；<br>2. 写入 50 条审计日志，`VerifyAuditChain()` 通过；篡改磁盘 bbolt 第 25 条记录 1 个字节，`VerifyAuditChain()` 立即检出并精确定位篡改序号；<br>3. 模拟进程重启重新打开 DB：Kill Switch、已用预算与崩溃遗留 `RESERVED` 保守记账全部无损保留。 |
| **Suite D：8 道防火墙全攻击矩阵** | `pkg/firewall` | 1. **EIP-7702 双向封杀**：拦截 Type `0x04`、`eth_sign`、`eth_signAuthorization`；用真实 `anvil_setCode` 给签名钱包写入精确 23 字节 `0xef0100<attacker>` 复现币安事故，验证立刻触发 `RULE_7702_SENDER_DELEGATED` 拦截一切后续交易；<br>2. **Gas Griefing & ABI & 授权攻击**：拦截超高 `maxFeePerGas` / `gas`、合约部署 `to=""`、`approve(MAX)`、`setApprovalForAll(true)`、拆分 `approve` 超日限额、以及 `EvilRouter` 内部 `transferFrom` 隐蔽盗刷（实证外流计费生效）；<br>3. **EIP-712 钓鱼矩阵**：拦截 `Permit`、`Permit2`、伪造 Schema 的假 `TransferWithAuthorization`、超长 TTL EIP-3009；放行合规 EIP-3009 并真实上链生效；<br>4. **并发广播 Nonce + 防 TOCTOU 人工审批**：5 笔并发自动放行交易零 Nonce 冲突全部上链；大额请求 `ESCALATE` 后预扣额度、冻结 Kill Switch 时 `Approve` 被拒、解冻后 `Approve` 延迟绑定新 Nonce 成功上链；`eth_signTransaction` 同步扣预算防绕过。 |
| **Suite E：Fail-Closed JSON-RPC 代理 + MCP 双协议安全** | `pkg/proxy` + `pkg/mcp` | 1. **JSON-RPC Proxy**：合法 Token 发单真实上链；错误 Token 返回 401；17 个只读白名单透传成功；降级方法 `eth_signTypedData` v1/v3、`wallet_sendCalls` 及上游危险方法 `anvil_setBalance` / `debug_traceCall` 全部被硬拒；<br>2. **MCP Streamable HTTP + `stdio`**：非法 `Origin: https://evil.com` 返回 `403`；工具清单返回固定 SHA-256 指纹；通过 `tools/call` 实链执行合法转账、拦截超额与无限授权、触发审批流；`stdio` 管道通信干净无日志污染。 |

### 层级 2：编译级黑盒端到端测试（`test/e2e/anvil_e2e_test.go`）

1. 自动编译真实 `asf` 二进制（Windows `.exe` / Linux）；
2. 启动真实 `anvil --hardfork prague` 并用 `forge` 编译部署真实 `TestUSDC` + `EvilRouter`；
3. 拉起真实 `asf serve` 守护进程（同时开启 JSON-RPC Proxy、MCP HTTP 与内嵌 Web Console）；
4. **黑盒跑通 10 条全链路闭环**：
   - `asf version` + `asf keygen` + `asf policy validate`；
   - JSON-RPC 合法转账 → 查询 Anvil 链上收款人真实余额确认到账；
   - JSON-RPC 全攻击拦截（Type `0x04` / `eth_sign` / `anvil_setBalance` 逃逸 / Gas Griefing / `EvilRouter` 隐蔽盗刷 / 无限 `approve`）→ 全部被拒且链上余额纹丝不动；
   - MCP HTTP 恶意 `Origin` 403 拦截 + 合法 `request_eip3009_auth` 签名并在真实 `TestUSDC` 合约上链执行验证余额到账；
   - 大额转账触发 `ESCALATE` → `asf approval list` 查看 → `asf approval approve <id>` 人工放行 → 核验链上真实到账；
   - `asf freeze` 全局熔断 → 原本合法转账立即被拒 → `asf unfreeze` 恢复；
   - 验证内嵌 Web Console (`GET /`) 与 Admin API 安全头（`X-Frame-Options: DENY`、无 token 返回 `401`）；
   - `asf audit verify` 校验全部操作形成的 SHA-256 哈希链 100% 完整无篡改。
