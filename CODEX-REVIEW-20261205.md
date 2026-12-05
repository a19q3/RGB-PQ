# Codex 静态源码审查报告（2026-12-05，main @ f62395a）— 待修复项

> 来源：Codex Desktop 对 a19q3/RGB-PQ main 分支固定 commit 的静态审查。
> 结论：README 完成度超前于实际实现。以下 P0/P1 应修复，修复后以
> "完整 PQ 授权 + RGB 状态转换 + 承诺验证 + consignment 接收" 作为统一验收门槛。

## P0-1 密封消费验证未实现
`spends_outpoint()` 无条件返回 `true`，未实际检查交易输入。这是密封解析器的核心安全条件。
- 位置：`crates/rgb-pq-resolver/src/resolver.rs` L475–490

## P0-2 P2MR-ret 承诺绑定不完整
`scan_p2mr_ret_commitment()` 仅检查配置的 leaf hash 非零即返回 `Found`。没有实际重建 Merkle root，也没有验证目标 MPC 承诺的 inclusion proof。
- 位置：`crates/rgb-pq-resolver/src/resolver.rs` L297–330

## P0-3 Opret 未接入完整解析路径
`scan_commitment()` 无条件返回 `Missing`。独立承诺验证函数已存在但未接入 resolver 的实际交易解析路径。
- 位置：`crates/rgb-pq-resolver/src/resolver.rs` L362–372

## P1-1 PQ 所有权缺乏完整证明
两种主要承诺机制的 live E2E 使用 `OP_TRUE` 作为消费脚本，却把 seal 标记为 Dilithium2。存在独立 Dilithium 轮换测试，但真实 PQ 授权未贯穿 RGB 资产转移完整生命周期。
- 位置：`tests/rgb-pq-e2e/src/lib.rs` L151–200

## P1-2 链身份认证不充分
`verify_network()` 只检查 RPC 返回的 regtest/test 字符串，未验证 BTQ genesis hash。上游依赖用默认分支浅克隆、未锁定 commit，影响可复现性。
- 位置：`crates/rgb-pq-chain/src/rpc.rs` L85–101；`scripts/setup-external.sh`

## 更深层的协议问题（需研究结论，至少以文档/issue 形式落地）
P2MR-ret 应承诺在被消费的旧输出，还是关闭密封的交易中新创建的输出？
承诺在旧输出意味着未来状态转换需提前确定，会限制 RGB 一般交易能力。
应研究构造与 RGB DBC（Deterministic Bitcoin Commitments）语义兼容的 P2MR-ret proof。

## 修复验收标准
1. P0 三项：真实实现并接入解析路径，配有失败路径的单测（恶意/不匹配输入必须返回错误而非 Found/true）。
2. P1 两项：E2E 用真实 Dilithium2 授权脚本走完资产转移；verify_network 校验 genesis hash；setup-external.sh 锁定上游 commit。
3. `cargo build --workspace` 与 `cargo test --workspace` 通过（live 节点测试除外）。
4. 不破坏既有 RGB 共识语义；改动最小化、聚焦上述条目。
