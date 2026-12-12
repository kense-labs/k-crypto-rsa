# 有限域契约验证

- 实现提交 `b54331d76d9d0f080b4be062cdc06269d958d659`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为按 https://www.rfc-editor.org/rfc/rfc8017 验证 RS256 与 PS256，PSS 使用 MGF1-SHA256 和 32 字节盐。接收 2048、3072、4096 位大端模数和 32 位奇数公开指数，仅校验公钥结构。无签名或私钥操作，不验证证书信任。纯 K 实验后端未经独立密码审计。
- [独立判据及枚举](model.k) 生成 160 个观察值，期望为真的有 32 个，为假的有 128 个。
- 输入边界为cryptography 51.0.1 生成并验证的固定公钥和签名。2048 位两种算法交叉十六个位置，检查正确、翻转、截断、未知算法和混用。端到端另测三种模数长度、消息变化、签名等于模数、错误初始化后重放和句柄释放。
- 契约文件 SHA-256 为 `871a93d21a22239b2bc3fa2cdfc038eb21698c2b1823949cbe8e701bf26168fb`。

## 结果

```text
states: 319 generated, 160 distinct, 0 left on queue, depth 2
actions (times enabled): Done=159 Evaluate=159
VERDICT: PASS
states: 321 generated, 161 distinct, 0 left on queue, depth 2
actions (times enabled): Done=160 Evaluate=160
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `if ok { 0 } else { 4 }` 改为 `if ok { 0 } else { 0 }` 后，第 1 号观察值出现反例。预期 0，实际 1，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
