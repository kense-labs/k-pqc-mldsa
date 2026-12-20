# 有限域契约验证

- 实现提交 `0e405e1331b7c824325378e266845dc98fbb5719`，工具 `k v0.8.5 (runtime 05df1a2ae2ee)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为FIPS 204 ML-DSA-44/65/87 格基数字签名：Z_8380417[X]/(X^16+1) 拒绝采样签名、无穷范数界 ||z||_inf < gamma1-beta 与 Hint 权重 <= omega 校验。
- [独立判据及枚举](model.k) 生成 60 个观察值，期望为真的有 9 个，为假的有 51 个。
- 输入边界为安全级别 (33/44/65/87/99) x 密钥种子 (0..2) x 篡改模式 (0=正常/1=消息/2=范数越界/3=Hint越界) 共 60 组状态。
- 契约文件 SHA-256 为 `5bedab996036ab2edc492033e480d7e046f7f26299c9938cbff83a4e92fc03cb`。

## 结果

```text
states: 119 generated, 60 distinct, 0 left on queue, depth 2
actions (times enabled): Done=59 Evaluate=59
VERDICT: PASS
states: 121 generated, 61 distinct, 0 left on queue, depth 2
actions (times enabled): Done=60 Evaluate=60
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `    if norm_z >= prm.gamma1 - prm.beta {` 改为 `    if norm_z > prm.gamma1 + prm.beta {` 后，第 14 号观察值出现反例。预期 0，实际 0，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
