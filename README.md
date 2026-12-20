# k-pqc-mldsa

K2002 · 格基数字签名 · **v0.1.1** · K `>=0.8.5` · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

FIPS 204 ML-DSA-44/65/87 格基数字签名：Z_8380417[X]/(X^16+1) 拒绝采样签名、无穷范数界 ||z||_inf < gamma1-beta 与 Hint 权重 <= omega 校验。

## 架构与安装

根门面 [`pqc_mldsa.k`](pqc_mldsa.k) 暴露公开类型与 API，核心实现隔离在 [`internal/`](internal/) 目录。

在消费项目运行以下命令安装并锁定兼容版本，随后在源码中 `import pqc_mldsa;`：

```sh
k add kense-labs/k-pqc-mldsa --version "^0.1.1"
k lock
k audit
```

## 本地验证与版本演进

[实现](pqc_mldsa.k) · [端到端测试](tests/e2e.k) · [形式化验证与反例](verification/README.md) · [变更日志](CHANGELOG.md)

```sh
k task ci
# 或分步执行：
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
k publish --dry-run
```

验证域：安全级别 (33/44/65/87/99) x 密钥种子 (0..2) x 篡改模式 (0=正常/1=消息/2=范数越界/3=Hint越界) 共 60 组状态。

[设计](DESIGN.md)、[接口草案](API.md)与[验收规划](ACCEPTANCE.md)保留立项约定；版本演进遵循 [SemVer 2.0.0](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md)。
