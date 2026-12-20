# k-crypto-rsa

K0331 · 公钥服务适配 · **v0.2.0** · K `>=0.8.5` · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

按 https://www.rfc-editor.org/rfc/rfc8017 验证 RS256 与 PS256，PSS 使用 MGF1-SHA256 和 32 字节盐。接收 2048、3072、4096 位大端模数和 32 位奇数公开指数，仅校验公钥结构。无签名或私钥操作，不验证证书信任。纯 K 实验后端未经独立密码审计。

## 架构与安装

根门面 [`crypto_rsa.k`](crypto_rsa.k) 暴露公开类型与 API，核心实现隔离在 [`internal/`](internal/) 目录。

在消费项目运行以下命令安装并锁定兼容版本，随后在源码中 `import crypto_rsa;`：

```sh
k add kense-labs/k-crypto-rsa --version "^0.2.0"
k lock
k audit
```

## 本地验证与版本演进

[实现](crypto_rsa.k) · [端到端测试](tests/e2e.k) · [形式化验证与反例](verification/README.md) · [变更日志](CHANGELOG.md)

```sh
k task ci
# 或分步执行：
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
k publish --dry-run
```

验证域：cryptography 51.0.1 生成并验证的固定公钥和签名。2048 位两种算法交叉十六个位置，检查正确、翻转、截断、未知算法和混用。端到端另测三种模数长度、消息变化、签名等于模数、错误初始化后重放和句柄释放。

[设计](DESIGN.md)、[接口草案](API.md)与[验收规划](ACCEPTANCE.md)保留立项约定；版本演进遵循 [SemVer 2.0.0](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md)。
