# 设备包 v3 测试向量

**仅测试。** 这里的密钥不对应任何真实设备，地址均为文档保留地址。

由 `make vectors`（`internal/tools/genvectors`）整组生成，不要手工修改。每次运行都在内存中
生成新的签名密钥，写出公钥与签名后丢弃签名私钥；每个 zip 内的 `wg.key` 与 `client-key` 是
同一次运行生成的、只用于测试的设备私钥。仓库里没有任何签名私钥。

- `vectors.json`：每个向量的名称、说明、预期结果码 `code`、首个失败的层 `layer`（0 表示通过）；
  正向向量另有全局签名输入的 hex；`params` 是让缺陷可观察的公开信息。
- `bundle-keyset.pub`：测试设备包公钥集合，由若干 minisign 公钥文件首尾相接而成。
- `release-keyset.pub`：测试发布公钥集合，不能用来验证设备包。
- `<向量名>/`：`device-bundle.zip` 与 `device-bundle.sha256`。

校验分层见 [bundle-v3.md](../../bundle-v3.md)，签名格式见 [signing.md](../../signing.md)。
