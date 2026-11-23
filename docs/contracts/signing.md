# 签名格式

设备包用 minisign 的预散列格式（算法标识 `ED`）签名。被签名的是 `manifest.json` 的原始字节，签名放在包内的 `manifest.json.minisig`。`manifest.json` 的 `files_sha256` 又记下其余三个内层文件的摘要，因此签名覆盖整个设备包，见 [bundle-v3.md](bundle-v3.md)。

## 公钥文件

两行，LF 行尾：

```
untrusted comment: <任意文字>
<base64>
```

`<base64>` 解码后 42 字节：`Ed`（2 字节）‖ key id（8 字节）‖ Ed25519 公钥（32 字节）。公钥文件里的标识总是 `Ed`，与签名算法无关。base64 都是标准字母表、带填充。只接受规范编码：中间不含空白或换行，末尾不用的比特为 0。公钥文件与签名文件中的 base64 都如此。

## 签名文件

恰好 4 行，LF 行尾，以 LF 结尾；不接受 CRLF，不接受多余的行。

| 行 | 内容 |
| --- | --- |
| 1 | `untrusted comment: ` 加任意文字。不受保护，客户端不使用 |
| 2 | base64(`ED` ‖ key id ‖ 签名)，解码后 2 + 8 + 64 = 74 字节 |
| 3 | `trusted comment: ` 加可信注释，受全局签名保护 |
| 4 | base64(全局签名)，解码后 64 字节 |

- 签名 = Ed25519(私钥, BLAKE2b-512(`manifest.json` 原始字节))，BLAKE2b 输出 64 字节、无 key。
- 全局签名 = Ed25519(私钥, 第 2 行解码后末尾的 64 字节签名 ‖ 可信注释)。可信注释取第 3 行去掉精确前缀 `trusted comment: ` 之后、行尾 LF 之前的原始字节，不做 trim。输入不再做 BLAKE2b，也不含算法标识和 key id。

只接受 `ED`。旧式 `Ed`（对原文直接签名）即使密码学上有效也拒绝。新版 minisign 默认生成 `ED`；老版本需加 `-H`。

## key id

key id 在文件中是 8 个小端字节，文档与工具以大写 hex 显示为一个数。显示为 `0123456789ABCDEF` 的 key id 在文件中的字节是 `EF CD AB 89 67 45 23 01`。

客户端用第 2 行里的 key id 选公钥，不看任何不可信注释中写的 key id。

## 公钥集合

客户端内置两个互不相交的公钥集合：

- 设备包公钥集合：只用来验证设备包；
- 发布公钥集合：只用来验证发布清单。

key id 不在设备包公钥集合中、或由另一把密钥签名，都是 `BUNDLE_SIGNATURE_INVALID`；发布密钥签的设备包也一样。

## 验证步骤

1. 按上面的格式解析签名文件，格式不符即失败。
2. 第 2 行的算法标识必须是 `ED`。
3. 用 key id 在设备包公钥集合中取公钥，取不到即失败。
4. 用该公钥验证签名，输入为 BLAKE2b-512(`manifest.json` 原始字节)。
5. 用同一公钥验证全局签名。

任一步失败都是 `BUNDLE_SIGNATURE_INVALID`。

## 实样

消息是下面这一行，共 20 字节，没有结尾换行：

<!-- sample:message -->
```text
{"schema_version":3}
```

公钥文件（key id 显示为 `0123456789ABCDEF`）：

<!-- sample:public-key -->
```text
untrusted comment: minisign public key 0123456789ABCDEF
RWTvzauJZ0UjAU0h2pB+NqGsZLwDyE11JugnbJst9Gl6rC6V4BRfCIWW
```

签名文件的四行：

<!-- sample:signature -->
```text
untrusted comment: signature from minisign secret key
RUTvzauJZ0UjAQvxUADfaMvReXNfHpGxsacRs6E7U5L1x0Mfu5/yJFqhcRabKskEX1EZ2nVxTYBjvpQLxikGwxwCHyp8GaX4Kw0=
trusted comment: timestamp:1795161600 sample
feFDCIPpVb1zce6+22+olSbvIpzjvOmj9NWeHA10QqPf0FB6/6+Jz1eF6JCUYqh8xTJirdu5PZZJcrnc5dmgCg==
```

全局签名的输入（hex）：前 64 字节是第 2 行末尾的签名，其后是可信注释 `timestamp:1795161600 sample`：

<!-- sample:global-input -->
```text
0bf15000df68cbd179735f1e91b1b1a711b3a13b5392f5c7431fbb9ff2245aa171169b2ac9045f5119da75714d8063be940bc62906c31c021f2a7c19a5f82b0d74696d657374616d703a313739353136313630302073616d706c65
```

实样的密钥是一次性的，私钥已丢弃；`go test ./internal/tools/genvectors` 会重新验证它。更多实样见 [testdata/bundle-v3](testdata/bundle-v3/README.md)，其中每个正向向量都记录了自己的全局签名输入。

官方 `minisign` 生成的对照向量（公钥、消息、两个应通过的 `ED` 签名与一个应拒绝的旧式 `Ed` 签名）在 [testdata/minisign](testdata/minisign/README.md)；`go test ./internal/core/trust` 用客户端的验签代码核对它们。
