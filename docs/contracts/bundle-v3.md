# 设备包 v3 契约

本文是签发方（私有侧）与 remotecc 客户端之间的设备包契约，照此签发即可被客户端接受。字段的机器可读定义是 [bundle-v3.schema.json](bundle-v3.schema.json)，由 `internal/core/bundle` 的 Go 类型与约束表生成；签名格式见 [signing.md](signing.md)；测试向量在 [testdata/bundle-v3](testdata/bundle-v3/README.md)。本文中的地址都是文档保留地址。

## 外层

交付两个文件：

- `device-bundle.zip`：设备包，原始字节不超过 160 KiB（163840 字节）。
- `device-bundle.sha256`：恰好 65 字节，即 `device-bundle.zip` 的 sha256（64 位小写 hex）加一个 LF。不带文件名、不用 CRLF、不用大写。

## 内层文件

zip 内恰好 5 个条目，以下每个名字（精确 ASCII）各一次：

| 文件 | 内容 |
| --- | --- |
| `manifest.json` | 清单，见下文 |
| `manifest.json.minisig` | `manifest.json` 原始字节的签名，见 [signing.md](signing.md) |
| `client-key` | 设备的 ssh 私钥：无口令的 OpenSSH 格式 ed25519 私钥，LF 行尾；文件以 OpenSSH 私钥的 BEGIN 行开头，以对应的 END 行加恰好一个 LF 结尾，前后没有其他内容 |
| `known_hosts` | 恰好一行 `<ssh_gateway> ssh-ed25519 <base64>` 加 LF |
| `wg.key` | 设备的 WireGuard 私钥：32 字节 X25519 私钥的标准 base64（44 字符，带填充）加 LF，与 `wg genkey` 的输出相同。签发方必须写入已 clamp 的私钥（首字节 `& 248`，末字节 `& 127 \| 64`）；接收方不检查 clamp |

`known_hosts` 的三段之间各一个空格，没有注释，不允许第二行。`<base64>` 是 SSH 公钥 wire blob 的标准 base64：4 字节大端长度 11 加 `ssh-ed25519`，再 4 字节大端长度 32 加 32 字节公钥，共 51 字节。

大小按解压后的字节计：单个文件不超过 64 KiB（65536 字节），5 个文件总计不超过 128 KiB（131072 字节）；等于上限合法。

zip 条目规则：

- 压缩方法只能是 Store（0）或 Deflate（8），不加密，名字不含路径分隔符。
- 都是普通文件。创建者为 Unix 或 macOS（version made by 的高字节为 3 或 19）时，看外部属性高 16 位中的文件类型位：为 0（只有权限位，Python `zipfile.writestr` 的常见布局）或为普通文件（八进制 `0100000`）均接受，符号链接、目录及其他类型拒绝。其他创建者只拒绝带 MS-DOS 目录属性（`0x10`）的条目。
- 每个条目都能完整解压到末尾且 CRC 正确。

## manifest.json

单个 UTF-8 编码的 JSON 对象，没有 BOM；对象前后允许 JSON 空白（空格、制表符、CR、LF）。键名区分大小写；根对象、`endpoints` 的每一项、`files_sha256` 三层都不允许未列出的字段；除 `mtu` 外全部必填；任何字段都不能是 `null`（不需要 `mtu` 时省略它）。任意层级不得有重复键（按转义还原后的键名比较），字符串中不得有未配对的 Unicode 代理项（含 `\uD800` 这类转义）。整数字段必须写成整数文本，`1280.0`、`128e1` 都不合法。

| 字段 | 类型 | 规则 |
| --- | --- | --- |
| `schema_version` | 整数 | 固定为 3 |
| `tool_version` | 字符串 | 签发工具版本，SemVer 2.0.0，无 `v` 前缀 |
| `profile` | 字符串 | 固定为 `oci-hub` |
| `device_id` | 字符串 | `^[a-z][a-z0-9-]{0,27}$` |
| `vm_hostname` | 字符串 | `^oci-hub-[a-z][a-z0-9-]{0,19}$` |
| `ssh_user` | 字符串 | 固定为 `employee` |
| `ssh_alias` | 字符串 | 等于 `oci-hub-` 加 `device_id` |
| `ssh_gateway` | 字符串 | 工作区的 IPv4 地址，各段无前导零 |
| `access_mode` | 字符串 | 固定为 `mosh` |
| `mosh_ports` | 字符串 | 固定为 `60000:61000` |
| `wireguard_address` | 字符串 | 设备地址：IPv4 加 `/32`；不等于 `ssh_gateway`，不是回环、链路本地、组播或未指定地址 |
| `tunnel_name` | 字符串 | 由 `device_id` 派生，见下文 |
| `wireguard_public_key` | 字符串 | Hub 的 WireGuard 公钥，32 字节的标准 base64，带填充 |
| `client_wireguard_public_key` | 字符串 | 设备的 WireGuard 公钥，格式同上；必须是 `wg.key` 推出的公钥 |
| `desktop_url` | 字符串 | 等于 `https://` 加 `ssh_gateway` 加 `:8443/` |
| `tls_certificate_sha256` | 字符串 | 桌面入口叶证书 DER 的 sha256，64 位小写 hex |
| `endpoints` | 数组 | 1 到 8 项，第一项为默认线路 |
| `issued_at` | 字符串 | 签发时间 `YYYY-MM-DDTHH:MM:SSZ`，UTC，无小数秒，须为真实存在的日期时间；年份 0001 到 9999，秒 00 到 59（不接受闰秒） |
| `files_sha256` | 对象 | 其余三个内层文件的 sha256，见下文 |
| `mtu` | 整数，可选 | 1280 到 1500；省略时客户端用 1280 |

与 v2 的差别：`schema_version` 为 3；移除 `wireguard_endpoint`；新增 `endpoints`、`issued_at`、`files_sha256` 与可选的 `mtu`；其余字段不变。

schema 中的 pattern 都要匹配整个值。在 Python 中用 `re.fullmatch` 检查：`re.match` 的 `$` 会放过结尾的换行。

### endpoints

每一项恰好两个字段：

- `name`：线路名，可为中文。1 到 32 个 Unicode 码点，不含空白字符（Unicode White_Space）与控制字符（类别 Cc）；不做归一化，各项不得重复，重复按还原转义后的 UTF-8 字节判定。
- `host`：无前导零的点分 IPv4，或小写 DNS 名。DNS 名至少两个标签，标签由 `[a-z0-9-]` 组成、1 到 63 字符、不以 `-` 开头或结尾，末标签不全为数字，总长不超过 253，无尾点。不带端口：WireGuard 端口固定为 UDP 51824。

### files_sha256

恰好三个键 `client-key`、`known_hosts`、`wg.key`，值是对应内层文件原始字节（解压后，含结尾 LF）的 sha256，64 位小写 hex。`manifest.json` 有签名，因此签名也覆盖这三个文件。

### tunnel_name

`tunnel_name` 等于 `wh-` 加 SHA-256(`oci-hub:` ‖ `device_id`) 小写 hex 的前 8 个字符，输入为 ASCII 字节，没有换行。例如 `device_id` 为 `demo` 时是 `wh-a4ec15df`。

## schema_version 规则

客户端只接受 3。缺失或不是整数按清单无效处理；是整数但不为 3（包括 2 和更高的版本）按版本不支持处理。任何不兼容的改动都要提高这个数字。

## 校验分层

客户端按下面的顺序校验，首个失败的层决定结果码，后面的层不再执行；失败时系统不做任何改动。结果码的含义见 [result-codes.md](result-codes.md)。

1. 外层摘要：`device-bundle.sha256` 格式正确且与 zip 一致，zip 不超过 160 KiB。否则 `BUNDLE_INVALID`。
2. zip 结构：逐个原始条目检查名字、个数、类型、压缩方法，再把每个条目读到末尾。读取必须有上限：按实际解压出的字节计，单个条目超过 64 KiB 或累计超过 128 KiB 时立即停止，不得先完整解压再检查大小，也不得只信 zip 头中声明的大小。否则 `BUNDLE_INVALID`。
3. 签名：解析签名文件，按 key id 在设备包公钥集合中找到公钥，验证主签名与全局签名。否则 `BUNDLE_SIGNATURE_INVALID`。签名未通过时不解析 JSON。
4. 原始 JSON 与版本：先检查原始字节（语法、单一对象、重复键、代理项），不通过为 `MANIFEST_INVALID`；再看 `schema_version`，缺失或不是整数为 `MANIFEST_INVALID`，是整数但不为 3 为 `MANIFEST_UNSUPPORTED`。
5. schema：类型、必填、封闭、常量、pattern、范围。否则 `MANIFEST_INVALID`。只用现成的 JSON Schema 库不够，还要补两项检查，同属本层：
   - 整数字段的数字原文须为整数文本；标准校验器会把 `1280.0` 当作整数放过；
   - 有 pattern 的字符串不得含控制字符；有的库（如 Python）的 `$` 会放过结尾的 LF。
6. 文件内容与语义：
   - 先比对 `files_sha256` 的三个值，任一不符为 `BUNDLE_INVALID`，先于任何派生检查；
   - 再检查 `known_hosts` 的格式与主机（须等于 `ssh_gateway`）、`wg.key` 与 `client-key` 能否解析，不通过为 `BUNDLE_INVALID`；
   - 最后检查 schema 表达不了的规则，不通过为 `MANIFEST_INVALID`：`issued_at` 是真实日期、`name` 的码点数与字符及不重复、`host` 的其余规则、派生值（`ssh_alias`、`tunnel_name`、`desktop_url`）、设备地址的限制、`wg.key` 推出的公钥等于 `client_wireguard_public_key`。

## 测试向量

`testdata/bundle-v3/` 中每个向量是一个完整设备包；`vectors.json` 写明预期结果码与首个失败的层。接收方按上述分层实现后，每个向量都应得到标注的结果码。向量由 `make vectors` 整组生成，其中的密钥仅用于测试。
