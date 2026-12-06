# checkbundle

签发方兼容性验收工具：用客户端 install 将来调用的同一个校验函数（`install.VerifyBundle`）检查私有侧签发的设备包，再把解析结果与私有侧声明的输入逐字段核对。验收流程见 [handoff.md](../../../docs/contracts/handoff.md)。它不是 `remotecc` 发布二进制的一部分。

## 构建

```sh
make checkbundle DEV_BUNDLE_KEYS=RWQ...            # 开发构建，额外信任这把测试公钥
make checkbundle DEV_BUNDLE_KEYS=RWQ...,RWQ...     # 多把，以逗号（或空白）分隔
```

`DEV_BUNDLE_KEYS` 是 minisign 公钥文件的第二行（base64），不是整份文件。注入只在版本为 `0.0.0-dev` 的开发构建生效；`VERSION` 不是 `0.0.0-dev` 时 `make` 拒绝注入，绕过 `make` 编出的发布构建也会忽略它。注入的内容格式错、或 key id 重复时，工具拒绝一切设备包（退出码 4），不会退回只用内置公钥。

## 运行

```sh
bin/checkbundle <目录>
```

目录内放三个文件：

- `device-bundle.zip`、`device-bundle.sha256`：私有侧交付的两个文件，原样放入；
- `expected.json`：私有侧声明的签发输入，格式见下文。

这些都是验收材料，不进仓库。

## expected.json

一个 JSON 对象，键名与 manifest 字段同名；除 `mtu` 外全部必填，不允许其他键，任何值都不能是 `null`。

| 键 | 类型 | 与设备包中什么比较 |
| --- | --- | --- |
| `device_id` | 字符串 | `device_id` |
| `vm_hostname` | 字符串 | `vm_hostname` |
| `ssh_user` | 字符串 | `ssh_user` |
| `ssh_alias` | 字符串 | `ssh_alias` |
| `ssh_gateway` | 字符串 | `ssh_gateway`（点分 IPv4） |
| `mosh_ports` | 字符串 | `mosh_ports` |
| `wireguard_address` | 字符串 | `wireguard_address`（IPv4 加 `/32`） |
| `tunnel_name` | 字符串 | `tunnel_name` |
| `wireguard_public_key` | 字符串 | `wireguard_public_key`（标准 base64） |
| `client_wireguard_public_key` | 字符串 | 由 `wg.key` 推出的设备公钥（标准 base64） |
| `desktop_url` | 字符串 | `desktop_url` |
| `tls_certificate_sha256` | 字符串 | `tls_certificate_sha256`（小写 hex） |
| `endpoints` | 数组 | `endpoints`，每项恰好 `name` 与 `host`，顺序有意义 |
| `issued_at` | 字符串 | `issued_at`（`YYYY-MM-DDTHH:MM:SSZ`） |
| `mtu` | 整数，可选 | 生效的 MTU：设备包省略 `mtu` 时为 1280。声明省略 `mtu` 时按 1280 比较，因此与省略 `mtu` 或显式写 1280 的设备包都一致 |
| `client_key_sha256` | 字符串 | `client-key` 原始字节的 sha256（小写 hex） |
| `known_hosts_sha256` | 字符串 | `known_hosts` 原始字节的 sha256（小写 hex） |
| `wg_key_sha256` | 字符串 | `wg.key` 原始字节的 sha256（小写 hex） |

两把私钥（`client-key`、`wg.key`）只给 sha256，声明文件里不写私钥本身。字符串按原文精确比较，因此声明里的写法须与契约规定的规范形式一致（例如 hex 用小写）。

不比较的字段：`schema_version`、`profile`、`access_mode` 是常量，设备包通过校验即已确定；`tool_version` 与 `files_sha256` 不在客户端解析结果中，后者由校验第 6 层核对，并由上面三个 sha256 间接覆盖。

示例（地址均为文档保留地址，值为占位）：

```json
{
  "device_id": "demo",
  "vm_hostname": "oci-hub-demo",
  "ssh_user": "employee",
  "ssh_alias": "oci-hub-demo",
  "ssh_gateway": "192.0.2.10",
  "mosh_ports": "60000:61000",
  "wireguard_address": "198.51.100.20/32",
  "tunnel_name": "wh-a4ec15df",
  "wireguard_public_key": "<base64>",
  "client_wireguard_public_key": "<base64>",
  "desktop_url": "https://192.0.2.10:8443/",
  "tls_certificate_sha256": "<64 位小写 hex>",
  "endpoints": [{"name": "主线路", "host": "hub.example.com"}],
  "issued_at": "2026-11-20T08:00:00Z",
  "mtu": 1420,
  "client_key_sha256": "<64 位小写 hex>",
  "known_hosts_sha256": "<64 位小写 hex>",
  "wg_key_sha256": "<64 位小写 hex>"
}
```

## 输出与退出码

输出只含结果码、失败层、字段名与“一致/不一致”，不含任何字段值、密钥或设备包内容。

设备包被拒绝时（退出码 1）：

```text
result: BUNDLE_SIGNATURE_INVALID
layer: signature
where: manifest.json.minisig
```

`where` 是契约中的文件名或字段名。设备包通过时，逐字段给出结论：

```text
result: OK
field device_id: 一致
field vm_hostname: 不一致
...
summary: 1 个字段不一致
```

| 退出码 | 含义 |
| --- | --- |
| 0 | 设备包通过，所有字段一致 |
| 1 | 设备包被拒绝 |
| 2 | 设备包通过，但有字段与声明不一致 |
| 3 | 输入不可用：用法错误、文件读不到、`expected.json` 不合格式（只报字段名） |
| 4 | 注入的开发公钥无效，未校验任何设备包 |
