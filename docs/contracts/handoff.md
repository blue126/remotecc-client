# 设备包契约交接记录

本文记录设备包 v3 契约交给签发方（私有侧）的情况、验收步骤与结果。本文中的地址都是文档保留地址；不写员工信息、Hub 地址、凭据或个人账号。

## 交接内容

| 项 | 值 |
| --- | --- |
| 契约文档版本 | 1 |
| `schema_version` | 3 |
| 契约文件 | [bundle-v3.md](bundle-v3.md)、[signing.md](signing.md)、[bundle-v3.schema.json](bundle-v3.schema.json)、[result-codes.md](result-codes.md)、测试向量 [testdata/bundle-v3](testdata/bundle-v3/README.md) 与 [testdata/minisign](testdata/minisign/README.md) |
| 契约文件最后修改的 commit | `158deab`（交接时所在基线 `762bd82`） |
| 验收工具 | `internal/tools/checkbundle`，说明见其 [README](../../internal/tools/checkbundle/README.md) |

契约有任何不兼容的改动，都要提高 `schema_version` 与本文的契约文档版本，并重新验收。

## 联系人

只写角色，不写个人账号（2026-12-07 决定，待项目负责人确认）。

- 项目负责人：确认契约版本、批准真实设备包公钥进入内置集合。
- 私有侧维护者：改造签发工具（`wsctl`）以签发 v3，执行下文的验收步骤，记录契约问题。

## 现状与排期

2026-12-07：私有侧签发工具（`wsctl`）已在开发分支上改为签发 v3 并签名，用一次性密钥完成了私有侧验收（见下文“私有侧验收结果”）。改动尚未部署：签名密钥的生成与存放已决定（`wsctl` 在执行器上生成，私钥存 BWS），但密钥尚未生成、公钥尚未写入客户端，见“尚待决定”。员工侧 bootstrap 不改，需要接入的员工用 v3 客户端；执行器上已有的 v2 包由 `wsctl reissue` 重建为 v3。

此前本仓库只交付客户端一半：契约、测试向量、验收工具，以及一次用独立签发实现做的盲测演练（见下文）。

## 验收步骤

1. 私有侧用**一次性**签名密钥签发一个测试设备包，交付 `device-bundle.zip` 与 `device-bundle.sha256`，并按 checkbundle README 写出 `expected.json`（两把私钥只给 sha256）。
2. 私有侧提供该签名密钥的 minisign 公钥文件；取其第二行。
3. 在客户端仓库构建两种工具：

   ```sh
   make checkbundle DEV_BUNDLE_KEYS=<公钥文件第二行>   # 开发构建，信任该测试公钥
   cp bin/checkbundle <临时目录>/checkbundle-dev
   make checkbundle VERSION=1.2.3                      # 发布构建，只信任内置公钥
   cp bin/checkbundle <临时目录>/checkbundle-release
   ```

4. 把三个文件放进仓库之外的临时目录，分别运行：
   - `checkbundle-dev <目录>`：应为 `result: OK`、所有字段“一致”、退出码 0；
   - `checkbundle-release <目录>`：应为 `result: BUNDLE_SIGNATURE_INVALID`、退出码 1（测试公钥不在内置集合中）。
5. 把结果按下文格式记入本文；不符时按“契约问题记录”填写。

## 材料禁令

- 验收材料（设备包、`expected.json`、私有侧公钥）不进仓库，留在临时目录，验收后删除。
- 不用真实设备包，不用生产签名密钥；测试设备包只用文档保留地址。
- 仓库中不写员工信息、Hub 地址、凭据、个人账号。
- 真实设备包公钥只能由项目负责人提供后写入内置集合，不经 `DEV_BUNDLE_KEYS` 注入。

## 契约问题记录格式

每条只写字段名（或文件名、层名）与现象，不写任何字段值、密钥或设备包内容：

```text
- 日期：YYYY-MM-DD
  来源：私有侧验收 / 盲测演练
  位置：<字段名、文件名或层名>
  现象：<checkbundle 的结果码与层，或哪一方如何理解>
  处理：<改契约文档（提高版本）/ 改签发方 / 改客户端 / 待定>
```

## 盲测演练结果

2026-12-07，在私有侧尚不支持 v3 的情况下，用一个独立签发实现模拟私有侧：

- 实现者只读 `bundle-v3.md`、`signing.md`、`bundle-v3.schema.json` 与 checkbundle README，不读客户端代码与测试向量；与计划“只读 bundle-v3.md 与 signing.md”的偏差：schema 是 `bundle-v3.md` 引用的契约文件，README 只用于写 `expected.json`，签发程序本身只依据契约文件；
- 在仓库之外的临时目录，用 Go 标准库与 Go 的 x/crypto 模块（blake2b、ssh）写签发程序，运行时生成一次性签名密钥（私钥不落盘）与设备密钥，签发一个带两条线路（其一为中文名）与 `mtu` 的设备包；
- 未使用官方 `minisign`、未下载任何东西。

结果：

| 工具 | 结果 |
| --- | --- |
| 开发构建，注入该公钥 | `OK`，18 个字段全部一致，退出码 0 |
| 发布构建 | `BUNDLE_SIGNATURE_INVALID`，层 `signature`，退出码 1 |
| `make cross VERSION=1.2.3 DEV_BUNDLE_KEYS=…` | 报错退出，未构建 |

材料留在临时目录，未进仓库。

实现者记下的契约文档不清楚之处（只记位置与现象），留待私有侧验收时一并确认：

- 位置：`vm_hostname` 与 `device_id`。现象：文档未说明两者关系；示例像是 `oci-hub-` 加 `device_id`，但 `device_id` 最长 28 字符、`vm_hostname` 后缀最长 20 字符，长 id 无法如此派生。处理：待定（问私有侧现有规则）。
- 位置：`tls_certificate_sha256`。现象：未说明签发方从哪里取得桌面入口证书。处理：待定（属私有侧流程）。
- 位置：`client-key`。现象：未说明 OpenSSH 私钥的注释可否为空。处理：待定；客户端只要求文档写明的格式。
- 位置：`manifest.json.minisig` 的可信注释。现象：内容不受约束，实样用 `timestamp:N sample`，官方 minisign 用制表符分隔的 `timestamp`/`file`/`hashed`；未说明客户端是否读取。处理：可在文档中写明客户端不解释其内容。
- 位置：`tool_version`。现象：未说明第三方签发工具应填什么，预发布版本是否可以（schema 允许）。处理：待定。
- 位置：`manifest.json` 排版与 zip 细节（创建者版本、时间戳、数据描述符、zip64）。现象：只能从“允许 JSON 空白”与条目规则推断都可接受。处理：可在文档中写明未列出的即不检查。
- 位置：`expected.json` 的 `mtu`。现象：未说明省略 `mtu` 的声明能否与显式写 1280 的设备包相符。处理：已在 checkbundle README 写明按生效值比较，两者相符。
- 位置：两份文档对测试向量与其他契约文件的链接。现象：演练的实现者不可读这些文件，只能用 20 字节的签名实样自查。处理：真实交接时一并交付测试向量。

## 私有侧验收结果

2026-12-07，私有侧用改造后的 `wsctl` 签发代码（`wsctl/hub-bundle.py` 的 `payload`，签名在 `wsctl/hub-minisign.py`）按上文验收步骤做了一次：

- 在仓库之外的临时目录，运行时生成一次性 minisign 签名密钥（私钥只在内存中，公钥文件给验收用）；设备 ssh 密钥用 `ssh-keygen -t ed25519 -N ''`（与 `wsctl` 相同，带默认注释），WireGuard 密钥用 `wg genkey`，Hub 主机密钥、Hub WireGuard 公钥与桌面入口证书也是当场生成的测试材料；地址都是文档保留地址；
- 设备 ID 与员工 ID 故意取不同的值，`vm_hostname` 按员工 ID、`ssh_alias` 与 `tunnel_name` 按设备 ID 派生；与 `wsctl` 一样只写一条线路、不写 `mtu`；
- `expected.json` 按 checkbundle README 写出，两把私钥只给 sha256；
- 契约文件以 `158deab` 为准，验收工具在基线 `3d3ed9b` 上构建。

| 工具 | 结果 |
| --- | --- |
| 开发构建，注入该测试公钥 | `OK`，18 个字段全部一致，退出码 0 |
| 发布构建（`VERSION=1.2.3`） | `BUNDLE_SIGNATURE_INVALID`，层 `signature`，退出码 1 |

`wsctl` 的单元测试另外核对：签名代码对 RFC 8032 测试向量、signing.md 的实样和官方 minisign 对照向量（`ED` 通过、旧式 `Ed` 拒绝）；`wsctl` 自己的结构检查接受全部正向向量，拒绝 schema、zip 与清单版本类的反向向量。

材料留在临时目录，未进仓库，验收后删除。

### 盲测演练遗留问题的答复

按 `wsctl` 的真实做法回答；以下都与契约一致，没有发现需要改契约的冲突。

- 位置：`vm_hostname` 与 `device_id`。答复：两者不相互派生。`vm_hostname` 是 `oci-hub-` 加员工 ID（员工 ID 规则 `[a-z][a-z0-9-]{0,19}`，每名员工一台 VM）；`device_id` 默认等于员工 ID，开户时可另给（规则同契约，最长 28 字符）；`ssh_alias` 与 `tunnel_name` 由 `device_id` 派生。处理：无需改契约；客户端不应假设 `vm_hostname` 等于 `oci-hub-` 加 `device_id`。
- 位置：`tls_certificate_sha256`。答复：取自 BWS 中该员工工作区记录的前端证书摘要。证书由 `wsctl` 在开通 VM 浏览器入口时生成一次、之后不轮换，部署到 VM 的 8443 入口；打包时包内的值必须与 BWS 记录一致，否则停止。处理：属私有侧流程，无需改契约。
- 位置：`tool_version`。答复：`wsctl` 写 `3.0.0`，表示它签发的包格式版本（v2 时期为 `2.0.0`），不是 `wsctl` 代码的版本，不用预发布版本。处理：无需改契约。
- 位置：`client-key` 的注释。答复：`wsctl` 用 `ssh-keygen` 的默认注释（非空）；验收时客户端接受。处理：无需改契约。
- 位置：`manifest.json.minisig` 的可信注释。答复：`wsctl` 写官方 minisign 的格式 `timestamp:<N>`、`file:manifest.json`、`hashed`（制表符分隔），`N` 取自 `issued_at`，使同一份清单重签得到相同字节。处理：同盲测建议，可在文档写明客户端不解释其内容。
- 位置：`manifest.json` 排版与 zip 细节。答复：`wsctl` 的清单是按键排序、非 ASCII 字符原样写出的 UTF-8 JSON；zip 由 Python `zipfile` 生成，Deflate，外部属性只有权限位，时间戳固定为 1980-01-01。验收时客户端接受。
- 位置：`mtu`。答复：`wsctl` 不写，Hub 的用户侧 WireGuard 接口 MTU 为 1280，与客户端默认一致。
- 位置：`endpoints` 的端口。答复：Hub 用户侧 WireGuard 接口监听 UDP 51824，与契约一致；`wsctl` 只写一条线路，主机与 v2 的 `wireguard_endpoint` 相同。

### 已决定

- 2026-12-07，项目负责人决定：员工侧 bootstrap（`onboarding/`）不改为 v3。已有员工不需要再次 bootstrap；需要接入的员工改用 v3 客户端。
- 2026-12-07，项目负责人决定：所有设备包共用一把专用签名密钥，不与发布密钥、SSH 或 TLS 密钥共用；由 `wsctl` 在执行器上生成，私钥存 BWS（记录 `OCI_HUB_BUNDLE_SIGNING_V1`）。生成是一次性脚本 `create-bundle-signing-key.py`（不是 wsctl 动作），输出公钥；打包只读不建。
- 2026-12-07，项目负责人决定：执行器上已有的 v2 包用 v3 重建。`wsctl reissue` 遇到 v2 包时用同一打包请求重建 v3（密钥、地址、pin 不变），批准后替换旧包再发。

### 尚待决定

这些需项目负责人决定，私有侧未做：

- 正式公钥写入客户端内置集合：密钥本身已定（见上文“已决定”），尚未生成；部署后在执行器上运行一次 `create-bundle-signing-key.py`，把它输出的公钥写入 `embeddedBundleKeys`。
