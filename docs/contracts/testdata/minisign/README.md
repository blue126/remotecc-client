# 官方 minisign 对照向量

**仅测试。** 由官方 `minisign` 0.12（Debian trixie 的 `minisign` 0.12-1）在一次性容器里生成，
用来核对本仓库自写的验签代码。签名私钥只存在于该容器中，随容器销毁。格式见
[signing.md](../../signing.md)。

- `minisign.pub`：公钥文件（由容器内的 `key.pub` 改名）。
- `message`：被签名的消息，20 字节，没有结尾换行。
- `message.minisig`：默认选项的 `ED` 签名，可信注释由工具生成；应通过。
- `message.custom.minisig`：`ED` 签名，自定义的中文可信注释；应通过。
- `message.legacy.minisig`：旧式 `Ed` 签名（`-l`）。官方工具能验证它，客户端必须拒绝。

镜像 `debian@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2`
（trixie-slim，arm64），容器内的命令：

```
apt-get update && apt-get install -y --no-install-recommends minisign
minisign -G -W -p key.pub -s key.sec
printf '%s' '{"schema_version":3}' > message
minisign -S -s key.sec -m message -x message.minisig
minisign -S -s key.sec -m message -x message.custom.minisig -t '官方 minisign 对照向量'
minisign -S -l -s key.sec -m message -x message.legacy.minisig
```

不要手工修改。重新生成会得到新的密钥，需整组替换。
