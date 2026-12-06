# userspace WireGuard agent prototype

wireguard-go + gVisor netstack 原型源码（无密钥）。评估文档（2026-11-14）不公开；结论是不采用纯用户态代理，改为特权守护进程 + TUI，见 `docs/forged-idea.md`。
构建：GOPROXY 可用时 `go build -o wgagent .`；用法见 main.go 的 usage。
