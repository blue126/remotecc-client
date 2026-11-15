# userspace WireGuard agent prototype

wireguard-go + gVisor netstack 原型源码（无密钥）。评估文档：IaC docs/planning/2026-11-14-userspace-wireguard-agent.md（未提交，在 worktree priceless-mahavira-630b32）。
构建：GOPROXY 可用时 `go build -o wgagent .`；用法见 main.go 的 usage。
