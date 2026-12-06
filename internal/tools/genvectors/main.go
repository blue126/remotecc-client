// Command genvectors writes the signed test vectors of the device bundle v3
// contract. Every run makes new throwaway keys in memory and replaces the
// whole vector directory; signing keys are never written. It is run by
// "make vectors", not by "go generate", because its output is random.
//
// The signing code here serves the vectors only and is not part of the
// remotecc binary.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// vectorDir is slash-separated and relative to the repository root.
const vectorDir = "docs/contracts/testdata/bundle-v3"

const readme = `# 设备包 v3 测试向量

**仅测试。** 这里的密钥不对应任何真实设备，地址均为文档保留地址。

由 ` + "`make vectors`" + `（` + "`internal/tools/genvectors`" + `）整组生成，不要手工修改。每次运行都在内存中
生成新的签名密钥，写出公钥与签名后丢弃签名私钥；每个 zip 内的 ` + "`wg.key`" + ` 与 ` + "`client-key`" + ` 是
同一次运行生成的、只用于测试的设备私钥。仓库里没有任何签名私钥。

- ` + "`vectors.json`" + `：每个向量的名称、说明、预期结果码 ` + "`code`" + `、首个失败的层 ` + "`layer`" + `（0 表示通过）；
  正向向量另有全局签名输入的 hex；` + "`params`" + ` 是让缺陷可观察的公开信息。
- ` + "`bundle-keyset.pub`" + `：测试设备包公钥集合，由若干 minisign 公钥文件首尾相接而成。
- ` + "`release-keyset.pub`" + `：测试发布公钥集合，不能用来验证设备包。
- ` + "`<向量名>/`" + `：` + "`device-bundle.zip`" + ` 与 ` + "`device-bundle.sha256`" + `。

校验分层见 [bundle-v3.md](../../bundle-v3.md)，签名格式见 [signing.md](../../signing.md)。
`

// findRoot walks up from dir to the directory holding go.mod.
func findRoot(dir string) (string, error) {
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("go.mod not found above the working directory")
		}
		dir = parent
	}
}

// write replaces dir with outs. The new tree is written next to dir first,
// so that a failure while writing leaves the old vectors in place.
func write(dir string, outs []output) error {
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".genvectors-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	for _, o := range outs {
		p := filepath.Join(tmp, filepath.FromSlash(o.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, o.Data, 0o644); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return os.Rename(tmp, dir)
}

func run() error {
	wd, err := os.Getwd()
	if err != nil {
		return err
	}
	root, err := findRoot(wd)
	if err != nil {
		return err
	}
	outs, err := generate()
	if err != nil {
		return err
	}
	return write(filepath.Join(root, filepath.FromSlash(vectorDir)), outs)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "genvectors:", err)
		os.Exit(1)
	}
}
