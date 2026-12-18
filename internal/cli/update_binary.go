package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/remote"
)

// updateURLQueryRegex 匹配 URL 查询串（含 "?"），用于错误文本脱敏。
//
// 只读编译结果；自动更新错误可能回显下载地址，剥离 userinfo 后仍需去掉查询串，
// 避免把签名/token 等参数带入终端或日志。
var updateURLQueryRegex = regexp.MustCompile(`\?[^\s"'<>]+`)

// redactUpdateError 返回用于 update 命令展示与返回的脱敏错误文本。
//
// 先经 netx.RedactURLUserinfo 剥离 URL userinfo，再把 URL 查询串替换为
// "?<redacted>"；不读取/输出响应体。
func redactUpdateError(err error) string {
	text := netx.RedactURLUserinfo(err.Error())
	return updateURLQueryRegex.ReplaceAllString(text, "?<redacted>")
}

// 自动更新（cfdata update）使用的下载与超时约束。
const (
	// updateMaxBinaryBytes 是新二进制下载上限（256 MiB）。
	//
	// 发布产物约数十 MiB；上限仅用于防止异常/恶意响应耗尽磁盘与内存。
	updateMaxBinaryBytes = 256 << 20
	// updateMaxChecksumBytes 是 .sha256 校验文件读取上限（4 KiB）。
	updateMaxChecksumBytes = 4 << 10
	// updateMetadataTimeout 是获取最新 Release 元数据的整体超时。
	updateMetadataTimeout = 20 * time.Second
	// updateBinaryTimeout 是下载并校验二进制的整体超时。
	updateBinaryTimeout = 5 * time.Minute
	// updateNetworkTimeout 是自动更新 HTTP 客户端的单请求超时。
	//
	// 二进制体积较大，慢网下需要比普通管理面请求更长的兜底；实际仍受各步骤
	// context 超时与取消约束。
	updateNetworkTimeout = 5 * time.Minute
)

// linuxAssetNames 返回指定架构对应的二进制与校验文件资产名。
//
// 仅支持 linux/amd64 与 linux/arm64（与发布脚本产物命名一致）；其它架构返回
// 明确的中文错误，由命令层直接展示。
func linuxAssetNames(arch string) (binaryName, checksumName string, err error) {
	switch arch {
	case "amd64", "arm64":
		base := "cfdata-linux-" + arch
		return base, base + ".sha256", nil
	default:
		return "", "", fmt.Errorf("当前架构 %s 不支持自动更新（仅支持 linux/amd64 与 linux/arm64）", arch)
	}
}

// parseSHA256Hex 严格解析 64 位十六进制 SHA-256 哈希。
//
// 发布脚本生成的 .sha256 内容仅含哈希（可能带尾随换行），因此先去除首尾空白，
// 再要求长度恰为 64 且全部为十六进制字符；带文件名、分段或非法字符均拒绝，
// 避免误把宽松文本当作校验值。返回值统一为小写，便于比较。
func parseSHA256Hex(raw []byte) (string, error) {
	text := strings.TrimSpace(string(raw))
	if len(text) != sha256.Size*2 {
		return "", errors.New("校验文件格式非法：应为 64 位十六进制 SHA-256")
	}
	if _, err := hex.DecodeString(text); err != nil {
		return "", errors.New("校验文件格式非法：应为 64 位十六进制 SHA-256")
	}
	return strings.ToLower(text), nil
}

// verifySHA256 校验 data 的 SHA-256 是否与 expected 一致。
//
// expected 为小写或大写十六进制均可；不一致时返回固定中文错误，不包含下载地址。
func verifySHA256(data []byte, expected string) error {
	sum := sha256.Sum256(data)
	actual := hex.EncodeToString(sum[:])
	if !strings.EqualFold(actual, expected) {
		return errors.New("下载的二进制 SHA-256 校验失败")
	}
	return nil
}

// shouldReplaceBinary 报告是否需要用最新 Release 替换当前二进制。
//
// 开发版（空或 "dev"）恒需要替换；其余版本按规范化后比较，同版本跳过替换
// （仍会照常更新数据）。latest 为空属于异常输入，按需要替换处理并由后续资产
// 选择报错。
func shouldReplaceBinary(current, latest string) bool {
	if remote.IsDevVersion(current) {
		return true
	}
	return !remote.SameVersion(current, latest)
}

// resolveExecutablePath 解析可执行文件的真实路径（处理符号链接）。
//
// os.Executable 可能返回符号链接路径；替换时必须写入真实文件，否则 rename 会
// 覆盖链接本身而不是目标。EvalSymlinks 失败或结果为空时返回错误。
func resolveExecutablePath(path string) (string, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(real) == "" {
		return "", errors.New("可执行文件真实路径为空")
	}
	return real, nil
}

// replaceExecutableAtomic 原子替换 path 指向的可执行文件。
//
// 流程：在目标同目录创建临时文件 → 写入 → Sync → Chmod(0755) → Close →
// os.Rename 覆盖目标。同目录可保证 rename 不跨文件系统；任何一步失败都会删除
// 临时文件，避免留下半截产物。Linux 允许覆盖正在运行的可执行文件（旧 inode
// 由运行中的进程继续持有）。
func replaceExecutableAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".cfdata-update-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		_ = tmp.Close()
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	// 先设置权限再 Close，确保最终文件具备可执行位（CreateTemp 默认 0600）。
	if err := tmp.Chmod(0o755); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	committed = true
	return nil
}
