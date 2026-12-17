package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
)

// maxIPListBytes 是下载 IP 列表响应体的读取上限（8 MiB）。
//
// 与 CLI 的 ipsMaxBytes 保持一致：官方 IP 段文本远小于该值，设置上限用于防止
// 异常/恶意响应耗尽内存。超过上限时返回错误且不写回缓存，避免截断内容落盘。
const maxIPListBytes = 8 << 20

// Source 抽象官方 IP 段输入，便于文件、URL、内存注入等多种来源统一处理。
//
// Load 应尽量在可能阻塞前检查 ctx.Err() 并返回；但已进入的阻塞操作（如
// os.ReadFile、HTTP 读取）能否及时中断取决于底层实现，本接口不承诺强可中断。
// 返回的字节切片归调用方所有，实现不应在返回后继续修改它。是否可并发调用由
// 具体类型说明（无内部可变状态者通常可并发）。
type Source interface {
	// Load 读取完整 IP 段文本；应在可能阻塞前检查 ctx 取消并返回对应错误。
	Load(ctx context.Context) ([]byte, error)
}

// bytesSource 是内存字节来源。
type bytesSource struct {
	data []byte
}

// BytesSource 以内存字节构造 Source，适合测试或已持有内容的场景。
func BytesSource(data []byte) Source {
	return bytesSource{data: data}
}

// Load 返回内存内容；ctx 已取消时优先返回取消错误。
func (s bytesSource) Load(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.data, nil
}

// fileSource 是本地文件来源。
type fileSource struct {
	path string
}

// FileSource 以本地文件路径构造 Source。
func FileSource(path string) Source {
	return fileSource{path: path}
}

// Load 读取本地文件；ctx 已取消时优先返回取消错误。
func (s fileSource) Load(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return os.ReadFile(runtimepath.Resolve(s.path))
}

// FileOrURLSource 是“本地优先、缺失再下载”的官方 IP 段来源。
//
// 行为：
//   - LocalPath 可读则直接返回本地内容，不发起网络请求；
//   - 本地不存在（os.ErrNotExist）时用 Client GET URL；Client 为 nil 时使用注入
//     统一内嵌根证书池（仅内嵌 CA，不读取或回退系统证书池）的独立客户端；
//   - Cache 为 true 且下载成功时把内容原子写回 LocalPath（0644，非敏感数据）；
//     LocalPath 为空时跳过写回；
//   - 读取失败（非“不存在”）、URL 为空、HTTP 非 2xx、读取响应失败均返回错误。
//
// 并发：Load 自身不持有可变状态；Cache=false 时多个 goroutine 可并发安全调用。
// Cache=true 时每次写回使用同目录临时文件 + rename，保证单次写回原子、不会产生
// 截断目标；但不提供跨调用互斥，多个并发写回最终为“最后写入者胜”。
type FileOrURLSource struct {
	// LocalPath 是本地缓存/种子文件路径。
	LocalPath string
	// URL 是本地文件缺失时的下载地址。
	URL string
	// Client 是可选 HTTP 客户端；nil 时使用注入统一根证书池的独立客户端。
	Client *http.Client
	// Cache 表示下载成功后是否写回 LocalPath。
	Cache bool
}

// Load 按“本地优先、缺失下载”的顺序读取 IP 段内容。
func (s FileOrURLSource) Load(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	localPath := runtimepath.Resolve(s.LocalPath)
	data, err := os.ReadFile(localPath)
	if err == nil {
		return data, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("读取 IP 列表文件失败 %s: %w", localPath, err)
	}
	if strings.TrimSpace(s.URL) == "" {
		return nil, fmt.Errorf("IP 列表文件不存在且未提供下载地址: %s", s.LocalPath)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("构造 IP 列表下载请求失败: %w", err)
	}
	client := s.Client
	if client == nil {
		// 显式构造带统一内嵌根证书池的客户端，避免使用全局 http.DefaultClient
		// 而误用系统根证书；仅使用内嵌 CA。
		client = &http.Client{Transport: netx.DefaultTransportWithRootCAs()}
		// 仅关闭本函数兜底新建的 transport 的空闲连接，不触碰调用方注入的 client。
		defer client.CloseIdleConnections()
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("下载 IP 列表失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("下载 IP 列表失败: 非 2xx 状态码 %d", resp.StatusCode)
	}
	// 多读 1 字节以区分“恰好等于上限”与“超过上限”；超过时直接报错，不截断缓存。
	data, err = io.ReadAll(io.LimitReader(resp.Body, maxIPListBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取 IP 列表响应失败: %w", err)
	}
	if len(data) > maxIPListBytes {
		return nil, fmt.Errorf("下载 IP 列表失败: 响应体超过 8 MiB 上限")
	}
	if s.Cache && s.LocalPath != "" {
		if err := writeFileAtomic(localPath, data); err != nil {
			return nil, fmt.Errorf("缓存 IP 列表失败 %s: %w", localPath, err)
		}
	}
	return data, nil
}

// writeFileAtomic 以“同目录临时文件 → Sync → Close → Chmod 0644 → Rename”
// 原子替换 path，失败时清理临时文件且不截断既有目标。
//
// 临时文件与目标同目录，保证 Rename 在同一文件系统内原子。path 的目录为空时
// 使用 "."。失败路径会尽力删除临时文件；成功 Rename 后不再删除。
func writeFileAtomic(path string, data []byte) error {
	path = runtimepath.Resolve(path)
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	tmp, err := os.CreateTemp(dir, ".ips-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	committed = true
	return nil
}

// WriteFileAtomic 以原子替换方式写入 path，供需要复用 scan 落盘语义的调用方使用。
//
// 语义与 writeFileAtomic 完全一致：同目录临时文件 → Sync → Close → Chmod 0644 →
// Rename；失败时清理临时文件且不截断/覆盖既有目标；不写 BOM，权限固定 0644
// （非敏感数据）。path 的目录为空时使用 "."。
//
// 并发约束：非并发安全：依赖同目录临时文件 + rename 原子替换，不建议同一路径
// 并发写。单次写入对既有目标原子、不会产生截断文件，但多个并发写最终为“最后
// 写入者胜”。
func WriteFileAtomic(path string, data []byte) error {
	return writeFileAtomic(path, data)
}
