package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/geo"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/remote"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
)

// ipsMaxBytes 是官方 IP 段响应体上限（8 MiB）。
//
// 官方 IPv4/IPv6 段文本远小于该值；设置上限仅用于防止异常/恶意响应耗尽内存。
const ipsMaxBytes = 8 << 20

// 更新失败提示文案，不含任何底层细节，可直接展示给用户。
const (
	// updateCheckFailedMessage 是版本检查失败时的固定提示。
	updateCheckFailedMessage = "检查更新失败，请稍后重试"
	// updateDataFailedPrefix 是数据更新失败时的前缀，后接已脱敏的错误文本。
	updateDataFailedPrefix = "数据更新失败: "
)

// updateDataTarget 描述一次数据更新所需下载的远端地址与本地落盘路径。
type updateDataTarget struct {
	// url 是下载地址。
	url string
	// path 是运行基准目录下的原子写回路径（已解析为绝对路径）。
	path string
	// limit 是响应体读取上限（字节）。
	limit int64
}

// defaultUpdateData 下载官方 IP 段与位置数据并原子写回运行基准目录。
//
// 依次拉取 ips-v4、ips-v6、locations.json：单项失败不影响其余项，最终用
// errors.Join 汇总。下载经按配置代理构造的管理面客户端完成，并在返回前释放
// 空闲连接。错误文本已由 fetchBytesLimited 脱敏，可安全展示。
func defaultUpdateData(ctx context.Context, cfg config.File, logf func(string, ...any)) error {
	client := defaultHTTPClient(cfg, downloadTimeout, logf)
	defer client.CloseIdleConnections()

	targets := [...]updateDataTarget{
		{url: officialIPsV4URL, path: runtimepath.Resolve(officialIPsV4File), limit: ipsMaxBytes},
		{url: officialIPsV6URL, path: runtimepath.Resolve(officialIPsV6File), limit: ipsMaxBytes},
		{url: geo.DefaultLocationsURL, path: runtimepath.Resolve(locationsCachePath), limit: locationsMaxBytes},
	}

	var errs []error
	for _, target := range targets {
		if err := downloadOne(ctx, client, target); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// downloadOne 下载单个目标并以原子写方式保存到其本地路径。
//
// 先经 fetchBytesLimited 拉取并限制大小，再调用 scan.WriteFileAtomic 写盘，
// 避免中断时留下半截文件。任一阶段失败都返回带脱敏文本的可读错误。
func downloadOne(ctx context.Context, client *http.Client, target updateDataTarget) error {
	data, err := fetchBytesLimited(ctx, client, target.url, target.limit)
	if err != nil {
		return err
	}
	if err := scan.WriteFileAtomic(target.path, data); err != nil {
		return fmt.Errorf("写入 %s 失败: %w", target.path, err)
	}
	return nil
}

// update 执行主菜单「更新」：检查版本后更新数据。
//
// 流程：
//   - 加载配置并套用显式全局参数（仅内存副本，不写盘）；
//   - 版本检查失败只打印固定文案并继续数据更新；
//   - 重新下载 ips-v4、ips-v6、locations.json 并原子写回运行基准目录。
//
// 任何子步骤失败都只打印并返回 nil（菜单继续）；上下文取消时返回 ctx.Err()，
// 与其它菜单流程保持一致。
func (s *menuState) update(ctx context.Context) error {
	cfg, err := s.app.deps.loadConfig(s.cfgPath)
	if err != nil {
		s.app.printf("加载配置失败: %v\n", err)
		return nil
	}
	cfg = s.applyGlobals(cfg)
	// 菜单更新路径同样按 runtime.debug 接入调试日志，保持与扫描/精简/上传一致。
	s.app.enableDebug(cfg.Runtime.Debug)

	s.checkVersion(ctx, cfg)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}

	s.app.printf("正在更新数据...\n")
	if err := s.app.deps.updateData(ctx, cfg, s.app.logf); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		s.app.printf("%s%s\n", updateDataFailedPrefix, netx.RedactURLUserinfo(err.Error()))
		return nil
	}
	s.app.printf("数据已更新（ips-v4、ips-v6、locations）\n")
	return nil
}

// checkVersion 检查当前与最新版本并打印结果。
//
// 使用按配置代理构造的管理面客户端，并派生 downloadTimeout 超时上下文；失败
// 只写脱敏日志并打印固定文案，绝不回显底层错误（可能含 URL/凭据）。成功时
// 打印当前/最新版本、是否有更新，以及存在更新且 URL 非空时的下载地址。
//
// 该函数不返回错误：版本检查失败不应阻断后续数据更新。
func (s *menuState) checkVersion(ctx context.Context, cfg config.File) {
	client := defaultHTTPClient(cfg, downloadTimeout, s.app.logf)
	defer client.CloseIdleConnections()

	reqCtx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()

	info, err := s.app.deps.checkLatest(reqCtx, client, s.version)
	if err != nil {
		s.app.logf("CLI 检查更新失败: %s", netx.RedactURLUserinfo(err.Error()))
		s.app.printf("%s\n", updateCheckFailedMessage)
		return
	}
	s.app.printf("当前版本: %s\n", remote.FormatVersion(s.version))
	s.app.printf("最新版本: %s\n", info.Latest)
	if info.HasUpdate {
		s.app.printf("发现新版本\n")
	} else {
		s.app.printf("已是最新版本\n")
	}
	if info.HasUpdate && info.URL != "" {
		s.app.printf("下载地址: %s\n", info.URL)
	}
}
