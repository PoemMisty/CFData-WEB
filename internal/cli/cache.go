package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// runCacheCommand 处理 `cfdata cache clear` 子命令。
//
// 该子命令清理**进程当前运行基准目录**下的本地缓存文件（ips-v4.txt、ips-v6.txt、
// locations.json、GeoLite2-ASN.mmdb），与 config/reset（重置配置）相互独立，不读取
// 也不改写配置。`clear` 必须紧跟 `cache`。为可预期性，本命令**忽略** `--config`、
// `--dns`、`--proxy`、`--debug` 等全局参数（仅 `--help` 生效）；全局参数仍被接受以
// 避免误用报错。清理结果逐项打印，存在删除失败时返回错误以便以非零码退出。
func (a *app) runCacheCommand(ctx context.Context, args []string, version string) error {
	if len(args) == 0 || args[0] != "clear" {
		return errors.New("用法: cfdata cache clear")
	}
	fs := a.newFlagSet("cache")
	var g globalFlags
	registerGlobalFlags(fs, &g)
	fs.Usage = func() {
		fmt.Fprintln(a.errOut, "用法: cfdata cache clear")
		fmt.Fprintln(a.errOut, "说明: 清理运行基准目录下的本地缓存，忽略 --config/--dns/--proxy/--debug 等全局参数。")
		fs.PrintDefaults()
	}
	if done, err := a.parseCommandFlags(fs, args[1:], &g, version); done {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("cache clear 不接受多余参数: %s", strings.Join(fs.Args(), " "))
	}
	// ctx 当前未参与文件删除（清理是同步、短时操作），保留参数以符合网络/任务入口
	// 统一接收 context 的约定；若未来引入取消语义可在此检查 ctx.Err()。
	_ = ctx
	result := a.deps.clearCache()
	a.printf("已删除: %s\n", formatCacheList(result.Deleted))
	a.printf("原本不存在: %s\n", formatCacheList(result.Missing))
	if len(result.Failed) > 0 {
		a.printf("清理失败: %s\n", strings.Join(result.Failed, "；"))
		return errors.New("本地缓存清理部分失败")
	}
	a.printf("%s\n", result.Reminder)
	return nil
}

// formatCacheList 把文件名列表格式化为逗号分隔文本；空列表返回“无”。
func formatCacheList(items []string) string {
	if len(items) == 0 {
		return "无"
	}
	return strings.Join(items, "、")
}
