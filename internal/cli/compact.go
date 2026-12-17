package cli

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
)

// 地址库精简的拨号参数（对齐 legacy 与 ws 处理器）。
const (
	// compactThreads 是精简并发，固定 100（对齐 ws 处理器默认）。
	compactThreads = 100
	// compactDialPort 是精简拨号端口。
	compactDialPort = 80
	// compactTimeout 是单次拨号超时。
	compactTimeout = time.Second
	// compactMaxEmptyRounds 是连续无新命中的停止阈值。
	compactMaxEmptyRounds = 2
)

// runCompactCommand 解析并执行 compact 子命令。
func (a *app) runCompactCommand(ctx context.Context, args []string, version string) error {
	fs := a.newFlagSet("compact")
	var g globalFlags
	registerGlobalFlags(fs, &g)
	fs.Usage = func() {
		fmt.Fprintln(a.errOut, "用法: cfdata compact [全局参数]")
		fs.PrintDefaults()
	}
	if done, err := a.parseCommandFlags(fs, args, &g, version); done {
		return err
	}
	cfg, err := a.loadConfig(fs, &g)
	if err != nil {
		return err
	}
	if err := config.Validate(cfg); err != nil {
		return fmt.Errorf("配置校验失败: %w", err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("compact 不接受多余参数: %s", strings.Join(fs.Args(), " "))
	}
	return a.executeCompact(ctx, cfg, newProgressReporter(a.out, cfg.Runtime.Progress))
}

// executeCompact 读取官方 IPv4 源、轮询精简并原子覆盖 ips-v4.txt。
//
// 零命中时提示并保留原库；取消或写盘失败返回错误，同样不覆盖原库。
func (a *app) executeCompact(ctx context.Context, cfg config.File, reporter *progressReporter) error {
	// 与 v1 对齐：compact 是 v1 早退路径，不做地区/代理检测。
	client := a.deps.newHTTPClient(cfg, downloadTimeout, a.logf)
	defer client.CloseIdleConnections()
	reporter.stage("IPv4 地址库精简：加载地址库")
	// OnProgress 在每轮内多次回调；仅当 pass 变化时更新阶段，避免同轮重复打印
	// stage。pass 可能与进度回调并发触发，用局部互斥量保护 lastPass 与阶段切换。
	var progressMu sync.Mutex
	lastPass := -1
	result, err := a.deps.runCompact(ctx, scan.CompactOptions{
		Source:         a.deps.officialSource(4, client),
		Dialer:         a.deps.newDialer(cfg),
		Threads:        compactThreads,
		Timeout:        compactTimeout,
		DialPort:       compactDialPort,
		MaxEmptyRounds: compactMaxEmptyRounds,
		OnProgress: func(pass, done, total, found int) {
			progressMu.Lock()
			if pass != lastPass {
				lastPass = pass
				reporter.stage("IPv4 地址库精简：第 %d 轮精简", pass)
			}
			progressMu.Unlock()
			reporter.progress(done, total)
		},
	})
	if err != nil {
		return fmt.Errorf("IPv4 地址库精简失败: %w", err)
	}
	if len(result.Subnets) == 0 {
		a.printf("未发现任何可保留的 IPv4 子网，已保留原始地址库\n")
		return nil
	}
	content := []byte(strings.Join(result.Subnets, "\n") + "\n")
	target := runtimepath.Resolve(officialIPsV4File)
	if err := a.deps.writeFileAtomic(target, content); err != nil {
		return fmt.Errorf("写入精简地址库失败: %w", err)
	}
	a.printf("已精简 IPv4 地址库，保留 %d 个子网到 %s\n", len(result.Subnets), target)
	return nil
}
