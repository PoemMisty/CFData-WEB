//go:build linux

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/remote"
)

// updateSupported 报告当前构建是否提供 cfdata update 子命令。
//
// 仅 Linux 实现自动更新（运行中替换可执行文件）；其它平台不注册、不在帮助与
// 可用子命令列表中展示。
func updateSupported() bool { return true }

// defaultRestartProcess 用 syscall.Exec 以新二进制替换当前进程。
//
// argv 沿用当前进程参数，env 沿用当前环境；exec 成功不返回，失败返回错误供调用方
// 提示用户手动重启。
func defaultRestartProcess(path string, argv, env []string) error {
	return syscall.Exec(path, argv, env)
}

// runUpdateCommand 执行 `cfdata update`（仅 Linux）：更新二进制与数据。
//
// 参数解析：仅接受全局参数，额外位置参数报错；配置经 a.loadConfig 加载并套用显式
// 全局参数（仅内存副本，不写盘）。实际更新流程见 executeUpdate。
func (a *app) runUpdateCommand(ctx context.Context, args []string, version string) error {
	fs := a.newFlagSet("update")
	var g globalFlags
	registerGlobalFlags(fs, &g)
	fs.Usage = func() {
		fmt.Fprintln(a.errOut, "用法: cfdata update [--config 路径] [全局参数]")
		fmt.Fprintln(a.errOut, "说明: 仅 Linux；从 GitHub 最新 Release 下载当前架构（amd64/arm64）二进制并校验 SHA-256，")
		fmt.Fprintln(a.errOut, "      原子替换当前可执行文件，并刷新 ips-v4、ips-v6 与 locations 数据。")
		fmt.Fprintln(a.errOut, "      二进制被替换后，交互终端会询问是否立即重启（[y/N]）；否则重启后生效。")
		fs.PrintDefaults()
	}
	if done, err := a.parseCommandFlags(fs, args, &g, version); done {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("update 不接受额外参数: %s", strings.Join(fs.Args(), " "))
	}
	cfg, err := a.loadConfig(fs, &g)
	if err != nil {
		return fmt.Errorf("加载配置失败: %w", err)
	}
	return a.executeUpdate(ctx, cfg, version)
}

// executeUpdate 执行自动更新主体：获取最新 Release → 必要时替换二进制 → 更新数据。
//
// current 为当前构建版本；空或 "dev" 视为开发版，仍下载最新 Release 替换。
// 二进制步骤失败不阻止数据更新，任一步骤失败都会汇总为最终非零错误；错误文本
// 统一经 redactUpdateError 脱敏，且不在本函数内打印已返回的错误（由 main 单次
// 输出，避免重复）。仅当二进制实际替换成功且所有步骤均无错误时，才在交互终端
// 询问是否立即重启（选择否或非 TTY 时打印“重启后生效”，不自动重启）；若二进制
// 已替换但后续数据更新失败，仅打印提示并返回错误，不触发重启。
func (a *app) executeUpdate(ctx context.Context, cfg config.File, current string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	client := a.deps.newHTTPClient(cfg, updateNetworkTimeout, a.logf)
	defer client.CloseIdleConnections()

	metaCtx, cancelMeta := context.WithTimeout(ctx, updateMetadataTimeout)
	release, err := a.deps.fetchLatestRelease(metaCtx, client)
	cancelMeta()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("获取最新 Release 失败: %s", redactUpdateError(err))
	}
	a.printf("最新版本: %s\n", remote.FormatVersion(release.Tag))

	var errs []error
	replacedPath := ""
	if shouldReplaceBinary(current, release.Tag) {
		if remote.IsDevVersion(current) {
			a.printf("当前为开发版本，将更新二进制\n")
		} else {
			a.printf("当前版本: %s，准备更新二进制\n", remote.FormatVersion(current))
		}
		path, err := a.updateBinary(ctx, client, release)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			err = fmt.Errorf("二进制更新失败: %s", redactUpdateError(err))
			errs = append(errs, err)
		} else {
			replacedPath = path
			a.printf("二进制已更新到 %s\n", remote.FormatVersion(release.Tag))
		}
	} else {
		a.printf("当前版本 %s 已是最新版本，跳过二进制替换\n", remote.FormatVersion(current))
	}

	a.printf("正在更新数据...\n")
	if err := a.deps.updateData(ctx, cfg, a.logf); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		err = fmt.Errorf("%s%s", updateDataFailedPrefix, redactUpdateError(err))
		errs = append(errs, err)
	} else {
		a.printf("数据已更新（ips-v4、ips-v6、locations）\n")
	}

	if replacedPath != "" && len(errs) == 0 {
		if err := a.promptRestart(ctx, replacedPath); err != nil {
			errs = append(errs, err)
		}
	} else if replacedPath != "" {
		// 二进制已替换但有失败步骤：禁止重启以免 exec 丢弃尚未返回的错误，
		// 提示用户修复问题后手动重启即可启用新版本。
		a.printf("二进制已更新，但存在失败步骤未自动重启；修复后可手动重启以启用新版本\n")
	}
	return errors.Join(errs...)
}

// updateBinary 下载、校验并原子替换当前可执行文件，返回真实路径。
//
// 资产名按 runtime.GOARCH 生成（cfdata-linux-<arch> 与同名 .sha256）；校验文件
// 必须严格为 64 位十六进制哈希，二进制下载后校验不一致即拒绝替换。可执行文件路径
// 经 resolveExecutablePath 解析真实路径（处理符号链接），替换失败会清理临时文件。
func (a *app) updateBinary(ctx context.Context, client *http.Client, release remote.ReleaseInfo) (string, error) {
	binName, shaName, err := linuxAssetNames(runtime.GOARCH)
	if err != nil {
		return "", err
	}
	binAsset, ok := release.Asset(binName)
	if !ok {
		return "", fmt.Errorf("最新 Release 缺少资产 %s", binName)
	}
	shaAsset, ok := release.Asset(shaName)
	if !ok {
		return "", fmt.Errorf("最新 Release 缺少校验文件 %s", shaName)
	}

	dlCtx, cancel := context.WithTimeout(ctx, updateBinaryTimeout)
	defer cancel()

	shaRaw, err := fetchBytesLimited(dlCtx, client, shaAsset.DownloadURL, updateMaxChecksumBytes)
	if err != nil {
		return "", fmt.Errorf("下载校验文件失败: %w", err)
	}
	expected, err := parseSHA256Hex(shaRaw)
	if err != nil {
		return "", err
	}
	data, err := fetchBytesLimited(dlCtx, client, binAsset.DownloadURL, updateMaxBinaryBytes)
	if err != nil {
		return "", fmt.Errorf("下载二进制失败: %w", err)
	}
	if err := verifySHA256(data, expected); err != nil {
		return "", err
	}

	exePath, err := a.deps.executable()
	if err != nil {
		return "", fmt.Errorf("获取当前可执行文件路径失败: %w", err)
	}
	realPath, err := resolveExecutablePath(exePath)
	if err != nil {
		return "", fmt.Errorf("解析当前可执行文件真实路径失败: %w", err)
	}
	if err := a.deps.replaceExecutable(realPath, data); err != nil {
		return "", fmt.Errorf("替换二进制失败（请确认 %s 目录可写）: %w", filepath.Dir(realPath), err)
	}
	return realPath, nil
}

// promptRestart 在二进制替换且全部步骤成功后询问是否立即重启。
//
// 非交互终端（stdin 非 TTY）或用户选择否/直接回车时仅打印“重启后生效”，不重启；
// 选择是且 a.deps.restartProcess 成功时当前进程被新二进制替换（不会返回）。读取
// 确认失败或重启失败返回错误，由调用方计入非零退出。
func (a *app) promptRestart(ctx context.Context, realPath string) error {
	if a.isTerminal == nil || !a.isTerminal() {
		a.printf("重启后生效（当前非交互终端，未自动重启）\n")
		return nil
	}
	yes, err := a.askUpdateRestart(ctx)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("读取重启确认失败: %w", err)
	}
	if !yes {
		a.printf("重启后生效\n")
		return nil
	}
	if err := a.deps.restartProcess(realPath, os.Args, os.Environ()); err != nil {
		return fmt.Errorf("重启失败，请手动重新运行: %w", err)
	}
	return nil
}

// askUpdateRestart 在交互终端读取 `[y/N]` 重启确认。
//
// 默认否：空输入、EOF 或非 y/yes/是 均返回 false；读取经 readLineWithContext 支持
// 上下文取消。
func (a *app) askUpdateRestart(ctx context.Context) (bool, error) {
	a.printf("是否立即重启以启用新版本？[y/N]: ")
	line, err := readLineWithContext(ctx, a.input())
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes", "是":
		return true, nil
	default:
		return false, nil
	}
}

// readLineWithContext 读取一行并允许上下文取消。
//
// 启动读取前先检查 ctx.Err()，已取消时不触碰 reader；读取在独立 goroutine 中
// 执行，结果通道带缓冲，取消提前返回时迟到的结果不会阻塞该 goroutine。
//
// 限制：底层 *bufio.Reader 的 ReadString 无法被 context 中断；若在阻塞读取期间
// 取消，该 goroutine 会保留到当前行结束/EOF 才退出并占用 stdin。因此本函数只用于
// 交互确认场景，调用方应避免在取消后继续复用同一 reader 进行并发读取。
func readLineWithContext(ctx context.Context, reader *bufio.Reader) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := reader.ReadString('\n')
		ch <- result{line: line, err: err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r := <-ch:
		return r.line, r.err
	}
}
