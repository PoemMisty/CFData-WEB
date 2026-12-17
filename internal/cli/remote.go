package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/export"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
)

// remoteFlags 是 remote 子命令的专属参数。
type remoteFlags struct {
	// file 是待上传文件路径。
	file string
	// target 是上传目标 github/edgetunnel。
	target string
	// tokenFile 是 GitHub token 文件覆盖。
	tokenFile string
}

// registerRemoteFlags 注册 remote 专属参数。
func registerRemoteFlags(fs *flag.FlagSet, f *remoteFlags) {
	fs.StringVar(&f.file, "file", "", "待上传文件路径")
	fs.StringVar(&f.target, "target", "", "上传目标 github/edgetunnel")
	fs.StringVar(&f.tokenFile, "token-file", "", "GitHub token 文件")
}

// runRemoteCommand 解析并执行 remote 子命令。
func (a *app) runRemoteCommand(ctx context.Context, args []string, version string) error {
	fs := a.newFlagSet("remote")
	var g globalFlags
	registerGlobalFlags(fs, &g)
	var f remoteFlags
	registerRemoteFlags(fs, &f)
	fs.Usage = func() {
		fmt.Fprintln(a.errOut, "用法: cfdata remote --target github|edgetunnel [--file 路径] [全局参数]")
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
		return fmt.Errorf("remote 不接受多余参数: %s", strings.Join(fs.Args(), " "))
	}
	if strings.TrimSpace(f.tokenFile) != "" {
		cfg.Output.GitHub.TokenFile = strings.TrimSpace(f.tokenFile)
	}
	return a.executeRemote(ctx, cfg, f)
}

// executeRemote 读取文件并按目标上传。
//
// 文件路径优先取 --file；缺省时用 export.ResolveFilename 依据 output.export.file
// 与 format 解析出导出实际文件名（如 cfdata-results→cfdata-results.txt），避免
// 默认配置下读到不存在的无扩展名文件。读取失败或内容为空时返回错误。目标为空时
// 按配置启用状态推断；同时启用 github 与 edgetunnel 时必须显式 --target。
func (a *app) executeRemote(ctx context.Context, cfg config.File, f remoteFlags) error {
	// 与 v1 对齐：快速上传（remote）是 v1 早退路径，不做地区/代理检测。
	path, err := a.remoteFilePath(cfg, f)
	if err != nil {
		return err
	}
	data, err := a.deps.readFile(runtimepath.Resolve(expandHomePath(path)))
	if err != nil {
		return fmt.Errorf("读取上传文件失败: %w", err)
	}
	content := string(data)
	if strings.TrimSpace(content) == "" {
		return errors.New("上传文件内容为空")
	}
	target, err := remoteTarget(cfg, f.target)
	if err != nil {
		return err
	}
	client := a.deps.newHTTPClient(cfg, uploadTimeout, a.logf)
	defer client.CloseIdleConnections()
	if target == "github" {
		url, err := a.uploadGitHubContent(ctx, cfg.Output.GitHub, content, client)
		if err != nil {
			return fmt.Errorf("上传到 GitHub 失败: %w", err)
		}
		a.printf("已上传到 GitHub: %s\n", url)
		return nil
	}
	if err := a.uploadEdgeTunnelContent(ctx, cfg.Output.EdgeTunnel, content, client); err != nil {
		return fmt.Errorf("上传到 EdgeTunnel 失败: %w", err)
	}
	a.printf("已上传到 EdgeTunnel\n")
	return nil
}

// remoteFilePath 解析待上传文件路径：显式 --file 优先，否则按导出配置解析最终文件名。
func (a *app) remoteFilePath(cfg config.File, f remoteFlags) (string, error) {
	if path := strings.TrimSpace(f.file); path != "" {
		return path, nil
	}
	path, err := export.ResolveFilename(cfg.Output.Export.File, cfg.Output.Export.Format)
	if err != nil {
		return "", fmt.Errorf("解析导出文件名失败: %w", err)
	}
	if strings.TrimSpace(path) == "" {
		return "", errors.New("必须通过 --file 指定上传文件")
	}
	return path, nil
}

// remoteTarget 归一化上传目标：显式值优先，否则按配置启用状态推断。
//
// 同时启用 github 与 edgetunnel 时无法推断唯一目标，返回错误要求显式 --target。
func remoteTarget(cfg config.File, raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "github":
		return "github", nil
	case "edgetunnel":
		return "edgetunnel", nil
	case "":
		github, edge := cfg.Output.GitHub.Enabled, cfg.Output.EdgeTunnel.Enabled
		if github && edge {
			return "", errors.New("GitHub 与 EdgeTunnel 均已启用，请通过 --target 明确指定 github 或 edgetunnel")
		}
		if github {
			return "github", nil
		}
		if edge {
			return "edgetunnel", nil
		}
		return "", errors.New("必须通过 --target 指定 github 或 edgetunnel")
	default:
		return "", fmt.Errorf("--target 仅支持 github 或 edgetunnel，实际为 %q", raw)
	}
}
