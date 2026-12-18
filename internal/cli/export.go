package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/export"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/remote"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
)

// uploadTimeout 是 CLI 上传操作的整体 HTTP 超时。
const uploadTimeout = 20 * time.Second

// exportFlags 是 official/nsb 共享的导出参数。
type exportFlags struct {
	// out 是输出文件名。
	out string
	// format 是导出格式（csv/txt）。
	format string
	// fields 是字段选择。
	fields string
	// custom 是自定义字段。
	custom string
	// ipType 是导出 IP 类型筛选。
	ipType string
	// qualified 是合格筛选。
	qualified string
	// v6Bracket 表示 TXT 是否给 IPv6 加方括号。
	v6Bracket bool
	// separator 是 TXT 分隔符。
	separator string
	// startRow 是开始行。
	startRow int
	// endRow 是结束行。
	endRow int
}

// registerExportFlags 注册共享导出参数。
func registerExportFlags(fs *flag.FlagSet, f *exportFlags) {
	fs.StringVar(&f.out, "out", "", "输出文件名")
	fs.StringVar(&f.format, "format", "", "导出格式 csv/txt")
	fs.StringVar(&f.fields, "fields", "", "导出字段（compact/all/ipport 或逗号分隔 key）")
	fs.StringVar(&f.custom, "custom", "", "自定义字段（标题:内容，逗号分隔）")
	fs.StringVar(&f.ipType, "export-ip-type", "", "导出 IP 类型 all/ipv4/ipv6")
	fs.StringVar(&f.qualified, "qualified", "", "合格筛选 all/qualified/unqualified")
	fs.BoolVar(&f.v6Bracket, "v6-bracket", false, "TXT 导出时给 IPv6 加方括号")
	fs.StringVar(&f.separator, "separator", "", "TXT 额外字段分隔符")
	fs.IntVar(&f.startRow, "start-row", 0, "导出开始行（从 1 起）")
	fs.IntVar(&f.endRow, "end-row", 0, "导出结束行（0 表示末尾）")
}

// applyExportFlags 把显式导出参数写入配置副本。
func applyExportFlags(target *config.Export, v flagVisitor, f exportFlags) {
	if v.has("out") {
		target.File = strings.TrimSpace(f.out)
	}
	if v.has("format") {
		target.Format = strings.TrimSpace(f.format)
	}
	if v.has("fields") {
		target.Fields = strings.TrimSpace(f.fields)
	}
	if v.has("custom") {
		target.Custom = f.custom
	}
	if v.has("export-ip-type") {
		target.IPType = strings.TrimSpace(f.ipType)
	}
	if v.has("qualified") {
		target.Qualified = strings.TrimSpace(f.qualified)
	}
	if v.has("v6-bracket") {
		target.V6Bracket = f.v6Bracket
	}
	if v.has("separator") {
		target.Separator = f.separator
	}
	if v.has("start-row") {
		target.StartRow = f.startRow
	}
	if v.has("end-row") {
		target.EndRow = f.endRow
	}
}

// uploadFlags 是 official/nsb 共享的上传参数。
type uploadFlags struct {
	// upload 是上传目标 none/github/edgetunnel/both。
	upload string
	// tokenFile 是 GitHub token 文件。
	tokenFile string
	// repo 是 owner/repo。
	repo string
	// branch 是目标分支。
	branch string
	// path 是仓库内路径。
	path string
	// message 是提交信息。
	message string
	// etHost 是 EdgeTunnel 主机。
	etHost string
	// etPassword 是 EdgeTunnel 密码。
	etPassword string
	// etMode 是 EdgeTunnel 模式。
	etMode string
}

// registerUploadFlags 注册共享上传参数。
func registerUploadFlags(fs *flag.FlagSet, f *uploadFlags) {
	fs.StringVar(&f.upload, "upload", "", "上传目标 none/github/edgetunnel/both")
	fs.StringVar(&f.tokenFile, "token-file", "", "GitHub token 文件")
	fs.StringVar(&f.repo, "repo", "", "GitHub 仓库 owner/repo")
	fs.StringVar(&f.branch, "branch", "", "GitHub 目标分支")
	fs.StringVar(&f.path, "path", "", "GitHub 仓库内路径")
	fs.StringVar(&f.message, "message", "", "GitHub 提交信息")
	fs.StringVar(&f.etHost, "et-host", "", "EdgeTunnel 主机")
	fs.StringVar(&f.etPassword, "et-password", "", "EdgeTunnel 密码")
	fs.StringVar(&f.etMode, "et-mode", "", "EdgeTunnel 模式 overwrite/append")
}

// applyUploadFlags 把显式上传参数写入配置副本；--upload 取值非法时返回错误。
func applyUploadFlags(out *config.Output, v flagVisitor, f uploadFlags) error {
	if v.has("upload") {
		switch strings.ToLower(strings.TrimSpace(f.upload)) {
		case "none":
			out.GitHub.Enabled, out.EdgeTunnel.Enabled = false, false
		case "github":
			out.GitHub.Enabled, out.EdgeTunnel.Enabled = true, false
		case "edgetunnel":
			out.GitHub.Enabled, out.EdgeTunnel.Enabled = false, true
		case "both":
			out.GitHub.Enabled, out.EdgeTunnel.Enabled = true, true
		default:
			return fmt.Errorf("--upload 仅支持 none、github、edgetunnel、both，实际为 %q", f.upload)
		}
	}
	if v.has("token-file") {
		out.GitHub.TokenFile = strings.TrimSpace(f.tokenFile)
	}
	if v.has("repo") {
		out.GitHub.Repo = strings.TrimSpace(f.repo)
	}
	if v.has("branch") {
		out.GitHub.Branch = strings.TrimSpace(f.branch)
	}
	if v.has("path") {
		out.GitHub.Path = strings.TrimSpace(f.path)
	}
	if v.has("message") {
		out.GitHub.Message = strings.TrimSpace(f.message)
	}
	if v.has("et-host") {
		out.EdgeTunnel.Host = strings.TrimSpace(f.etHost)
	}
	if v.has("et-password") {
		out.EdgeTunnel.Password = f.etPassword
	}
	if v.has("et-mode") {
		out.EdgeTunnel.Mode = strings.TrimSpace(f.etMode)
	}
	return nil
}

// exportOptionsFor 把配置中的导出分节转换为 export.Options。
//
// speedMin 是合格判定阈值（来自 official/nsb 的 speed.minMB）；输出.export 中的
// latencyMax/lossMax/speedMin 是独立的数值过滤条件，单独映射。
func exportOptionsFor(cfg config.File, speedMin float64) export.Options {
	e := cfg.Output.Export
	return export.Options{
		Format:            e.Format,
		Fields:            e.Fields,
		Custom:            e.Custom,
		IPType:            e.IPType,
		Qualified:         e.Qualified,
		V6Bracket:         e.V6Bracket,
		Separator:         e.Separator,
		StartRow:          e.StartRow,
		EndRow:            e.EndRow,
		QualifiedSpeedMin: speedMin,
		LatencyMax:        e.LatencyMax,
		LossMax:           e.LossMax,
		SpeedMin:          e.SpeedMin,
	}
}

// exportResults 渲染、写出结果并按配置上传。
func (a *app) exportResults(ctx context.Context, cfg config.File, rows []export.Row, speedMin float64) error {
	opts := exportOptionsFor(cfg, speedMin)
	// 日志按 Filter 后的行数统计：默认 renderExport（export.Render）内部会按
	// StartRow/EndRow/筛选条件过滤，直接用 len(rows) 会把过滤前结果误报为已导出。
	filtered := export.Filter(rows, opts)
	content, err := a.deps.renderExport(rows, opts)
	if err != nil {
		return fmt.Errorf("导出渲染失败: %w", err)
	}
	path, err := a.deps.writeExportFile(cfg.Output.Export.File, cfg.Output.Export.Format, content)
	if err != nil {
		return fmt.Errorf("写出导出文件失败: %w", err)
	}
	a.printf("已导出 %d 行到 %s\n", len(filtered), path)
	return a.uploadResults(ctx, cfg, content)
}

// uploadResults 按配置启用状态上传导出内容；未启用任何目标时直接返回。
func (a *app) uploadResults(ctx context.Context, cfg config.File, content string) error {
	github, edge := cfg.Output.GitHub.Enabled, cfg.Output.EdgeTunnel.Enabled
	if !github && !edge {
		return nil
	}
	client := a.deps.newHTTPClient(cfg, uploadTimeout, a.logf)
	defer client.CloseIdleConnections()
	if github {
		url, err := a.uploadGitHubContent(ctx, cfg.Output.GitHub, content, client)
		if err != nil {
			return fmt.Errorf("上传到 GitHub 失败: %w", err)
		}
		a.printf("已上传到 GitHub: %s\n", url)
	}
	if edge {
		if err := a.uploadEdgeTunnelContent(ctx, cfg.Output.EdgeTunnel, content, client); err != nil {
			return fmt.Errorf("上传到 EdgeTunnel 失败: %w", err)
		}
		a.printf("已上传到 EdgeTunnel\n")
	}
	return nil
}

// uploadGitHubContent 解析 token/仓库并调用 GitHub 上传。
func (a *app) uploadGitHubContent(ctx context.Context, gh config.GitHub, content string, client *http.Client) (string, error) {
	token, err := a.resolveGitHubToken(gh)
	if err != nil {
		return "", err
	}
	owner, repo, err := splitGitHubRepo(gh.Repo)
	if err != nil {
		return "", err
	}
	return a.deps.uploadGitHub(ctx, remote.GitHubOptions{
		Token:   token,
		Owner:   owner,
		Repo:    repo,
		Branch:  gh.Branch,
		Path:    gh.Path,
		Message: gh.Message,
		Content: content,
		Client:  client,
	})
}

// uploadEdgeTunnelContent 调用 EdgeTunnel 上传并输出状态提示。
func (a *app) uploadEdgeTunnelContent(ctx context.Context, et config.EdgeTunnel, content string, client *http.Client) error {
	return a.deps.uploadEdgeTunnel(ctx, remote.EdgeTunnelOptions{
		Host:     et.Host,
		Password: et.Password,
		Content:  content,
		Mode:     et.Mode,
		Client:   client,
		OnStatus: func(status string) { a.printf("EdgeTunnel: %s\n", status) },
	})
}

// resolveGitHubToken 读取 GitHub token：token 文件优先，其次内联 token。
//
// token 只返回给上传调用方，绝不打印；文件读取错误统一返回固定缺失错误，避免
// 泄露路径或文件内容。
func (a *app) resolveGitHubToken(gh config.GitHub) (string, error) {
	if path := strings.TrimSpace(gh.TokenFile); path != "" {
		data, err := a.deps.readFile(runtimepath.Resolve(expandHomePath(path)))
		if err != nil {
			return "", errors.New("GitHub token 文件不可读")
		}
		token := strings.TrimSpace(string(data))
		if token == "" {
			return "", errors.New("GitHub token 为空")
		}
		return token, nil
	}
	if token := strings.TrimSpace(gh.Token); token != "" {
		return token, nil
	}
	return "", errors.New("缺少 GitHub token，请通过 --token-file 或配置提供")
}

// splitGitHubRepo 把 owner/repo 拆成两段。
func splitGitHubRepo(repo string) (string, string, error) {
	parts := strings.Split(strings.TrimSpace(repo), "/")
	if len(parts) != 2 {
		return "", "", fmt.Errorf("GitHub 仓库格式应为 owner/repo，实际为 %q", repo)
	}
	owner, name := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	if owner == "" || name == "" {
		return "", "", fmt.Errorf("GitHub 仓库格式应为 owner/repo，实际为 %q", repo)
	}
	return owner, name, nil
}

// speedStageOptions 是 runSpeedStage 的输入参数集合，避免超长位置参数链。
type speedStageOptions struct {
	// speed 是测速配置（地址、并发、下限与上限）。
	speed config.Speed
	// items 是本次测速目标。
	items []speed.Item
	// dialer 是测速拨号器。
	dialer *netx.Dialer
	// reporter 是阶段与进度输出器。
	reporter *progressReporter
	// tls 决定 URL 无 scheme 时的 fallback scheme：CLI 官方详细测试恒按配置的
	// official.port 经 netx.IsTLSPort 判断（整批共用），非标直接使用 nsb.tls；
	// WS 批量测速则按每个目标端口逐项判定（有意差异，见 docs/TECHNICAL.md §5.5）。
	tls bool
	// stage 是调用方指定的阶段名（官方为「官方测速」、非标为「非标测速」），
	// 由共享函数统一作为当前进度阶段输出，避免调用方在进入前重复设置。
	stage string
}

// speedRateLimitNotice 是 CLI 批量测速触发连续 429 时的提示文案，与 WS/前端 V1 同义。
const speedRateLimitNotice = "检测到触发速率限制，请稍后重试或更换网络环境"

// runSpeedStage 执行批量测速并返回测量结果。
//
// opts.stage 作为当前进度阶段统一输出；opts.tls 决定 URL 无 scheme 时的 fallback
// scheme；失败时返回包含「测速失败」前缀的包装错误。批量测速因连续 429 提前停止
// （result.RateLimited）时仍按原语义返回已完成的 Measurements，仅追加固定中文限流
// 提示，不改变成功/失败语义（与 WS 透传 rateLimited 给前端展示一致）。
func (a *app) runSpeedStage(ctx context.Context, opts speedStageOptions) ([]speed.Measurement, error) {
	// 用 %s 传入阶段名，避免把调用方字符串当作格式串（也满足 vet 的常量格式串检查）。
	opts.reporter.stage("%s", opts.stage)
	result, err := a.deps.runSpeedBatch(ctx, speed.BatchOptions{
		Items:     opts.items,
		URL:       opts.speed.URL,
		EnableTLS: opts.tls,
		Threads:   opts.speed.Threads,
		MinMB:     opts.speed.MinMB,
		Limit:     opts.speed.Limit,
		Dialer:    opts.dialer,
		OnProgress: func(done, qualified int) {
			opts.reporter.progress(done, len(opts.items))
		},
	})
	if err != nil {
		return nil, fmt.Errorf("测速失败: %w", err)
	}
	if result.RateLimited {
		a.printf("%s\n", speedRateLimitNotice)
	}
	return result.Measurements, nil
}

// officialSpeedItems 把官方详细测试结果转换为测速目标。
func officialSpeedItems(tests []model.TestResult) []speed.Item {
	items := make([]speed.Item, 0, len(tests))
	for _, t := range tests {
		items = append(items, speed.Item{IP: t.IP, Port: t.Port})
	}
	return items
}

// nsbSpeedItems 把非标结果转换为测速目标。
func nsbSpeedItems(results []model.IPTestResult) []speed.Item {
	items := make([]speed.Item, 0, len(results))
	for _, r := range results {
		items = append(items, speed.Item{IP: r.IP, Port: r.Port})
	}
	return items
}

// mergeOfficialSpeed 把测速文本合并进官方测试结果。
//
// 先按 ip:port 命中，再回退同 IP；未测速项跳过；last-wins。返回副本，不修改入参。
func mergeOfficialSpeed(tests []model.TestResult, measurements []speed.Measurement) []model.TestResult {
	byPort, byIP := indexMeasurements(measurements)
	out := append([]model.TestResult(nil), tests...)
	for i := range out {
		if m, ok := byPort[fmt.Sprintf("%s:%d", out[i].IP, out[i].Port)]; ok {
			out[i].Speed = m.Text
			continue
		}
		if m, ok := byIP[out[i].IP]; ok {
			out[i].Speed = m.Text
		}
	}
	return out
}

// mergeNSBMeasurements 把测速结果合并进非标结果。
//
// 先按 ip:port 命中，再回退同 IP；last-wins。SpeedQualified 不直接使用
// Measurement.Qualified（单点测速恒为 false），而是按 m.Text 与 minMB 重算；
// minMB<=0 时按 0.1 处理。返回副本，不修改入参。
func mergeNSBMeasurements(results []model.IPTestResult, measurements []speed.Measurement, minMB float64) []model.IPTestResult {
	if minMB <= 0 {
		minMB = 0.1
	}
	byPort, byIP := indexMeasurements(measurements)
	out := append([]model.IPTestResult(nil), results...)
	for i := range out {
		m, ok := byPort[fmt.Sprintf("%s:%d", out[i].IP, out[i].Port)]
		if !ok {
			m, ok = byIP[out[i].IP]
		}
		if !ok {
			continue
		}
		out[i].SpeedText = m.Text
		out[i].DownloadSpeed = m.MBps
		out[i].SpeedTested = m.Tested
		out[i].SpeedQualified = m.Tested && speed.SpeedStatus(m.Text, minMB) == "qualified"
	}
	return out
}

// indexMeasurements 按 ip:port 与 IP 建立测速索引，未测速项跳过。
func indexMeasurements(measurements []speed.Measurement) (map[string]speed.Measurement, map[string]speed.Measurement) {
	byPort := make(map[string]speed.Measurement, len(measurements))
	byIP := make(map[string]speed.Measurement, len(measurements))
	for _, m := range measurements {
		if !m.Tested {
			continue
		}
		byPort[fmt.Sprintf("%s:%d", m.IP, m.Port)] = m
		byIP[m.IP] = m
	}
	return byPort, byIP
}

// nsbIncludeSpeed 报告非标结果中是否存在已测速项。
func nsbIncludeSpeed(results []model.IPTestResult) bool {
	for _, r := range results {
		if r.SpeedTested {
			return true
		}
	}
	return false
}
