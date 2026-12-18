package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
)

// officialFlags 是 official 子命令的专属参数。
type officialFlags struct {
	// ipType 是扫描 IP 类型（4/6）。
	ipType int
	// threads 是扫描并发。
	threads int
	// port 是测试端口。
	port int
	// delay 是延迟阈值（毫秒）。
	delay int
	// dc 是指定数据中心。
	dc string
	// scanMode 是扫描方式 tcping/httping。
	scanMode string
	// speedURL 是测速地址。
	speedURL string
	// speedThreads 是测速并发。
	speedThreads int
	// speedMin 是测速合格下限。
	speedMin float64
	// speedLimit 是测速结果上限；0 关闭测速。
	speedLimit int
	// export 是共享导出参数。
	export exportFlags
	// upload 是共享上传参数。
	upload uploadFlags
}

// registerOfficialFlags 注册 official 专属参数。
func registerOfficialFlags(fs *flag.FlagSet, f *officialFlags) {
	fs.IntVar(&f.ipType, "ip-type", 0, "扫描 IP 类型（4 或 6）")
	fs.IntVar(&f.threads, "threads", 0, "扫描并发数")
	fs.IntVar(&f.port, "port", 0, "测试端口（仅支持 "+config.OfficialPortsText()+"）")
	fs.IntVar(&f.delay, "delay", 0, "延迟阈值（毫秒，0 表示不筛选）")
	fs.StringVar(&f.dc, "dc", "", "指定数据中心三字码（空表示自动选择）")
	fs.StringVar(&f.scanMode, "scan-mode", "", "扫描方式 tcping/httping")
	fs.StringVar(&f.speedURL, "speed-url", "", "测速地址")
	fs.IntVar(&f.speedThreads, "speed-threads", 0, "测速并发数")
	fs.Float64Var(&f.speedMin, "speed-min", 0, "测速合格下限（MB/s）")
	fs.IntVar(&f.speedLimit, "speed-limit", 0, "测速结果上限（0 关闭测速）")
	registerExportFlags(fs, &f.export)
	registerUploadFlags(fs, &f.upload)
}

// applyOfficialFlags 把显式参数写入配置副本；--upload 非法时返回错误。
func applyOfficialFlags(cfg *config.File, fs *flag.FlagSet, f officialFlags) error {
	v := newFlagVisitor(fs)
	if v.has("ip-type") {
		cfg.Official.IPType = f.ipType
	}
	if v.has("threads") {
		cfg.Official.Threads = f.threads
	}
	if v.has("port") {
		cfg.Official.Port = f.port
	}
	if v.has("delay") {
		cfg.Official.Delay = f.delay
	}
	if v.has("dc") {
		cfg.Official.DC = strings.TrimSpace(f.dc)
	}
	if v.has("scan-mode") {
		cfg.Scan.Mode = strings.TrimSpace(f.scanMode)
	}
	if v.has("speed-url") {
		cfg.Official.Speed.URL = strings.TrimSpace(f.speedURL)
	}
	if v.has("speed-threads") {
		cfg.Official.Speed.Threads = f.speedThreads
	}
	if v.has("speed-min") {
		cfg.Official.Speed.MinMB = f.speedMin
	}
	if v.has("speed-limit") {
		cfg.Official.Speed.Limit = f.speedLimit
	}
	applyExportFlags(&cfg.Output.Export, v, f.export)
	return applyUploadFlags(&cfg.Output, v, f.upload)
}

// runOfficialCommand 解析并执行 official 子命令。
func (a *app) runOfficialCommand(ctx context.Context, args []string, version string) error {
	fs := a.newFlagSet("official")
	var g globalFlags
	registerGlobalFlags(fs, &g)
	var f officialFlags
	registerOfficialFlags(fs, &f)
	fs.Usage = func() {
		fmt.Fprintln(a.errOut, "用法: cfdata official [参数] [全局参数]")
		fs.PrintDefaults()
	}
	if done, err := a.parseCommandFlags(fs, args, &g, version); done {
		return err
	}
	cfg, err := a.loadConfig(fs, &g)
	if err != nil {
		return err
	}
	if err := applyOfficialFlags(&cfg, fs, f); err != nil {
		return err
	}
	cfg.Mode = config.ModeOfficial
	if err := config.Validate(cfg); err != nil {
		return fmt.Errorf("配置校验失败: %w", err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("official 不接受多余参数: %s", strings.Join(fs.Args(), " "))
	}
	return a.executeOfficial(ctx, cfg)
}

// executeOfficial 执行官方扫描 → 详细测试 → 可选测速 → 导出/上传管线。
func (a *app) executeOfficial(ctx context.Context, cfg config.File) error {
	if err := a.ensureProxyCountry(ctx, cfg); err != nil {
		return err
	}
	reporter := newProgressReporter(a.out, cfg.Runtime.Progress)
	dialer := a.deps.newDialer(cfg)
	reporter.stage("官方扫描：扫描中")
	locations := a.deps.loadLocations(ctx, cfg, a.logf)
	client := a.deps.newHTTPClient(cfg, downloadTimeout, a.logf)
	defer client.CloseIdleConnections()

	scans, dcs, err := a.deps.runOfficial(ctx, scan.OfficialOptions{
		IPType:     cfg.Official.IPType,
		Threads:    cfg.Official.Threads,
		Port:       cfg.Official.Port,
		Delay:      time.Duration(cfg.Official.Delay) * time.Millisecond,
		ScanMode:   cfg.Scan.Mode,
		Source:     a.deps.officialSource(cfg.Official.IPType, client),
		Locations:  locations,
		Dialer:     dialer,
		OnProgress: reporter.progressFunc(),
	})
	if err != nil {
		return fmt.Errorf("官方扫描失败: %w", err)
	}
	if len(scans) == 0 {
		return errors.New("官方扫描无结果")
	}
	if strings.TrimSpace(cfg.Official.DC) == "" && len(dcs) > 0 {
		cfg.Official.DC = dcs[0].DataCenter
		reporter.stage("自动选择数据中心：%s", cfg.Official.DC)
	}
	tests, err := a.runOfficialDetail(ctx, cfg, scans, dialer, reporter)
	if err != nil {
		return err
	}
	if cfg.Official.Speed.Limit > 0 {
		sp := cfg.Official.Speed
		// 仅在真正测速时探测/解析地址；覆盖内存值不写盘，显式地址原样保留。
		sp.URL = a.prepareSpeedURL(ctx, cfg, sp)
		measurements, err := a.runSpeedStage(ctx, speedStageOptions{
			speed:    sp,
			items:    officialSpeedItems(tests),
			dialer:   dialer,
			reporter: reporter,
			tls:      netx.IsTLSPort(cfg.Official.Port),
			stage:    "官方测速",
		})
		if err != nil {
			return err
		}
		tests = mergeOfficialSpeed(tests, measurements)
	}
	rows := a.deps.exportOfficialRows(scans, tests, cfg.Scan.Mode)
	reporter.stage("官方导出与上传")
	return a.exportResults(ctx, cfg, rows, cfg.Official.Speed.MinMB)
}

// runOfficialDetail 执行详细测试阶段。
func (a *app) runOfficialDetail(ctx context.Context, cfg config.File, scans []model.ScanResult, dialer *netx.Dialer, reporter *progressReporter) ([]model.TestResult, error) {
	// DC 为空时可能尚未自动选择（如扫描未返回候选数据中心），用「自动」明确表达，
	// 避免输出残缺的“数据中心 ”后缀。
	dc := strings.TrimSpace(cfg.Official.DC)
	if dc == "" {
		dc = "自动"
	}
	reporter.stage("官方详细测试：数据中心 %s", dc)
	tests, err := a.deps.runDetailed(ctx, scan.DetailedOptions{
		Candidates: scans,
		DC:         cfg.Official.DC,
		Threads:    cfg.Official.Threads,
		Port:       cfg.Official.Port,
		Delay:      time.Duration(cfg.Official.Delay) * time.Millisecond,
		ScanMode:   cfg.Scan.Mode,
		Dialer:     dialer,
		OnProgress: reporter.progressFunc(),
	})
	if err != nil {
		return nil, fmt.Errorf("官方详细测试失败: %w", err)
	}
	return tests, nil
}
