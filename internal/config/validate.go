package config

import (
	"fmt"
	"math"

	"github.com/PoemMisty/CFData-WEB/internal/model"
)

// Validate 校验 v2 配置的取值合法性。
//
// 校验覆盖 schema、运行模式、扫描方式、IP 类型、端口/行号范围、
// 并发与测速数值、导出筛选枚举等。返回的错误信息以中文说明具体字段，
// 便于 CLI/Web 直接展示。Validate 不修改传入配置。
func Validate(f File) error {
	if f.Schema != SchemaVersion {
		return fmt.Errorf("配置 schema 必须为 %d，实际为 %d", SchemaVersion, f.Schema)
	}
	if f.Mode != ModeOfficial && f.Mode != ModeNSB {
		return fmt.Errorf("mode 仅支持 %s 或 %s，实际为 %q", ModeOfficial, ModeNSB, f.Mode)
	}
	if f.Scan.Mode != model.ScanModeTCPing && f.Scan.Mode != model.ScanModeHTTPing {
		return fmt.Errorf("scan.mode 仅支持 %s 或 %s，实际为 %q", model.ScanModeTCPing, model.ScanModeHTTPing, f.Scan.Mode)
	}

	if err := validateOfficial(f.Official); err != nil {
		return err
	}
	if err := validateNSB(f.NSB); err != nil {
		return err
	}
	if err := validateRuntime(f.Runtime); err != nil {
		return err
	}
	if err := validateExport(f.Output.Export); err != nil {
		return err
	}
	if f.Output.EdgeTunnel.Mode != "" &&
		f.Output.EdgeTunnel.Mode != "overwrite" && f.Output.EdgeTunnel.Mode != "append" {
		return fmt.Errorf("output.edgeTunnel.mode 仅支持 overwrite 或 append，实际为 %q", f.Output.EdgeTunnel.Mode)
	}
	return nil
}

// validateOfficial 校验官方模式分节。
func validateOfficial(o Official) error {
	if o.IPType != 4 && o.IPType != 6 {
		return fmt.Errorf("official.ipType 仅支持 4 或 6，实际为 %d", o.IPType)
	}
	if o.Threads <= 0 {
		return fmt.Errorf("official.threads 必须为正整数，实际为 %d", o.Threads)
	}
	if !IsOfficialPort(o.Port) {
		return fmt.Errorf("official.port 仅支持 %s，实际为 %d", OfficialPortsText(), o.Port)
	}
	if o.Delay < 0 {
		return fmt.Errorf("official.delay 不能为负数，实际为 %d", o.Delay)
	}
	if err := validateSpeed("official.speed", o.Speed); err != nil {
		return err
	}
	return nil
}

// validateNSB 校验非标模式分节。
func validateNSB(n NSB) error {
	if len(n.Mixed) > NSBMixedMaxBytes {
		return fmt.Errorf("nsb.mixed 超过 %d 字节上限，实际 %d 字节", NSBMixedMaxBytes, len(n.Mixed))
	}
	if n.Threads <= 0 {
		return fmt.Errorf("nsb.threads 必须为正整数，实际为 %d", n.Threads)
	}
	if n.FallbackPort < 0 || n.FallbackPort > 65535 {
		return fmt.Errorf("nsb.fallbackPort 必须在 0-65535 之间，实际为 %d", n.FallbackPort)
	}
	if n.Delay < 0 {
		return fmt.Errorf("nsb.delay 不能为负数，实际为 %d", n.Delay)
	}
	if n.ResultLimit <= 0 {
		return fmt.Errorf("nsb.resultLimit 必须为非 0 正整数，实际为 %d", n.ResultLimit)
	}
	if err := validateSpeed("nsb.speed", n.Speed); err != nil {
		return err
	}
	return nil
}

// validateSpeed 校验共享测速分节。
func validateSpeed(prefix string, s Speed) error {
	if s.Threads < 0 {
		return fmt.Errorf("%s.threads 不能为负数，实际为 %d", prefix, s.Threads)
	}
	if s.MinMB < 0 {
		return fmt.Errorf("%s.minMB 不能为负数，实际为 %v", prefix, s.MinMB)
	}
	if s.Limit < 0 {
		return fmt.Errorf("%s.limit 不能为负数，实际为 %d", prefix, s.Limit)
	}
	return nil
}

// validateRuntime 校验运行时配置。
func validateRuntime(r Runtime) error {
	switch r.Debug {
	case "", "false", "error", "all", "true":
		return nil
	default:
		return fmt.Errorf("runtime.debug 仅支持 false、error、all、true，实际为 %q", r.Debug)
	}
}

// validateExport 校验导出配置的枚举与行号范围。
func validateExport(e Export) error {
	if e.Format != "" && e.Format != "csv" && e.Format != "txt" {
		return fmt.Errorf("output.export.format 仅支持 csv 或 txt，实际为 %q", e.Format)
	}
	if e.IPType != "" && e.IPType != "all" && e.IPType != "ipv4" && e.IPType != "ipv6" {
		return fmt.Errorf("output.export.ipType 仅支持 all、ipv4 或 ipv6，实际为 %q", e.IPType)
	}
	if e.Qualified != "" && e.Qualified != "all" && e.Qualified != "qualified" && e.Qualified != "unqualified" {
		return fmt.Errorf("output.export.qualified 仅支持 all、qualified 或 unqualified，实际为 %q", e.Qualified)
	}
	if e.StartRow < 1 {
		return fmt.Errorf("output.export.startRow 必须为正整数，实际为 %d", e.StartRow)
	}
	if e.EndRow < 0 {
		return fmt.Errorf("output.export.endRow 不能为负数，实际为 %d", e.EndRow)
	}
	if e.EndRow > 0 && e.EndRow < e.StartRow {
		return fmt.Errorf("output.export.endRow 不能小于 startRow（endRow=%d, startRow=%d）", e.EndRow, e.StartRow)
	}
	if e.LatencyMax != nil && *e.LatencyMax < 0 {
		return fmt.Errorf("output.export.latencyMax 不能为负数，实际为 %d", *e.LatencyMax)
	}
	// LossMax/SpeedMin 为 *float64：显式拦截 NaN/Inf，避免比较恒为 false 而漏检。
	if e.LossMax != nil {
		if math.IsNaN(*e.LossMax) || math.IsInf(*e.LossMax, 0) {
			return fmt.Errorf("output.export.lossMax 必须为有限数值，实际为 %v", *e.LossMax)
		}
		if *e.LossMax < 0 || *e.LossMax > 100 {
			return fmt.Errorf("output.export.lossMax 必须在 0-100 之间，实际为 %v", *e.LossMax)
		}
	}
	if e.SpeedMin != nil {
		if math.IsNaN(*e.SpeedMin) || math.IsInf(*e.SpeedMin, 0) {
			return fmt.Errorf("output.export.speedMin 必须为有限数值，实际为 %v", *e.SpeedMin)
		}
		if *e.SpeedMin < 0 {
			return fmt.Errorf("output.export.speedMin 不能为负数，实际为 %v", *e.SpeedMin)
		}
	}
	return nil
}
