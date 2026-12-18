package config

import (
	"math"
	"strings"
	"testing"
)

// validateCase 是 TestValidate 表格的一行：变异函数与期望错误子串（空表示合法）。
type validateCase struct {
	name    string
	mutate  func(*File)
	wantErr string
}

// validateCasesPart1 返回 TestValidate 表格的前半部分，保持原有用例顺序与名称。
func validateCasesPart1() []validateCase {
	return []validateCase{
		{name: "默认配置合法"},
		{name: "允许空的可选枚举", mutate: func(f *File) {
			f.Output.Export.Format = ""
			f.Output.Export.IPType = ""
			f.Output.Export.Qualified = ""
			f.Output.EdgeTunnel.Mode = ""
			f.Runtime.Debug = ""
		}},
		{name: "schema 错误", mutate: func(f *File) { f.Schema = 1 }, wantErr: "schema"},
		{name: "mode 错误", mutate: func(f *File) { f.Mode = "web" }, wantErr: "mode"},
		{name: "scan.mode 错误", mutate: func(f *File) { f.Scan.Mode = "icmp" }, wantErr: "scan.mode"},
		{name: "official.ipType 错误", mutate: func(f *File) { f.Official.IPType = 5 }, wantErr: "official.ipType"},
		{name: "official.threads 非正", mutate: func(f *File) { f.Official.Threads = 0 }, wantErr: "official.threads"},
		{name: "official.port 过小", mutate: func(f *File) { f.Official.Port = 0 }, wantErr: "official.port"},
		{name: "official.port 过大", mutate: func(f *File) { f.Official.Port = 70000 }, wantErr: "official.port"},
		{name: "official.port 非官方端口", mutate: func(f *File) { f.Official.Port = 8444 }, wantErr: "official.port 仅支持 " + OfficialPortsText()},
		{name: "official.delay 负数", mutate: func(f *File) { f.Official.Delay = -1 }, wantErr: "official.delay"},
		{name: "official.speed.threads 负数", mutate: func(f *File) { f.Official.Speed.Threads = -1 }, wantErr: "official.speed.threads"},
		{name: "official.speed.minMB 负数", mutate: func(f *File) { f.Official.Speed.MinMB = -0.1 }, wantErr: "official.speed.minMB"},
		{name: "official.speed.limit 负数", mutate: func(f *File) { f.Official.Speed.Limit = -1 }, wantErr: "official.speed.limit"},
		{name: "nsb.threads 非正", mutate: func(f *File) { f.NSB.Threads = 0 }, wantErr: "nsb.threads"},
		{name: "nsb.fallbackPort 过大", mutate: func(f *File) { f.NSB.FallbackPort = 70000 }, wantErr: "nsb.fallbackPort"},
		{name: "nsb.delay 负数", mutate: func(f *File) { f.NSB.Delay = -1 }, wantErr: "nsb.delay"},
		{name: "nsb.resultLimit 为 0", mutate: func(f *File) { f.NSB.ResultLimit = 0 }, wantErr: "nsb.resultLimit"},
		{name: "nsb.speed.threads 负数", mutate: func(f *File) { f.NSB.Speed.Threads = -1 }, wantErr: "nsb.speed.threads"},
		{name: "nsb.speed.minMB 负数", mutate: func(f *File) { f.NSB.Speed.MinMB = -1 }, wantErr: "nsb.speed.minMB"},
		{name: "nsb.speed.limit 负数", mutate: func(f *File) { f.NSB.Speed.Limit = -1 }, wantErr: "nsb.speed.limit"},
		{name: "runtime.debug 错误", mutate: func(f *File) { f.Runtime.Debug = "verbose" }, wantErr: "runtime.debug"},
		{name: "format 错误", mutate: func(f *File) { f.Output.Export.Format = "xml" }, wantErr: "output.export.format"},
		{name: "export.ipType 错误", mutate: func(f *File) { f.Output.Export.IPType = "ipv5" }, wantErr: "output.export.ipType"},
		{name: "export.qualified 错误", mutate: func(f *File) { f.Output.Export.Qualified = "unknown" }, wantErr: "output.export.qualified"},
		{name: "startRow 非正", mutate: func(f *File) { f.Output.Export.StartRow = 0 }, wantErr: "output.export.startRow"},
		{name: "endRow 负数", mutate: func(f *File) { f.Output.Export.EndRow = -1 }, wantErr: "output.export.endRow"},
		{name: "endRow 小于 startRow", mutate: func(f *File) {
			f.Output.Export.StartRow = 10
			f.Output.Export.EndRow = 5
		}, wantErr: "output.export.endRow"},
	}
}

// validateCasesPart2 返回 TestValidate 表格的后半部分，保持原有用例顺序与名称。
func validateCasesPart2() []validateCase {
	return []validateCase{
		{name: "edgeTunnel.mode 错误", mutate: func(f *File) { f.Output.EdgeTunnel.Mode = "merge" }, wantErr: "output.edgeTunnel.mode"},
		{name: "mode nsb 合法", mutate: func(f *File) { f.Mode = ModeNSB }},
		{name: "scan.mode httping 合法", mutate: func(f *File) { f.Scan.Mode = "httping" }},
		{name: "official.ipType 6 合法", mutate: func(f *File) { f.Official.IPType = 6 }},
		{name: "nsb.fallbackPort 负数", mutate: func(f *File) { f.NSB.FallbackPort = -1 }, wantErr: "nsb.fallbackPort"},
		{name: "nsb.resultLimit 负数", mutate: func(f *File) { f.NSB.ResultLimit = -1 }, wantErr: "nsb.resultLimit"},
		{name: "runtime.debug false 合法", mutate: func(f *File) { f.Runtime.Debug = "false" }},
		{name: "runtime.debug error 合法", mutate: func(f *File) { f.Runtime.Debug = "error" }},
		{name: "runtime.debug all 合法", mutate: func(f *File) { f.Runtime.Debug = "all" }},
		{name: "runtime.debug true 合法", mutate: func(f *File) { f.Runtime.Debug = "true" }},
		{name: "runtime.debug 空串合法", mutate: func(f *File) { f.Runtime.Debug = "" }},
		{name: "export.format csv 合法", mutate: func(f *File) { f.Output.Export.Format = "csv" }},
		{name: "export.format txt 合法", mutate: func(f *File) { f.Output.Export.Format = "txt" }},
		{name: "export.ipType ipv4 合法", mutate: func(f *File) { f.Output.Export.IPType = "ipv4" }},
		{name: "export.ipType ipv6 合法", mutate: func(f *File) { f.Output.Export.IPType = "ipv6" }},
		{name: "export.ipType all 合法", mutate: func(f *File) { f.Output.Export.IPType = "all" }},
		{name: "export.qualified qualified 合法", mutate: func(f *File) { f.Output.Export.Qualified = "qualified" }},
		{name: "export.qualified unqualified 合法", mutate: func(f *File) { f.Output.Export.Qualified = "unqualified" }},
		{name: "export.qualified all 合法", mutate: func(f *File) { f.Output.Export.Qualified = "all" }},
		{name: "startRow 负数", mutate: func(f *File) { f.Output.Export.StartRow = -1 }, wantErr: "output.export.startRow"},
		{name: "latencyMax 负数", mutate: func(f *File) { f.Output.Export.LatencyMax = intPtr(-1) }, wantErr: "output.export.latencyMax"},
		{name: "lossMax 负数", mutate: func(f *File) { f.Output.Export.LossMax = floatPtr(-0.1) }, wantErr: "output.export.lossMax"},
		{name: "lossMax 超过 100", mutate: func(f *File) { f.Output.Export.LossMax = floatPtr(100.1) }, wantErr: "output.export.lossMax"},
		{name: "speedMin 负数", mutate: func(f *File) { f.Output.Export.SpeedMin = floatPtr(-0.5) }, wantErr: "output.export.speedMin"},
		{name: "lossMax NaN", mutate: func(f *File) { f.Output.Export.LossMax = floatPtr(math.NaN()) }, wantErr: "output.export.lossMax"},
		{name: "lossMax +Inf", mutate: func(f *File) { f.Output.Export.LossMax = floatPtr(math.Inf(1)) }, wantErr: "output.export.lossMax"},
		{name: "speedMin NaN", mutate: func(f *File) { f.Output.Export.SpeedMin = floatPtr(math.NaN()) }, wantErr: "output.export.speedMin"},
		{name: "speedMin -Inf", mutate: func(f *File) { f.Output.Export.SpeedMin = floatPtr(math.Inf(-1)) }, wantErr: "output.export.speedMin"},
		{name: "latencyMax 0 合法", mutate: func(f *File) { f.Output.Export.LatencyMax = intPtr(0) }},
		{name: "lossMax 0 合法", mutate: func(f *File) { f.Output.Export.LossMax = floatPtr(0) }},
		{name: "lossMax 100 合法", mutate: func(f *File) { f.Output.Export.LossMax = floatPtr(100) }},
		{name: "speedMin 0 合法", mutate: func(f *File) { f.Output.Export.SpeedMin = floatPtr(0) }},
		{name: "endRow 等于 startRow 合法", mutate: func(f *File) {
			f.Output.Export.StartRow = 5
			f.Output.Export.EndRow = 5
		}},
		{name: "edgeTunnel.mode overwrite 合法", mutate: func(f *File) { f.Output.EdgeTunnel.Mode = "overwrite" }},
		{name: "edgeTunnel.mode append 合法", mutate: func(f *File) { f.Output.EdgeTunnel.Mode = "append" }},
		// 边界：恰为 8 MiB 合法，超出 1 字节即拒绝，避免边界差一。
		{name: "nsb.mixed 恰为 8 MiB 合法", mutate: func(f *File) {
			f.NSB.Mixed = strings.Repeat("1", NSBMixedMaxBytes)
		}},
		{name: "nsb.mixed 超 8 MiB", mutate: func(f *File) {
			f.NSB.Mixed = strings.Repeat("1", NSBMixedMaxBytes+1)
		}, wantErr: "nsb.mixed"},
	}
}

// TestValidate 以表格驱动方式覆盖合法配置与各类非法取值。
func TestValidate(t *testing.T) {
	tests := validateCasesPart1()
	tests = append(tests, validateCasesPart2()...)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := Default()
			if tt.mutate != nil {
				tt.mutate(&f)
			}
			err := Validate(f)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate 返回意外错误: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Validate 应返回包含 %q 的错误，实际为 nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("错误信息 %q 未包含 %q", err.Error(), tt.wantErr)
			}
		})
	}
}

// intPtr 返回 int 指针，供测试构造可选数值字段。
func intPtr(value int) *int { return &value }

// floatPtr 返回 float64 指针，供测试构造可选数值字段。
func floatPtr(value float64) *float64 { return &value }
