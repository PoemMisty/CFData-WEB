package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// writeFile 写入测试用配置文件并返回路径。
func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("写入测试文件失败: %v", err)
	}
	return path
}

// TestDefaultRoundTrip 验证 Default -> Save -> Load 后配置完全相等。
func TestDefaultRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfdata-config.json")
	want := Default()
	if err := Save(path, want); err != nil {
		t.Fatalf("Save 失败: %v", err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("往返不一致:\n got=%+v\nwant=%+v", got, want)
	}
}

// TestDefaultRelinkDisabled 验证链路复验默认关闭且默认探针域名为代号 auto，
// 并验证 v1 迁移在缺少 relink 键时保持关闭、显式 relink=true 时仍可开启。
func TestDefaultRelinkDisabled(t *testing.T) {
	def := Default()
	if def.NSB.Relink {
		t.Fatal("默认 nsb.relink 应为 false（链路复验默认关闭）")
	}
	if def.NSB.RelinkHost != AutoRelinkHost {
		t.Fatalf("默认 nsb.relinkHost = %q, want %q", def.NSB.RelinkHost, AutoRelinkHost)
	}

	t.Run("v1 迁移缺失 relink 键保持关闭", func(t *testing.T) {
		dir := t.TempDir()
		path := writeFile(t, dir, "cfdata-config.json", []byte(`{"mode":"nsb"}`))
		got, err := Load(path)
		if err != nil {
			t.Fatalf("Load 失败: %v", err)
		}
		if got.NSB.Relink {
			t.Fatal("v1 缺失 relink 键时迁移后应保持 false")
		}
		if got.NSB.RelinkHost != AutoRelinkHost {
			t.Fatalf("v1 缺失 relinkhost 键时迁移后应保留代号 %q，实际 %q", AutoRelinkHost, got.NSB.RelinkHost)
		}
	})

	t.Run("v1 迁移显式 relink 为 true 时保留", func(t *testing.T) {
		dir := t.TempDir()
		path := writeFile(t, dir, "cfdata-config.json", []byte(`{"relink":true}`))
		got, err := Load(path)
		if err != nil {
			t.Fatalf("Load 失败: %v", err)
		}
		if !got.NSB.Relink {
			t.Fatal("v1 显式 relink=true 迁移后应为 true")
		}
	})

	t.Run("v1 迁移字面内置域名归一为 auto", func(t *testing.T) {
		dir := t.TempDir()
		path := writeFile(t, dir, "cfdata-config.json", []byte(`{"relinkhost":" Probe.609909.XYZ "}`))
		got, err := Load(path)
		if err != nil {
			t.Fatalf("Load 失败: %v", err)
		}
		if got.NSB.RelinkHost != AutoRelinkHost {
			t.Fatalf("v1 字面内置域名迁移后应为 %q，实际 %q", AutoRelinkHost, got.NSB.RelinkHost)
		}
	})

	t.Run("v1 迁移自定义域名原样保留", func(t *testing.T) {
		dir := t.TempDir()
		path := writeFile(t, dir, "cfdata-config.json", []byte(`{"relinkhost":"probe.custom.example"}`))
		got, err := Load(path)
		if err != nil {
			t.Fatalf("Load 失败: %v", err)
		}
		if got.NSB.RelinkHost != "probe.custom.example" {
			t.Fatalf("v1 自定义探针域名应原样保留，实际 %q", got.NSB.RelinkHost)
		}
	})
}

// TestResolveRelinkHost 验证探针域名代号/旧值/自定义域名的解析口径。
func TestResolveRelinkHost(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{name: "代号 auto", raw: AutoRelinkHost, want: DefaultRelinkHost},
		{name: "代号 auto 大小写与空白", raw: "  AUTO  ", want: DefaultRelinkHost},
		{name: "空串回退内置", raw: "", want: DefaultRelinkHost},
		{name: "纯空白回退内置", raw: "   ", want: DefaultRelinkHost},
		{name: "旧字面内置域名", raw: DefaultRelinkHost, want: DefaultRelinkHost},
		{name: "旧字面内置域名大小写与空白", raw: " PROBE.609909.XYZ ", want: DefaultRelinkHost},
		{name: "自定义域名保留", raw: " probe.custom.example ", want: "probe.custom.example"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ResolveRelinkHost(tc.raw); got != tc.want {
				t.Fatalf("ResolveRelinkHost(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

// TestLoadV2LegacyRelinkHostCompatible 验证 v2 旧字面内置域名/空串加载后可解析为内置，
// 自定义域名不受加载影响。
func TestLoadV2LegacyRelinkHostCompatible(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfdata-config.json")
	data := []byte(`{"schema":2,"nsb":{"relink":true,"relinkHost":"probe.609909.xyz"}}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("写入测试配置失败: %v", err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if got.NSB.RelinkHost != DefaultRelinkHost {
		t.Fatalf("v2 旧字面内置域名加载后应保持可识别，实际 %q", got.NSB.RelinkHost)
	}
	if resolved := ResolveRelinkHost(got.NSB.RelinkHost); resolved != DefaultRelinkHost {
		t.Fatalf("v2 旧字面内置域名解析 = %q，期望 %q", resolved, DefaultRelinkHost)
	}
}

// fullV1Sample 返回覆盖 legacy cliFileConfig 全部键的样例。
func fullV1Sample() map[string]any {
	return map[string]any{
		"cli":             true,
		"mode":            "nsb",
		"scanmode":        "httping",
		"offiptype":       6,
		"offthreads":      32,
		"nsbthreads":      64,
		"out":             "outdir/results",
		"nsbspeedtest":    2,
		"progress":        false,
		"nocolor":         true,
		"skipgeo":         true,
		"offurl":          "https://official.example/speed",
		"nsburl":          "https://nsb.example/speed",
		"dns":             "1.1.1.1,9.9.9.9",
		"debug":           "all",
		"compactipv4":     true,
		"offport":         8443,
		"offdelay":        800,
		"nsbdelay":        300,
		"offdc":           "HKG",
		"offspeedlimit":   7,
		"offspeedmin":     2.5,
		"nsbfile":         "input.txt",
		"nsbsourceurl":    "https://example.com/ips.txt",
		"nsbfallbackport": 8443,
		"nsbdc":           "SJC",
		"relink":          false,
		"relinkhost":      "probe.example",
		"proxy":           "socks5://127.0.0.1:1080",
		"outiptype":       "ipv6",
		"outqualified":    "qualified",
		"nsbtls":          false,
		"nsbcompact":      false,
		"nsbresultlimit":  500,
		"nsbspeedmin":     1.5,
		"nsbspeedlimit":   3,
		"outformat":       "csv",
		"outfields":       "all",
		"outcustom":       "tag:demo",
		"outv6bracket":    false,
		"outseparator":    ",",
		"outstartrow":     5,
		"outendrow":       10,
		"github":          true,
		"ghrepo":          "owner/repo",
		"ghbranch":        "dev",
		"ghpath":          "results/ip.csv",
		"ghmessage":       "msg",
		"ghtoken":         "tok",
		"ghtokenfile":     "/tmp/token",
		"ghupload":        "upload.txt",
		"edgetunnel":      true,
		"ethost":          "https://et.example",
		"etpassword":      "pass",
		"etmode":          "append",
	}
}

// expectedFromFullV1 返回 fullV1Sample 对应的 v2 期望值。
func expectedFromFullV1() File {
	f := Default()
	f.CLI = true
	f.Mode = ModeNSB
	f.Scan.Mode = "httping"
	f.Official.IPType = 6
	f.Official.Threads = 32
	f.Official.Port = 8443
	f.Official.Delay = 800
	f.Official.DC = "HKG"
	f.Official.Speed.URL = "https://official.example/speed"
	f.Official.Speed.MinMB = 2.5
	f.Official.Speed.Limit = 7

	f.NSB.Threads = 64
	f.NSB.File = "input.txt"
	f.NSB.SourceURL = "https://example.com/ips.txt"
	f.NSB.FallbackPort = 8443
	f.NSB.Delay = 300
	f.NSB.DC = "SJC"
	f.NSB.TLS = false
	f.NSB.Compact = false
	f.NSB.Relink = false
	f.NSB.RelinkHost = "probe.example"
	f.NSB.ResultLimit = 500
	f.NSB.Speed.URL = "https://nsb.example/speed"
	f.NSB.Speed.Threads = 2
	f.NSB.Speed.MinMB = 1.5
	f.NSB.Speed.Limit = 3

	f.Compact.Enabled = true
	f.Runtime.Debug = "all"
	f.Runtime.Progress = false
	f.Runtime.NoColor = true
	f.Runtime.SkipGeo = true

	f.Output.Export.File = "outdir/results"
	f.Output.Export.Format = "csv"
	f.Output.Export.Fields = "all"
	f.Output.Export.Custom = "tag:demo"
	f.Output.Export.IPType = "ipv6"
	f.Output.Export.Qualified = "qualified"
	f.Output.Export.V6Bracket = false
	f.Output.Export.Separator = ","
	f.Output.Export.StartRow = 5
	f.Output.Export.EndRow = 10

	f.Output.GitHub.Enabled = true
	f.Output.GitHub.Repo = "owner/repo"
	f.Output.GitHub.Branch = "dev"
	f.Output.GitHub.Path = "results/ip.csv"
	f.Output.GitHub.Message = "msg"
	f.Output.GitHub.Token = "tok"
	f.Output.GitHub.TokenFile = "/tmp/token"
	f.Output.GitHub.Upload = "upload.txt"

	f.Output.EdgeTunnel.Enabled = true
	f.Output.EdgeTunnel.Host = "https://et.example"
	f.Output.EdgeTunnel.Password = "pass"
	f.Output.EdgeTunnel.Mode = "append"

	f.Network.DNS = "1.1.1.1,9.9.9.9"
	f.Network.Proxy = "socks5://127.0.0.1:1080"
	return f
}

// TestLoadV1MigrationFull 验证完整 v1 样例（平铺与 config 嵌套两种形态）
// 均能迁移为期望的 v2 结构，并生成内容一致的 .bak 备份。
func TestLoadV1MigrationFull(t *testing.T) {
	tests := []struct {
		name string
		wrap bool
	}{
		{name: "平铺 v1", wrap: false},
		{name: "config 嵌套 v1", wrap: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			var payload any = fullV1Sample()
			if tt.wrap {
				payload = map[string]any{"config": fullV1Sample()}
			}
			data, err := json.Marshal(payload)
			if err != nil {
				t.Fatalf("序列化 v1 样例失败: %v", err)
			}
			path := writeFile(t, dir, "cfdata-config.json", data)

			got, err := Load(path)
			if err != nil {
				t.Fatalf("Load 失败: %v", err)
			}
			want := expectedFromFullV1()
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("迁移结果不一致:\n got=%+v\nwant=%+v", got, want)
			}

			backup, err := os.ReadFile(path + ".bak")
			if err != nil {
				t.Fatalf("未生成备份: %v", err)
			}
			if !bytes.Equal(backup, data) {
				t.Fatalf(".bak 内容与原文件不一致")
			}

			var written map[string]any
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("读取迁移后文件失败: %v", err)
			}
			if err := json.Unmarshal(raw, &written); err != nil {
				t.Fatalf("迁移后文件不是合法 JSON: %v", err)
			}
			if written["schema"] != float64(SchemaVersion) {
				t.Fatalf("迁移后 schema = %v, want %d", written["schema"], SchemaVersion)
			}
		})
	}
}

// TestLoadV2NoRewrite 验证 v2 输入不会被改写，重复 Load 幂等且不生成备份。
func TestLoadV2NoRewrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfdata-config.json")
	want := Default()
	want.NSB.Threads = 17
	want.Runtime.Debug = "error"
	if err := Save(path, want); err != nil {
		t.Fatalf("Save 失败: %v", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取初始文件失败: %v", err)
	}

	for i := 0; i < 2; i++ {
		got, err := Load(path)
		if err != nil {
			t.Fatalf("第 %d 次 Load 失败: %v", i+1, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("第 %d 次 Load 结果不一致: %+v", i+1, got)
		}
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取结束文件失败: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("v2 Load 不应改写文件内容")
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("v2 Load 不应生成 .bak，stat err=%v", err)
	}
}

// TestNetworkDNSForced 验证 network.dnsForced 的默认值、JSON 解析与 Save/Load 往返。
func TestNetworkDNSForced(t *testing.T) {
	if Default().Network.DNSForced {
		t.Fatal("默认 network.dnsForced 应为 false")
	}

	t.Run("JSON 解析为 true", func(t *testing.T) {
		dir := t.TempDir()
		path := writeFile(t, dir, "cfdata-config.json", []byte(`{"schema":2,"network":{"dnsForced":true}}`))
		got, err := Load(path)
		if err != nil {
			t.Fatalf("Load 失败: %v", err)
		}
		if !got.Network.DNSForced {
			t.Fatal("dnsForced=true 应解析为 true")
		}
	})

	t.Run("Save/Load 往返保留", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "cfdata-config.json")
		want := Default()
		want.Network.DNSForced = true
		if err := Save(path, want); err != nil {
			t.Fatalf("Save 失败: %v", err)
		}
		got, err := Load(path)
		if err != nil {
			t.Fatalf("Load 失败: %v", err)
		}
		if !got.Network.DNSForced {
			t.Fatal("Save/Load 往返应保留 dnsForced=true")
		}
	})
}

// TestNSBMixedRoundTrip 验证 nsb.mixed 的默认值、JSON 解析与 Save/Load 往返。
//
// mixed 是逐行混合输入文本，允许为空；持久化后必须原样保留换行与注释行。
func TestNSBMixedRoundTrip(t *testing.T) {
	if Default().NSB.Mixed != "" {
		t.Fatal("默认 nsb.mixed 应为空串")
	}

	t.Run("JSON 解析", func(t *testing.T) {
		dir := t.TempDir()
		path := writeFile(t, dir, "cfdata-config.json", []byte(`{"schema":2,"nsb":{"mixed":"1.1.1.1\n# note\nhttps://example.com/list.txt"}}`))
		got, err := Load(path)
		if err != nil {
			t.Fatalf("Load 失败: %v", err)
		}
		want := "1.1.1.1\n# note\nhttps://example.com/list.txt"
		if got.NSB.Mixed != want {
			t.Fatalf("nsb.mixed = %q, want %q", got.NSB.Mixed, want)
		}
	})

	t.Run("Save/Load 往返", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "cfdata-config.json")
		want := Default()
		want.NSB.Mixed = "/tmp/ips.txt\n1.1.1.1:2053"
		if err := Save(path, want); err != nil {
			t.Fatalf("Save 失败: %v", err)
		}
		got, err := Load(path)
		if err != nil {
			t.Fatalf("Load 失败: %v", err)
		}
		if got.NSB.Mixed != want.NSB.Mixed {
			t.Fatalf("往返后 nsb.mixed = %q, want %q", got.NSB.Mixed, want.NSB.Mixed)
		}
	})
}

// TestLoadV2PartialUsesDefaults 验证 schema:2 的部分配置缺失字段回落默认值。
func TestLoadV2PartialUsesDefaults(t *testing.T) {
	dir := t.TempDir()
	data := []byte(`{"schema":2,"runtime":{"debug":"all"},"nsb":{"threads":7}}`)
	path := writeFile(t, dir, "cfdata-config.json", data)
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	want := Default()
	want.Runtime.Debug = "all"
	want.NSB.Threads = 7
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("部分 v2 配置未回落默认值:\n got=%+v\nwant=%+v", got, want)
	}
}

// TestLoadRejectsInvalidSchema 验证存在 schema 键但类型/值非法时报错，
// 不得静默按 v1 迁移，且不生成备份、不改写原文件。
func TestLoadRejectsInvalidSchema(t *testing.T) {
	tests := []struct {
		name string
		data string
	}{
		{name: "字符串 2", data: `{"schema":"2"}`},
		{name: "其他整数 3", data: `{"schema":3}`},
		{name: "浮点 2.0", data: `{"schema":2.0}`},
		{name: "null", data: `{"schema":null}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeFile(t, dir, "cfdata-config.json", []byte(tt.data))
			_, err := Load(path)
			if err == nil {
				t.Fatal("Load 应返回 schema 错误")
			}
			if !strings.Contains(err.Error(), "schema") {
				t.Fatalf("错误信息 %q 未包含 schema", err.Error())
			}
			if _, statErr := os.Stat(path + ".bak"); !os.IsNotExist(statErr) {
				t.Fatalf("非法 schema 不应生成 .bak，stat err=%v", statErr)
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatalf("读取原文件失败: %v", readErr)
			}
			if string(raw) != tt.data {
				t.Fatalf("非法 schema 不应改写原文件，实际 %q", string(raw))
			}
		})
	}
}

// TestLoadRejectsMalformedStructure 验证顶层 null 或 config 非对象时报错，
// 不静默按默认值迁移，且不生成备份、不改写原文件。
func TestLoadRejectsMalformedStructure(t *testing.T) {
	tests := []struct {
		name string
		data string
	}{
		{name: "顶层 null", data: `null`},
		{name: "config 为字符串", data: `{"config":"oops"}`},
		{name: "config 为数组", data: `{"config":[]}`},
		{name: "config 为 null", data: `{"config":null}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeFile(t, dir, "cfdata-config.json", []byte(tt.data))
			_, err := Load(path)
			if err == nil {
				t.Fatal("Load 应返回结构错误")
			}
			if _, statErr := os.Stat(path + ".bak"); !os.IsNotExist(statErr) {
				t.Fatalf("非法结构不应生成 .bak，stat err=%v", statErr)
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatalf("读取原文件失败: %v", readErr)
			}
			if string(raw) != tt.data {
				t.Fatalf("非法结构不应改写原文件，实际 %q", string(raw))
			}
		})
	}
}

// TestSaveLoadSaveLoadEqual 验证显式 Load -> Save -> Load 的稳定性。
func TestSaveLoadSaveLoadEqual(t *testing.T) {
	dir := t.TempDir()
	path1 := filepath.Join(dir, "first.json")
	path2 := filepath.Join(dir, "second.json")

	want := Default()
	want.Mode = ModeNSB
	want.NSB.Threads = 23
	want.Output.Export.Custom = "tag:demo"
	want.Network.Proxy = "socks5h://127.0.0.1:1080"
	if err := Save(path1, want); err != nil {
		t.Fatalf("首次 Save 失败: %v", err)
	}
	first, err := Load(path1)
	if err != nil {
		t.Fatalf("首次 Load 失败: %v", err)
	}
	if !reflect.DeepEqual(first, want) {
		t.Fatalf("首次 Load 与写入值不一致:\n got=%+v\nwant=%+v", first, want)
	}
	if err := Save(path2, first); err != nil {
		t.Fatalf("二次 Save 失败: %v", err)
	}
	second, err := Load(path2)
	if err != nil {
		t.Fatalf("二次 Load 失败: %v", err)
	}
	if !reflect.DeepEqual(second, first) {
		t.Fatalf("Load→Save→Load 不一致:\n first=%+v\nsecond=%+v", first, second)
	}
}

// TestMigrateIntStrict 验证 v1 浮点字段只有整数值可迁移，非整数保留默认。
func TestMigrateIntStrict(t *testing.T) {
	dir := t.TempDir()
	data := []byte(`{"offthreads":2.5,"offport":8443.0,"nsbresultlimit":"500"}`)
	path := writeFile(t, dir, "cfdata-config.json", data)
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if got.Official.Threads != Default().Official.Threads {
		t.Fatalf("非整数 offthreads 应保留默认 %d，实际 %d", Default().Official.Threads, got.Official.Threads)
	}
	if got.Official.Port != 8443 {
		t.Fatalf("整数值 offport 应迁移为 8443，实际 %d", got.Official.Port)
	}
	if got.NSB.ResultLimit != 500 {
		t.Fatalf("数字字符串 nsbresultlimit 应迁移为 500，实际 %d", got.NSB.ResultLimit)
	}
}

// TestAsIntRange 验证 asInt 对非整数与越界浮点均返回 ok=false。
func TestAsIntRange(t *testing.T) {
	tests := []struct {
		name  string
		value any
		want  int
		ok    bool
	}{
		{name: "正常浮点整数", value: 42.0, want: 42, ok: true},
		{name: "非整数浮点", value: 2.5, ok: false},
		{name: "上溢浮点", value: 1e30, ok: false},
		{name: "下溢浮点", value: -1e30, ok: false},
		{name: "数字字符串", value: "500", want: 500, ok: true},
		{name: "非数字字符串", value: "abc", ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := asInt(tt.value)
			if ok != tt.ok {
				t.Fatalf("asInt(%v) ok = %v, want %v", tt.value, ok, tt.ok)
			}
			if ok && got != tt.want {
				t.Fatalf("asInt(%v) = %d, want %d", tt.value, got, tt.want)
			}
		})
	}
}

// TestMigrateIntOutOfRange 验证 v1 越界浮点字段保留默认值。
func TestMigrateIntOutOfRange(t *testing.T) {
	dir := t.TempDir()
	data := []byte(`{"nsbresultlimit":1e30}`)
	path := writeFile(t, dir, "cfdata-config.json", data)
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if got.NSB.ResultLimit != Default().NSB.ResultLimit {
		t.Fatalf("越界 nsbresultlimit 应保留默认 %d，实际 %d", Default().NSB.ResultLimit, got.NSB.ResultLimit)
	}
}

// TestExpandHome 验证去除首尾空白以及 ~ 展开的兜底行为。
func TestExpandHome(t *testing.T) {
	if got := expandHome("  cfdata-config.json  "); got != "cfdata-config.json" {
		t.Fatalf("expandHome 未去除空白，实际 %q", got)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Skip("当前环境无法获取用户主目录，跳过 ~ 展开断言")
	}
	if got := expandHome("~/cfg.json"); got != filepath.Join(home, "cfg.json") {
		t.Fatalf("expandHome(~/cfg.json) = %q, want %q", got, filepath.Join(home, "cfg.json"))
	}
}

// TestLoadMissingAndLoadOrCreate 验证缺失文件的两种语义。
func TestLoadMissingAndLoadOrCreate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfdata-config.json")

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load 缺失文件失败: %v", err)
	}
	if !reflect.DeepEqual(got, Default()) {
		t.Fatal("Load 缺失文件应返回 Default()")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("Load 不应创建文件，stat err=%v", err)
	}

	created, isCreated, err := LoadOrCreate(path)
	if err != nil {
		t.Fatalf("LoadOrCreate 失败: %v", err)
	}
	if !isCreated {
		t.Fatal("LoadOrCreate 首次调用应返回 created=true")
	}
	if !reflect.DeepEqual(created, Default()) {
		t.Fatal("LoadOrCreate 应返回 Default()")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("LoadOrCreate 应创建文件: %v", err)
	}

	_, isCreated, err = LoadOrCreate(path)
	if err != nil {
		t.Fatalf("LoadOrCreate 第二次失败: %v", err)
	}
	if isCreated {
		t.Fatal("LoadOrCreate 已存在时不应返回 created=true")
	}
}

// TestLoadEmptyOrWhitespaceReturnsDefault 验证空文件与纯空白文件返回默认配置，
// 且不报错、不改写文件（覆盖 Load 的空内容分支）。
func TestLoadEmptyOrWhitespaceReturnsDefault(t *testing.T) {
	tests := []struct {
		name string
		data string
	}{
		{name: "空文件", data: ""},
		{name: "纯空白", data: " \n\t\r "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeFile(t, dir, "cfdata-config.json", []byte(tt.data))
			got, err := Load(path)
			if err != nil {
				t.Fatalf("Load 空内容应返回 nil 错误，实际: %v", err)
			}
			if !reflect.DeepEqual(got, Default()) {
				t.Fatalf("空内容应返回 Default()，实际 %+v", got)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("读取文件失败: %v", err)
			}
			if string(raw) != tt.data {
				t.Fatalf("空内容不应被改写，实际 %q", string(raw))
			}
		})
	}
}

// TestLoadOrCreateFileMode 验证首次创建的文件权限为 0600（避免 token 泄露）。
func TestLoadOrCreateFileMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfdata-config.json")
	if _, created, err := LoadOrCreate(path); err != nil {
		t.Fatalf("LoadOrCreate 失败: %v", err)
	} else if !created {
		t.Fatal("首次创建应返回 created=true")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat 失败: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("首次创建权限 = %o, want 600", perm)
	}
}

// TestLoadOrCreateReadOnlyDirExisting 验证已存在配置时 LoadOrCreate 只读加载，
// 不要求目录可写。root 会绕过目录权限，故 root 环境跳过。
func TestLoadOrCreateReadOnlyDirExisting(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 会绕过目录权限，跳过只读目录用例")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "cfdata-config.json")
	original := []byte(`{"schema":2,"mode":"nsb","nsb":{"threads":9}}`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatalf("写入初始文件失败: %v", err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("设置目录只读失败: %v", err)
	}
	// 先注册恢复权限，确保早于 t.TempDir 的清理执行（清理需可写目录）。
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	got, created, err := LoadOrCreate(path)
	if err != nil {
		t.Fatalf("已存在配置时只读目录也应成功: %v", err)
	}
	if created {
		t.Fatal("已存在配置不应返回 created=true")
	}
	if got.NSB.Threads != 9 {
		t.Fatalf("应读取已有配置 threads=9，实际 %d", got.NSB.Threads)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取文件失败: %v", err)
	}
	if !bytes.Equal(after, original) {
		t.Fatal("只读目录下也不应改写已存在文件")
	}
}

// TestLoadOrCreatePathIsDirectory 验证配置路径为目录时返回明确错误。
func TestLoadOrCreatePathIsDirectory(t *testing.T) {
	dir := t.TempDir()
	// 直接以已存在目录作为配置路径。
	_, created, err := LoadOrCreate(dir)
	if err == nil {
		t.Fatal("路径为目录时应返回错误")
	}
	if created {
		t.Fatal("路径为目录时不应返回 created=true")
	}
	if !strings.Contains(err.Error(), "目录") {
		t.Fatalf("错误应说明路径是目录，实际: %v", err)
	}
}

// TestLoadOrCreateExistingUnchanged 验证已存在文件时 LoadOrCreate 返回
// created=false，且不改写已有文件内容。
func TestLoadOrCreateExistingUnchanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfdata-config.json")
	original := []byte(`{"schema":2,"mode":"nsb","nsb":{"threads":17}}`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatalf("写入初始文件失败: %v", err)
	}

	got, created, err := LoadOrCreate(path)
	if err != nil {
		t.Fatalf("LoadOrCreate 失败: %v", err)
	}
	if created {
		t.Fatal("已存在文件不应返回 created=true")
	}
	if got.NSB.Threads != 17 {
		t.Fatalf("应读取已有配置 threads=17，实际 %d", got.NSB.Threads)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取文件失败: %v", err)
	}
	if !bytes.Equal(after, original) {
		t.Fatal("LoadOrCreate 不应改写已存在文件")
	}
}

// TestLoadOrCreateConcurrent 验证多个 goroutine 并发创建同一路径时，恰有一个
// created=true、全部无错误，且最终文件为合法 schema2 默认配置。
func TestLoadOrCreateConcurrent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfdata-config.json")
	const n = 16
	createdFlags := make([]bool, n)
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			_, created, err := LoadOrCreate(path)
			createdFlags[idx] = created
			errs[idx] = err
		}(i)
	}
	close(start)
	wg.Wait()

	createdCount := 0
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("第 %d 个 goroutine 返回错误: %v", i, errs[i])
		}
		if createdFlags[i] {
			createdCount++
		}
	}
	if createdCount != 1 {
		t.Fatalf("created=true 的数量 = %d, want 1", createdCount)
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("最终文件无法加载: %v", err)
	}
	if !reflect.DeepEqual(got, Default()) {
		t.Fatalf("最终配置不等于默认值: %+v", got)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取最终文件失败: %v", err)
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		t.Fatalf("最终文件不是合法 JSON: %v", err)
	}
	var schema int
	if err := json.Unmarshal(probe["schema"], &schema); err != nil || schema != SchemaVersion {
		t.Fatalf("最终文件 schema 非法: raw=%s err=%v", probe["schema"], err)
	}
}

// TestLoadOrCreateConcurrentReaders 验证创建期间并发 Load 不会读到“非空但非法
// JSON”的半成品；读到文件存在时必须是合法 JSON 且 schema==2。
//
// 注意：该用例无法感知空文件——按设计，空文件会让 Load 回落 Default()，属于
// 合法结果，故这里只能覆盖“非空非法 JSON”这一类损坏。
func TestLoadOrCreateConcurrentReaders(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfdata-config.json")

	const writers = 8
	const readers = 16
	start := make(chan struct{})
	errCh := make(chan error, writers+readers)
	var wg sync.WaitGroup

	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, _, err := LoadOrCreate(path); err != nil {
				errCh <- fmt.Errorf("并发 LoadOrCreate 失败: %w", err)
			}
		}()
	}
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			f, err := Load(path)
			if err != nil {
				errCh <- fmt.Errorf("并发 Load 失败: %w", err)
				return
			}
			if f.Schema != SchemaVersion {
				errCh <- fmt.Errorf("并发 Load 得到非法 schema: %d", f.Schema)
				return
			}
			// 若文件已存在，则原始内容必须是合法 JSON 且 schema==2（空文件不在此列，
			// 它按设计回落 Default）。
			raw, statErr := os.ReadFile(path)
			if errors.Is(statErr, os.ErrNotExist) {
				return
			}
			if statErr != nil {
				errCh <- fmt.Errorf("并发读取最终文件失败: %w", statErr)
				return
			}
			var probe map[string]json.RawMessage
			if err := json.Unmarshal(raw, &probe); err != nil {
				errCh <- fmt.Errorf("并发读到非法 JSON: %w", err)
				return
			}
			var schema int
			if err := json.Unmarshal(probe["schema"], &schema); err != nil || schema != SchemaVersion {
				errCh <- fmt.Errorf("并发读到非法 schema: raw=%s err=%v", probe["schema"], err)
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatal(err)
	}
}

// TestMigrateDebugCompatibility 验证 debug 字段兼容 bool 与 string。
func TestMigrateDebugCompatibility(t *testing.T) {
	tests := []struct {
		name  string
		value any
		want  string
	}{
		{name: "bool true", value: true, want: "error"},
		{name: "bool false", value: false, want: "false"},
		{name: "string all", value: "all", want: "all"},
		{name: "string true", value: "true", want: "true"},
		{name: "string empty", value: "  ", want: "false"},
		{name: "legacy program", value: "program", want: "error"},
		{name: "legacy err", value: "err", want: "error"},
		{name: "legacy full", value: "full", want: "all"},
		{name: "legacy 全部", value: "全部", want: "all"},
		{name: "legacy 1", value: "1", want: "error"},
		{name: "legacy off", value: "off", want: "false"},
		{name: "unknown", value: "verbose", want: "error"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			data, err := json.Marshal(map[string]any{"debug": tt.value})
			if err != nil {
				t.Fatalf("序列化失败: %v", err)
			}
			path := writeFile(t, dir, "cfdata-config.json", data)
			got, err := Load(path)
			if err != nil {
				t.Fatalf("Load 失败: %v", err)
			}
			if got.Runtime.Debug != tt.want {
				t.Fatalf("debug = %q, want %q", got.Runtime.Debug, tt.want)
			}
		})
	}
}

// TestLoadNormalizesV2DebugAliases 验证 schema2 旧别名 debug 在加载时归一化为 canonical，
// 从而可通过 Validate 并在保存时落盘。
func TestLoadNormalizesV2DebugAliases(t *testing.T) {
	cases := map[string]string{
		"program": "error",
		"err":     "error",
		"full":    "all",
		"全部":      "all",
		"true":    "true",
		"off":     "false",
	}
	for raw, want := range cases {
		t.Run(raw, func(t *testing.T) {
			dir := t.TempDir()
			data, err := json.Marshal(map[string]any{
				"schema":  2,
				"runtime": map[string]any{"debug": raw},
			})
			if err != nil {
				t.Fatalf("序列化失败: %v", err)
			}
			path := writeFile(t, dir, "cfdata-config.json", data)
			got, err := Load(path)
			if err != nil {
				t.Fatalf("Load 失败: %v", err)
			}
			if got.Runtime.Debug != want {
				t.Fatalf("debug = %q, want %q", got.Runtime.Debug, want)
			}
			if err := Validate(got); err != nil {
				t.Fatalf("归一化后应通过 Validate: %v", err)
			}
		})
	}
}

// TestDefaultPath 验证默认路径非空且以固定文件名结尾。
func TestDefaultPath(t *testing.T) {
	path := DefaultPath()
	if path == "" {
		t.Fatal("DefaultPath 不应为空")
	}
	if filepath.Base(path) != "cfdata-config.json" {
		t.Fatalf("DefaultPath 文件名 = %q, want cfdata-config.json", filepath.Base(path))
	}
}

// TestExportNumericFilterDefaults 验证新增数值过滤字段默认为 nil，且 JSON 序列化为 null。
//
// 不做 omitempty：前端/外部据此区分“关闭（null）”与“显式 0”，避免缺键与 0 混淆。
func TestExportNumericFilterDefaults(t *testing.T) {
	cfg := Default()
	if cfg.Output.Export.LatencyMax != nil || cfg.Output.Export.LossMax != nil || cfg.Output.Export.SpeedMin != nil {
		t.Fatalf("默认数值过滤应为 nil: %+v", cfg.Output.Export)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	for _, key := range []string{`"latencyMax":null`, `"lossMax":null`, `"speedMin":null`} {
		if !bytes.Contains(data, []byte(key)) {
			t.Fatalf("默认配置缺少 %s: %s", key, data)
		}
	}
}

// TestExportNumericFilterRoundTrip 验证数值过滤字段可往返，且缺键时加载为 nil。
func TestExportNumericFilterRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfdata-config.json")
	cfg := Default()
	cfg.Output.Export.LatencyMax = intPtr(120)
	cfg.Output.Export.LossMax = floatPtr(0)
	cfg.Output.Export.SpeedMin = floatPtr(2.5)
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save 失败: %v", err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if got.Output.Export.LatencyMax == nil || *got.Output.Export.LatencyMax != 120 {
		t.Fatalf("latencyMax 往返异常: %+v", got.Output.Export.LatencyMax)
	}
	if got.Output.Export.LossMax == nil || *got.Output.Export.LossMax != 0 {
		t.Fatalf("lossMax 往返异常: %+v", got.Output.Export.LossMax)
	}
	if got.Output.Export.SpeedMin == nil || *got.Output.Export.SpeedMin != 2.5 {
		t.Fatalf("speedMin 往返异常: %+v", got.Output.Export.SpeedMin)
	}

	// 缺键的旧配置应加载为 nil（关闭），而不是 0。
	var partial map[string]any
	raw, _ := json.Marshal(Default())
	if err := json.Unmarshal(raw, &partial); err != nil {
		t.Fatalf("构造旧配置失败: %v", err)
	}
	export, _ := partial["output"].(map[string]any)["export"].(map[string]any)
	delete(export, "latencyMax")
	delete(export, "lossMax")
	delete(export, "speedMin")
	legacyPath := writeFile(t, dir, "legacy.json", mustMarshal(t, partial))
	loaded, err := Load(legacyPath)
	if err != nil {
		t.Fatalf("加载旧配置失败: %v", err)
	}
	if loaded.Output.Export.LatencyMax != nil || loaded.Output.Export.LossMax != nil || loaded.Output.Export.SpeedMin != nil {
		t.Fatalf("缺键应加载为 nil: %+v", loaded.Output.Export)
	}
}

// mustMarshal 把任意值序列化为 JSON，失败直接结束测试。
func mustMarshal(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	return data
}
