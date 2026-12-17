package cli

import (
	"bytes"
	"context"
	"flag"
	"strings"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/config"
)

// TestParseInvocation 覆盖子命令识别、默认值、帮助/版本与未知子命令。
func TestParseInvocation(t *testing.T) {
	cases := []struct {
		// name 是用例名。
		name string
		// args 是输入参数。
		args []string
		// wantCmd 是期望子命令。
		wantCmd string
		// wantHelp 表示期望帮助请求。
		wantHelp bool
		// wantVersion 表示期望版本请求。
		wantVersion bool
		// wantErr 表示期望错误。
		wantErr bool
		// wantArgs 是期望透传参数。
		wantArgs []string
	}{
		{name: "无参数默认 web", args: nil, wantCmd: cmdWeb},
		{name: "web 子命令", args: []string{"web", "--addr", "x"}, wantCmd: cmdWeb, wantArgs: []string{"--addr", "x"}},
		{name: "official 子命令", args: []string{"official", "--threads", "50"}, wantCmd: cmdOfficial, wantArgs: []string{"--threads", "50"}},
		{name: "nsb 子命令", args: []string{"nsb"}, wantCmd: cmdNSB},
		{name: "compact 子命令", args: []string{"compact"}, wantCmd: cmdCompact},
		{name: "remote 子命令", args: []string{"remote"}, wantCmd: cmdRemote},
		{name: "cli 子命令", args: []string{"cli"}, wantCmd: cmdCLI},
		{name: "help 子命令", args: []string{"help"}, wantCmd: cmdHelp, wantHelp: true},
		{name: "--help", args: []string{"--help"}, wantCmd: cmdHelp, wantHelp: true},
		{name: "-h", args: []string{"-h"}, wantCmd: cmdHelp, wantHelp: true},
		{name: "--version", args: []string{"--version"}, wantCmd: cmdVersion, wantVersion: true},
		{name: "未知子命令", args: []string{"bogus"}, wantErr: true},
		{name: "顶层未知参数", args: []string{"--nope"}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv, err := parseInvocation(tc.args)
			if tc.wantErr {
				if err == nil {
					t.Fatal("期望错误，实际为 nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if inv.command != tc.wantCmd || inv.help != tc.wantHelp || inv.version != tc.wantVersion {
				t.Fatalf("invocation = %+v，期望 command=%s help=%t version=%t", inv, tc.wantCmd, tc.wantHelp, tc.wantVersion)
			}
			if len(tc.wantArgs) > 0 && strings.Join(inv.args, " ") != strings.Join(tc.wantArgs, " ") {
				t.Fatalf("args = %v，期望 %v", inv.args, tc.wantArgs)
			}
		})
	}
}

// TestGlobalFlagDefaults 验证全局参数默认值。
func TestGlobalFlagDefaults(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	var g globalFlags
	registerGlobalFlags(fs, &g)
	if err := fs.Parse(nil); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if g.progress != true {
		t.Fatalf("progress 默认 = %t，期望 true", g.progress)
	}
	if g.configPath != config.DefaultPath() {
		t.Fatalf("config 默认 = %q，期望 %q", g.configPath, config.DefaultPath())
	}
	if g.help || g.version || g.debug || g.noColor || g.skipGeo {
		t.Fatalf("bool 默认异常: %+v", g)
	}
}

// TestExplicitOverridePriority 验证仅显式参数覆盖配置，且 --dns 强制使用。
func TestExplicitOverridePriority(t *testing.T) {
	base := fakeConfig()
	base.Network.DNS = "原始DNS"
	base.Network.DNSForced = false
	base.Official.Threads = 100
	base.Official.Speed.Limit = 5
	base.Output.Export.Format = "txt"

	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	var g globalFlags
	registerGlobalFlags(fs, &g)
	var f officialFlags
	registerOfficialFlags(fs, &f)
	args := []string{"--dns", "1.1.1.1", "--threads", "25", "--speed-limit", "0"}
	if err := fs.Parse(args); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	applyGlobalConfig(&base, fs, &g)
	if base.Network.DNS != "1.1.1.1" || !base.Network.DNSForced {
		t.Fatalf("dns 覆盖失败: %+v", base.Network)
	}
	if err := applyOfficialFlags(&base, fs, f); err != nil {
		t.Fatalf("应用 official 参数失败: %v", err)
	}
	if base.Official.Threads != 25 {
		t.Fatalf("threads = %d，期望 25", base.Official.Threads)
	}
	if base.Official.Speed.Limit != 0 {
		t.Fatalf("speed-limit = %d，期望显式 0 覆盖", base.Official.Speed.Limit)
	}
	if base.Output.Export.Format != "txt" {
		t.Fatalf("未显式设置的 format 被改动: %q", base.Output.Export.Format)
	}
}

// TestTokenAndVersionOutput 验证 --help/--version 输出且不执行业务。
func TestTokenAndVersionOutput(t *testing.T) {
	a, out, errOut := newTestApp()
	a.deps.loadConfig = func(string) (config.File, error) { return fakeConfig(), nil }
	if err := a.runContext(context.Background(), []string{"--version"}, "v9.9.9"); err != nil {
		t.Fatalf("--version 失败: %v", err)
	}
	if !strings.Contains(out.String(), "v9.9.9") {
		t.Fatalf("版本输出缺失: %q", out.String())
	}
	out.Reset()
	if err := a.runContext(context.Background(), []string{"--help"}, "v1"); err != nil {
		t.Fatalf("--help 失败: %v", err)
	}
	if !strings.Contains(out.String(), "official") || !strings.Contains(out.String(), "compact") {
		t.Fatalf("顶层帮助缺少子命令列表: %q", out.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("帮助不应写 stderr: %q", errOut.String())
	}
}

// TestUnknownSubcommandError 验证未知子命令返回可读错误。
func TestUnknownSubcommandError(t *testing.T) {
	a, _, _ := newTestApp()
	err := a.runContext(context.Background(), []string{"nope"}, "v1")
	if err == nil || !strings.Contains(err.Error(), "未知子命令") {
		t.Fatalf("错误 = %v，期望包含未知子命令", err)
	}
}

// TestCommandHelpOutput 验证子命令 --help 打印用法到 stderr。
func TestCommandHelpOutput(t *testing.T) {
	a, _, errOut := newTestApp()
	if err := a.runContext(context.Background(), []string{"official", "--help"}, "v1"); err != nil {
		t.Fatalf("official --help 失败: %v", err)
	}
	if !bytes.Contains(errOut.Bytes(), []byte("用法: cfdata official")) {
		t.Fatalf("帮助输出缺失: %q", errOut.String())
	}
}
