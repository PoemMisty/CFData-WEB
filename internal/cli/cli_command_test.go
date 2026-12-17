package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/model"
)

// TestRunCLICommandOfficial 验证 cli 按保存的 official mode 执行官方管线。
func TestRunCLICommandOfficial(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.Mode = config.ModeOfficial
	cfg.Scan.Mode = model.ScanModeHTTPing
	cfg.Official.Threads = 25
	fx := installOfficialSeams(t, a, &cfg)
	if err := a.runContext(context.Background(), []string{"cli"}, "test"); err != nil {
		t.Fatalf("cli official 执行失败: %v", err)
	}
	if !containsCall(fx.calls, "official") {
		t.Fatalf("未执行官方管线，阶段: %v", fx.calls)
	}
}

// TestRunCLICommandNSB 验证 cli 按保存的 nsb mode 执行非标管线。
func TestRunCLICommandNSB(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.Mode = config.ModeNSB
	fx := installNSBSeams(t, a, &cfg)
	if err := a.runContext(context.Background(), []string{"cli"}, "test"); err != nil {
		t.Fatalf("cli nsb 执行失败: %v", err)
	}
	if !containsCall(fx.calls, "scan") {
		t.Fatalf("未执行非标管线，阶段: %v", fx.calls)
	}
}

// TestRunCLICommandInvalidMode 验证非法 mode 返回错误且不执行任何管线。
func TestRunCLICommandInvalidMode(t *testing.T) {
	a, _, _ := newTestApp()
	cfg := fakeConfig()
	cfg.Mode = "bogus"
	a.deps.loadConfig = func(string) (config.File, error) { return cfg, nil }
	err := a.runContext(context.Background(), []string{"cli"}, "test")
	if err == nil || !strings.Contains(err.Error(), "mode") {
		t.Fatalf("非法 mode 应报错，实际: %v", err)
	}
}
