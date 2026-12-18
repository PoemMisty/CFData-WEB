//go:build !linux

package cli

import (
	"strings"
	"testing"
)

// TestUpdateUnsupportedOnNonLinux 验证非 Linux 平台不暴露 update 子命令。
func TestUpdateUnsupportedOnNonLinux(t *testing.T) {
	if updateSupported() {
		t.Fatal("非 Linux 平台 updateSupported 应为 false")
	}
	if _, err := parseInvocation([]string{"update"}); err == nil ||
		!strings.Contains(err.Error(), "未知子命令") {
		t.Fatalf("非 Linux 应把 update 视为未知子命令，实际错误: %v", err)
	}
	a, out, _ := newTestApp()
	a.printTopHelp("v2.0.0")
	if strings.Contains(out.String(), "cfdata update") {
		t.Fatalf("非 Linux 帮助不应列出 update:\n%s", out.String())
	}
}
