package banner

import (
	"strings"
	"testing"
)

// TestLinesUniformWidth 验证块字行数、等宽、按 rune 对齐且无尾随空格。
func TestLinesUniformWidth(t *testing.T) {
	lines := Lines()
	if len(lines) != 5 {
		t.Fatalf("块字行数 = %d，期望 5", len(lines))
	}
	width := Width()
	if width <= len(Title) {
		t.Fatalf("块字宽度 = %d，应大于单行标题宽度 %d", width, len(Title))
	}
	for i, line := range lines {
		if got := len([]rune(line)); got != width {
			t.Fatalf("第 %d 行 rune 宽度 = %d，期望 %d: %q", i, got, width, line)
		}
		if strings.HasSuffix(line, " ") {
			t.Fatalf("第 %d 行含尾随空格: %q", i, line)
		}
	}
}

// TestGlyphShapes 锁定已确认的小写 a 与 W 字模，防止优化回退。
func TestGlyphShapes(t *testing.T) {
	wantA := [glyphHeight]string{" ███▄", "    █", " ████", "█   █", " ███▀"}
	if got := glyphFor('a'); got != wantA {
		t.Fatalf("小写 a 字模 = %#v，期望 %#v", got, wantA)
	}
	wantW := [glyphHeight]string{"█   █", "█   █", "█ █ █", "█ █ █", " █ █ "}
	if got := glyphFor('W'); got != wantW {
		t.Fatalf("大写 W 字模 = %#v，期望 %#v", got, wantW)
	}
	if got := Width(); got != 52 {
		t.Fatalf("块字宽度 = %d，期望 52", got)
	}
}

// TestRenderFallback 验证宽度未知/宽屏返回块字，窄屏回退单行标题。
func TestRenderFallback(t *testing.T) {
	wide := Render(0)
	if len(wide) != 5 || wide[0] != Lines()[0] {
		t.Fatalf("宽度未知应返回块字标题: %+v", wide)
	}
	if got := Render(Width()); len(got) != 5 || got[0] != Lines()[0] {
		t.Fatalf("宽度等于块字宽度应返回块字标题: %+v", got)
	}
	narrow := Render(Width() - 1)
	if len(narrow) != 1 || narrow[0] != Title {
		t.Fatalf("窄屏应回退单行标题 %q: %+v", Title, narrow)
	}
	tooNarrow := Render(20)
	if len(tooNarrow) != 1 || tooNarrow[0] != Title {
		t.Fatalf("20 列应回退单行标题: %+v", tooNarrow)
	}
}

// TestTerminalWidthNonTTY 验证非 TTY 输出返回 0（按宽屏处理）。
func TestTerminalWidthNonTTY(t *testing.T) {
	var builder strings.Builder
	if got := TerminalWidth(&builder); got != 0 {
		t.Fatalf("非 TTY 终端宽度 = %d，期望 0", got)
	}
}
