package cli

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
)

// hostResponder 按被测主机名返回固定的可用/不可用响应，避免真实外网。
type hostResponder struct {
	// okHosts 中的主机返回 200 + 非空体（可用），其余返回 500（不可用）。
	okHosts map[string]bool
}

// RoundTrip 构造内存响应，不发起任何网络连接。
func (h hostResponder) RoundTrip(req *http.Request) (*http.Response, error) {
	code := http.StatusInternalServerError
	if h.okHosts[req.URL.Hostname()] {
		code = http.StatusOK
	}
	return &http.Response{
		StatusCode: code,
		Body:       io.NopCloser(strings.NewReader("x")),
		Header:     make(http.Header),
		Request:    req,
	}, nil
}

// installSpeedProbe 用 hostResponder 覆盖管理面 HTTP seam。
func installSpeedProbe(a *app, ok ...string) {
	hosts := make(map[string]bool, len(ok))
	for _, host := range ok {
		hosts[host] = true
	}
	a.deps.newHTTPClient = func(config.File, time.Duration, func(string, ...any)) *http.Client {
		return &http.Client{Transport: hostResponder{okHosts: hosts}}
	}
}

// TestPrepareSpeedURLAutoPrefersOKL 验证 auto 在内置源与 CF 都可用时优先内置源并打印摘要。
func TestPrepareSpeedURLAutoPrefersOKL(t *testing.T) {
	a, out, _ := newTestApp()
	installSpeedProbe(a, "speed.cloudflare.com", "speed.okl.abrdns.com")
	cfg := fakeConfig()
	got := a.prepareSpeedURL(context.Background(), cfg, cfg.NSB.Speed)
	if got != speed.OKLURL {
		t.Fatalf("auto 应优先内置源，实际 %q", got)
	}
	text := out.String()
	if !strings.Contains(text, "测速地址可用性：") {
		t.Fatalf("缺少可用性摘要: %q", text)
	}
	if !strings.Contains(text, "内置("+speed.OKLURL+")=可用") {
		t.Fatalf("摘要缺少内置源可用标记: %q", text)
	}
}

// TestPrepareSpeedURLAutoFallsBackToCF 验证内置源不可用时回退 CF 官方源。
func TestPrepareSpeedURLAutoFallsBackToCF(t *testing.T) {
	a, _, _ := newTestApp()
	installSpeedProbe(a, "speed.cloudflare.com")
	cfg := fakeConfig()
	got := a.prepareSpeedURL(context.Background(), cfg, cfg.NSB.Speed)
	if got != speed.DefaultURL {
		t.Fatalf("内置源不可用应回退 CF 官方源，实际 %q", got)
	}
}

// TestPrepareSpeedURLAutoAllUnavailable 验证两者都不可用时回退 CF 官方源。
func TestPrepareSpeedURLAutoAllUnavailable(t *testing.T) {
	a, _, _ := newTestApp()
	installSpeedProbe(a)
	cfg := fakeConfig()
	got := a.prepareSpeedURL(context.Background(), cfg, cfg.NSB.Speed)
	if got != speed.DefaultURL {
		t.Fatalf("全部不可用应回退 CF 官方源，实际 %q", got)
	}
}

// TestPrepareSpeedURLExplicitUnchanged 验证显式地址原样返回、不探测也不打印摘要。
func TestPrepareSpeedURLExplicitUnchanged(t *testing.T) {
	a, out, _ := newTestApp()
	calls := 0
	a.deps.newHTTPClient = func(config.File, time.Duration, func(string, ...any)) *http.Client {
		calls++
		return &http.Client{Transport: hostResponder{}}
	}
	cfg := fakeConfig()
	sp := cfg.NSB.Speed
	sp.URL = "  custom.example/x  "
	if got := a.prepareSpeedURL(context.Background(), cfg, sp); got != "custom.example/x" {
		t.Fatalf("显式地址应去空白原样返回，实际 %q", got)
	}
	if calls != 0 {
		t.Fatalf("显式地址不应构造探测客户端，实际 %d 次", calls)
	}
	if strings.Contains(out.String(), "测速地址可用性：") {
		t.Fatalf("显式地址不应打印可用性摘要: %q", out.String())
	}
}

// TestSpeedURLExtras 验证只收集非 auto、非空的分节地址。
func TestSpeedURLExtras(t *testing.T) {
	cfg := fakeConfig()
	cfg.Official.Speed.URL = "auto"
	cfg.NSB.Speed.URL = "  custom.example/x "
	got := speedURLExtras(cfg)
	if len(got) != 1 || got[0] != "custom.example/x" {
		t.Fatalf("extras = %v，期望仅自定义地址", got)
	}
}

// TestSpeedStatusSummary 验证摘要标记：可用/不可用/未测。
func TestSpeedStatusSummary(t *testing.T) {
	payload := speed.StatusPayload{URLs: []speed.URLStatus{
		{URL: speed.DefaultURL, Label: "CF", Available: true, Tested: true},
		{URL: speed.OKLURL, Label: "内置", Available: false, Tested: true},
		{URL: "custom.example/x", Label: "自定义", Tested: false},
	}}
	got := speedStatusSummary(payload)
	want := "CF(" + speed.DefaultURL + ")=可用 | 内置(" + speed.OKLURL + ")=不可用 | 自定义(custom.example/x)=未测"
	if got != want {
		t.Fatalf("摘要 = %q，期望 %q", got, want)
	}
}
