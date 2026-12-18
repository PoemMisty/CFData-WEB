package speed

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// fakeTransport 是可注入的 http.RoundTripper，用内存响应替代真实网络。
//
// 测试通过它断言请求次数/目标 URL，并按 host 返回预设状态码与响应体，全程不发起
// 真实外网请求。
type fakeTransport struct {
	mu       sync.Mutex
	requests []string
	// respond 按请求返回 (状态码, 响应体)；返回体为空表示空响应。
	respond func(req *http.Request) (int, string)
}

// RoundTrip 记录请求 URL 并构造内存响应；ctx 已取消时直接返回错误。
func (f *fakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.requests = append(f.requests, req.URL.String())
	f.mu.Unlock()
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	code, body := f.respond(req)
	return &http.Response{
		StatusCode: code,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
		Request:    req,
	}, nil
}

// requestCount 返回已记录的请求数。
func (f *fakeTransport) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

// newFakeSelector 返回注入假 Transport 的 Selector，响应状态由 respond 决定。
func newFakeSelector(ft *fakeTransport) *Selector {
	return NewSelector(func() *http.Client {
		return &http.Client{Transport: ft}
	})
}

// okAll 让所有请求返回 200 与少量非空内容（视为可用）。
func okAll(*http.Request) (int, string) { return http.StatusOK, "x" }

// TestSelectorEnsureProbesOnceAndRewritesBytes 验证内置两源各探测一次、bytes 改写。
func TestSelectorEnsureProbesOnceAndRewritesBytes(t *testing.T) {
	ft := &fakeTransport{respond: okAll}
	s := newFakeSelector(ft)
	s.Ensure(context.Background(), nil)
	s.Ensure(context.Background(), nil) // 幂等：第二次不再探测

	if got := ft.requestCount(); got != 2 {
		t.Fatalf("探测请求数 = %d，期望 2（两源各一次）", got)
	}
	for _, raw := range ft.requests {
		if strings.Contains(raw, "bytes=99999999") {
			t.Fatalf("探测应把 bytes 改写为 1024，实际请求 %q", raw)
		}
	}
	payload := s.Status(nil)
	if !payload.Ready {
		t.Fatal("Ensure 后 Ready 应为 true")
	}
	if len(payload.URLs) != 2 {
		t.Fatalf("状态项 = %d，期望 2", len(payload.URLs))
	}
	for _, entry := range payload.URLs {
		if !entry.Tested || !entry.Available {
			t.Fatalf("响应对应可用，实际 %+v", entry)
		}
	}
}

// TestSelectorProbeFailureModes 验证非 2xx 与空响应体均判定为不可用。
func TestSelectorProbeFailureModes(t *testing.T) {
	cases := []struct {
		name    string
		respond func(*http.Request) (int, string)
		want    bool
	}{
		{name: "500 不可用", respond: func(*http.Request) (int, string) { return 500, "x" }, want: false},
		{name: "空体不可用", respond: func(*http.Request) (int, string) { return 200, "" }, want: false},
		{name: "204 空体不可用", respond: func(*http.Request) (int, string) { return 204, "" }, want: false},
		{name: "200 非空可用", respond: okAll, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ft := &fakeTransport{respond: tc.respond}
			s := newFakeSelector(ft)
			if got := s.probe(context.Background(), DefaultURL); got != tc.want {
				t.Fatalf("probe = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestSelectorStatusLabelsAndExtras 验证内置标签顺序与 extras 去重/未测展示。
func TestSelectorStatusLabelsAndExtras(t *testing.T) {
	ft := &fakeTransport{respond: okAll}
	s := newFakeSelector(ft)
	s.Ensure(context.Background(), nil)

	extras := []string{"custom.example/x", "  ", "auto", DefaultURL, "custom.example/x"}
	payload := s.Status(extras)

	wantLabels := []string{"CF", "内置", "自定义"}
	if len(payload.URLs) != len(wantLabels) {
		t.Fatalf("状态项 = %d，期望 %d: %+v", len(payload.URLs), len(wantLabels), payload.URLs)
	}
	for i, label := range wantLabels {
		if payload.URLs[i].Label != label {
			t.Fatalf("第 %d 项标签 = %q，期望 %q", i, payload.URLs[i].Label, label)
		}
	}
	custom := payload.URLs[2]
	if custom.URL != "custom.example/x" || custom.Tested || custom.Available {
		t.Fatalf("自定义项应为未测: %+v", custom)
	}
}

// TestSelectorPrepareAutoSelect 覆盖内置源优先与回退规则。
func TestSelectorPrepareAutoSelect(t *testing.T) {
	cases := []struct {
		name string
		// available 按 host 指定是否可用；缺省 host 视为不可用（返回 500）。
		available map[string]bool
		want      string
	}{
		{name: "内置可用优先", available: map[string]bool{"speed.okl.abrdns.com": true, "speed.cloudflare.com": true}, want: OKLURL},
		{name: "内置不可用回退 CF", available: map[string]bool{"speed.cloudflare.com": true}, want: DefaultURL},
		{name: "全部不可用回退 CF", available: map[string]bool{}, want: DefaultURL},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ft := &fakeTransport{respond: func(req *http.Request) (int, string) {
				if tc.available[req.URL.Hostname()] {
					return http.StatusOK, "x"
				}
				return http.StatusInternalServerError, "x"
			}}
			s := newFakeSelector(ft)
			if got := s.Prepare(context.Background(), nil); got != tc.want {
				t.Fatalf("Prepare = %q，期望 %q", got, tc.want)
			}
			if got := s.Selected(); got != tc.want {
				t.Fatalf("Selected = %q，期望 %q", got, tc.want)
			}
		})
	}
}

// TestSelectorUnknownTreatedUsable 验证未测项在自动选源中视为可用且内置优先。
func TestSelectorUnknownTreatedUsable(t *testing.T) {
	// CF 已测可用但内置仍未测（未知）→ 未测视为可用，仍优先选内置源。
	s := NewSelector(nil)
	s.status[DefaultURL] = true
	if got := s.selectAuto(); got != OKLURL {
		t.Fatalf("selectAuto = %q，期望未测的内置源优先 %q", got, OKLURL)
	}
	if !s.availableOrUnknown(OKLURL) {
		t.Fatal("未测项应视为可用")
	}
	// 内置已测不可用而 CF 可用 → 回退 CF。
	s.status[OKLURL] = false
	if got := s.selectAuto(); got != DefaultURL {
		t.Fatalf("selectAuto = %q，期望回退可用 CF %q", got, DefaultURL)
	}
}

// TestSelectorResolve 验证非 auto 原样、auto 取选定值、nil 回退内置源。
func TestSelectorResolve(t *testing.T) {
	s := NewSelector(nil)
	if got := s.Resolve("  custom.example/x  ", nil); got != "custom.example/x" {
		t.Fatalf("显式地址应去空白原样返回，实际 %q", got)
	}
	if got := s.Resolve("auto", nil); got != OKLURL {
		t.Fatalf("未 Prepare 的 auto 应回退内置源，实际 %q", got)
	}
	s.selected = DefaultURL
	if got := s.Resolve("", nil); got != DefaultURL {
		t.Fatalf("空值应取当前选定值，实际 %q", got)
	}
	var nilSel *Selector
	if got := nilSel.Resolve("auto", nil); got != OKLURL {
		t.Fatalf("nil Selector 应回退内置源，实际 %q", got)
	}
}

// TestProbeTarget 验证 bytes 参数改写边界。
func TestProbeTarget(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{raw: "host/__down?bytes=99999999", want: "host/__down?bytes=1024"},
		{raw: "host/__down?bytes=0&x=1", want: "host/__down?bytes=1024&x=1"},
		{raw: "host/no-bytes", want: "host/no-bytes"},
		{raw: "host/a?bytes=", want: "host/a?bytes="},
	}
	for _, tc := range cases {
		if got := probeTarget(tc.raw); got != tc.want {
			t.Fatalf("probeTarget(%q) = %q，期望 %q", tc.raw, got, tc.want)
		}
	}
}

// TestSelectorConcurrent 在 -race 下并发调用 Ensure/Status/Resolve 验证无数据竞争。
func TestSelectorConcurrent(t *testing.T) {
	ft := &fakeTransport{respond: okAll}
	s := newFakeSelector(ft)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.Ensure(context.Background(), []string{"custom.example/x"})
			_ = s.Status([]string{"custom.example/x"})
			_ = s.Resolve("auto", nil)
			_ = s.Selected()
		}()
	}
	wg.Wait()
	if got := ft.requestCount(); got != 2 {
		t.Fatalf("并发 Ensure 下内置两源应各探测一次，实际 %d", got)
	}
}

// TestSelectorEnsureCanceledKeepsUntested 验证探测取消不写结果、不置 ready。
//
// 取消/超时表示探测未完成，必须保留未测状态，避免短命连接把共享 Selector 永久
// 标成“不可用”而不再重探。
func TestSelectorEnsureCanceledKeepsUntested(t *testing.T) {
	ft := &fakeTransport{respond: okAll}
	s := newFakeSelector(ft)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	s.Ensure(ctx, nil)

	payload := s.Status(nil)
	if payload.Ready {
		t.Fatal("取消后不置 ready")
	}
	for _, entry := range payload.URLs {
		if entry.Tested {
			t.Fatalf("取消后应保持未测: %+v", entry)
		}
	}
	// 探测协程仍会发起请求，但因 ctx 取消而失败。
	if got := ft.requestCount(); got != 2 {
		t.Fatalf("取消的首轮探测请求数 = %d，期望 2", got)
	}
}

// TestSelectorEnsureCanceledRetries 验证取消后仍可重探并正常落盘。
func TestSelectorEnsureCanceledRetries(t *testing.T) {
	ft := &fakeTransport{respond: okAll}
	s := newFakeSelector(ft)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.Ensure(ctx, nil)
	// 二次调用（未取消）应重新探测未测项并写入结果。
	s.Ensure(context.Background(), nil)

	payload := s.Status(nil)
	if !payload.Ready {
		t.Fatal("重探成功后 Ready 应为 true")
	}
	for _, entry := range payload.URLs {
		if !entry.Tested || !entry.Available {
			t.Fatalf("重探成功后应为已测可用: %+v", entry)
		}
	}
	if got := ft.requestCount(); got != 4 {
		t.Fatalf("取消+重探请求数 = %d，期望 4（两轮各 2）", got)
	}
}
