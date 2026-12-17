package proxycfg

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// TestManagerSetGet 覆盖设置/读取的归一化、清除与失败不改状态。
func TestManagerSetGet(t *testing.T) {
	m := &Manager{}
	if got := m.Get(); got != "" {
		t.Fatalf("初始值 = %q，期望空", got)
	}

	cases := []struct {
		name string
		raw  string
		want string
	}{
		{name: "http 保留 userinfo", raw: "http://user:pass@127.0.0.1:8080", want: "http://user:pass@127.0.0.1:8080"},
		{name: "socks5h 归一为 socks5", raw: "socks5h://127.0.0.1:1080", want: "socks5://127.0.0.1:1080"},
		{name: "scheme 转小写", raw: "SOCKS5://127.0.0.1:1080", want: "socks5://127.0.0.1:1080"},
		{name: "去除首尾空白", raw: "  https://127.0.0.1:443  ", want: "https://127.0.0.1:443"},
		{name: "空串清除", raw: "", want: ""},
		{name: "空白清除", raw: "   ", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := m.Set(tc.raw); err != nil {
				t.Fatalf("Set(%q) 返回错误: %v", tc.raw, err)
			}
			if got := m.Get(); got != tc.want {
				t.Fatalf("Get() = %q，期望 %q", got, tc.want)
			}
		})
	}

	// 先设置一个合法值，再注入非法值，断言状态不变。
	if err := m.Set("http://127.0.0.1:8080"); err != nil {
		t.Fatalf("设置合法值失败: %v", err)
	}
	if err := m.Set("ftp://127.0.0.1:21"); err == nil {
		t.Fatal("非法 scheme 应返回错误")
	}
	if got := m.Get(); got != "http://127.0.0.1:8080" {
		t.Fatalf("非法 Set 改变了当前值: %q", got)
	}

	// nil 管理器安全语义。
	var nilMgr *Manager
	if got := nilMgr.Get(); got != "" {
		t.Fatalf("nil Manager.Get() = %q，期望空", got)
	}
	if err := nilMgr.Set("http://127.0.0.1:8080"); err == nil {
		t.Fatal("nil Manager.Set 应返回错误")
	}
}

// TestResolveInitial 覆盖 config 优先、非法回退 env 且脱敏、均无则空。
func TestResolveInitial(t *testing.T) {
	t.Run("config 优先于 env", func(t *testing.T) {
		envCalled := false
		env := func() *url.URL {
			envCalled = true
			return mustParse(t, "http://env.example:8080")
		}
		m := ResolveInitial("socks5h://user:pass@127.0.0.1:1080", env, nil)
		if got, want := m.Get(), "socks5://user:pass@127.0.0.1:1080"; got != want {
			t.Fatalf("初始值 = %q，期望 %q", got, want)
		}
		if envCalled {
			t.Fatal("config 合法时不应调用 env")
		}
	})

	t.Run("config 非法且无 env 回退为空", func(t *testing.T) {
		var logged bool
		logf := func(string, ...any) { logged = true }
		m := ResolveInitial("not-a-url", nil, logf)
		if got := m.Get(); got != "" {
			t.Fatalf("初始值 = %q，期望空", got)
		}
		if !logged {
			t.Fatal("config 非法应记录日志")
		}
	})

	t.Run("config 空使用 env 并归一", func(t *testing.T) {
		env := func() *url.URL { return mustParse(t, "socks5h://u:p@127.0.0.1:1080") }
		m := ResolveInitial("   ", env, nil)
		if got, want := m.Get(), "socks5://u:p@127.0.0.1:1080"; got != want {
			t.Fatalf("初始值 = %q，期望 %q", got, want)
		}
	})

	t.Run("config 空 env 返回 nil", func(t *testing.T) {
		m := ResolveInitial("", func() *url.URL { return nil }, nil)
		if got := m.Get(); got != "" {
			t.Fatalf("初始值 = %q，期望空", got)
		}
	})

	t.Run("config 空 env 返回空 URL", func(t *testing.T) {
		m := ResolveInitial("", func() *url.URL { return &url.URL{} }, nil)
		if got := m.Get(); got != "" {
			t.Fatalf("初始值 = %q，期望空", got)
		}
	})

	t.Run("config 空 env nil 返回空", func(t *testing.T) {
		m := ResolveInitial("", nil, nil)
		if got := m.Get(); got != "" {
			t.Fatalf("初始值 = %q，期望空", got)
		}
	})

	t.Run("config 非法 env nil 且 logf nil 不 panic", func(t *testing.T) {
		m := ResolveInitial("bad", nil, nil)
		if got := m.Get(); got != "" {
			t.Fatalf("初始值 = %q，期望空", got)
		}
	})
}

// TestResolveInitialInvalidEnvLogs 验证 env 代理解析失败时记录脱敏日志并返回空。
func TestResolveInitialInvalidEnvLogs(t *testing.T) {
	const secret = "env-hunter2-secret"
	env := func() *url.URL {
		// 无端口：ParseProxyURL 返回固定脱敏错误。
		return mustParse(t, "http://user:"+secret+"@proxy.example.com")
	}
	var logs []string
	logf := func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	m := ResolveInitial("", env, logf)
	if got := m.Get(); got != "" {
		t.Fatalf("初始值 = %q，期望空", got)
	}
	if len(logs) == 0 {
		t.Fatal("env 非法应记录日志")
	}
	for _, line := range logs {
		if strings.Contains(line, secret) || strings.Contains(line, "proxy.example.com") {
			t.Fatalf("日志泄露 env 敏感内容: %q", line)
		}
	}
	// logf 为 nil 时同样安全静默并返回空。
	if got := ResolveInitial("", env, nil).Get(); got != "" {
		t.Fatalf("nil logf 下初始值 = %q，期望空", got)
	}
}

// TestResolveInitialInvalidConfigFallback 验证 config 非法时回退 env，且日志脱敏。
func TestResolveInitialInvalidConfigFallback(t *testing.T) {
	const secret = "hunter2-secret"
	cases := []struct {
		name string
		raw  string
	}{
		{"非法转义且带 @", "socks5://user:" + secret + "@127.0.0.1:1080/%zz"},
		// 无 @：url.Parse 曾把口令片段当非法端口回显，固定文案必须遮挡。
		{"无 @ 口令成非法端口", "socks5://user:" + secret},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logs []string
			logf := func(format string, args ...any) {
				logs = append(logs, fmt.Sprintf(format, args...))
			}
			env := func() *url.URL { return mustParse(t, "socks5h://127.0.0.1:1080") }
			m := ResolveInitial(tc.raw, env, logf)
			if got, want := m.Get(), "socks5://127.0.0.1:1080"; got != want {
				t.Fatalf("回退值 = %q，期望 %q", got, want)
			}
			if len(logs) == 0 {
				t.Fatal("config 非法应记录日志")
			}
			for _, line := range logs {
				if strings.Contains(line, secret) || strings.Contains(line, tc.raw) {
					t.Fatalf("日志泄露原始 config/userinfo: %q", line)
				}
			}
		})
	}
}

// TestManagerConcurrentGetSet 在 -race 下验证 Get/Set 并发安全。
func TestManagerConcurrentGetSet(t *testing.T) {
	m := ResolveInitial("http://127.0.0.1:8080", nil, nil)
	const workers = 8
	const rounds = 100
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < rounds; j++ {
				if i%2 == 0 {
					_ = m.Set("socks5://127.0.0.1:1080")
				} else {
					_ = m.Get()
				}
			}
		}(i)
	}
	wg.Wait()
	// 所有 Set 使用同一值，最终稳定为该值（主要验证 -race 无竞态）。
	if got := m.Get(); got != "socks5://127.0.0.1:1080" {
		t.Fatalf("并发结束后值 = %q，期望稳定为所有 Set 使用的同一值", got)
	}
}

// mustParse 解析测试用 URL，失败即终止测试。
func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("解析测试 URL %q 失败: %v", raw, err)
	}
	return u
}
