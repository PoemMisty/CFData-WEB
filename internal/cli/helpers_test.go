package cli

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/proxycheck"
)

// newTestApp 构造使用内存输出与静默日志的 app。
func newTestApp() (*app, *bytes.Buffer, *bytes.Buffer) {
	out := &bytes.Buffer{}
	errOut := &bytes.Buffer{}
	a := &app{
		out:        out,
		errOut:     errOut,
		in:         strings.NewReader(""),
		isTerminal: func() bool { return false },
		logf:       func(string, ...any) {},
		deps:       defaultDeps(),
	}
	// 地区/代理检测默认返回允许标签，避免单测触发真实外网；需要告警的用例自行覆盖。
	a.deps.detectProxyCountry = func(context.Context, *http.Client, string) proxycheck.Detection {
		return proxycheck.Detection{Country: "CN", OK: true}
	}
	// 管理面 HTTP 默认返回本地失败 client，确保测速地址探测等不会发起真实外网请求；
	// 需要真实行为的用例自行覆盖对应 seam。
	a.deps.newHTTPClient = noHTTPClient
	return a, out, errOut
}

// fakeConfig 返回一份默认配置，避免测试读取真实配置文件。
func fakeConfig() config.File {
	return config.Default()
}

// failingRoundTripper 让所有请求立即失败，供测试期禁用外网使用。
type failingRoundTripper struct{}

// RoundTrip 始终返回错误，不发起任何网络连接。
func (failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("测试禁用外网")
}

// noHTTPClient 返回一个所有请求立即失败的 client，满足 newHTTPClient seam 的返回值。
//
// 测试中需要覆盖测速地址可用性等行为时，可替换 newHTTPClient 为返回 httptest 服务器
// 客户端的 seam；默认值保证不触发真实外网。
func noHTTPClient(config.File, time.Duration, func(string, ...any)) *http.Client {
	return &http.Client{Transport: failingRoundTripper{}}
}
