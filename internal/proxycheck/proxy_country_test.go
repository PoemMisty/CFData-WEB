package proxycheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// roundTripFunc 把函数适配为 http.RoundTripper，便于在不联网的前提下伪造响应。
type roundTripFunc func(*http.Request) (*http.Response, error)

// RoundTrip 调用被包装的函数。
func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// clientWith 返回使用给定 RoundTripper 的客户端。
func clientWith(rt http.RoundTripper) *http.Client { return &http.Client{Transport: rt} }

// response 构造一个状态码与正文固定的响应。
func response(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
	}
}

// TestShouldWarnProxyCountry 覆盖空值与白名单/非白名单标签。
func TestShouldWarnProxyCountry(t *testing.T) {
	cases := []struct {
		country string
		want    bool
	}{
		{"", true},
		{"  ", true},
		{"cn", false},
		{" CN ", false},
		{"XX", false},
		{"t1", false},
		{"HK", true},
		{"US", true},
	}
	for _, tc := range cases {
		if got := ShouldWarnProxyCountry(tc.country); got != tc.want {
			t.Fatalf("ShouldWarnProxyCountry(%q) = %t，期望 %t", tc.country, got, tc.want)
		}
	}
}

// TestDetectCountrySuccess 验证成功解析 loc、URL 与 User-Agent。
func TestDetectCountrySuccess(t *testing.T) {
	var gotUA string
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != TraceURL {
			t.Fatalf("请求 URL = %q，期望 %q", req.URL.String(), TraceURL)
		}
		gotUA = req.Header.Get("User-Agent")
		return response(http.StatusOK, "fl=abc\nh=www.cloudflare.com\nloc=hk\nts=1\n"), nil
	})
	det := DetectCountry(context.Background(), clientWith(rt), UserAgent("v2.0.0"))
	if !det.OK || det.Country != "HK" {
		t.Fatalf("检测结果 = %+v，期望 HK/ok", det)
	}
	if det.Err != nil {
		t.Fatalf("成功时 Err 应为 nil，实际 %v", det.Err)
	}
	if gotUA != "CFData-WEB/v2.0.0" {
		t.Fatalf("User-Agent = %q", gotUA)
	}
}

// TestDetectCountryMissingLoc 验证缺少 loc 时三次尝试后失败。
func TestDetectCountryMissingLoc(t *testing.T) {
	var attempts int32
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		atomic.AddInt32(&attempts, 1)
		return response(http.StatusOK, "h=www.cloudflare.com\n"), nil
	})
	det := DetectCountry(context.Background(), clientWith(rt), UserAgent("dev"))
	if det.OK {
		t.Fatal("缺少 loc 不应成功")
	}
	if det.Err == nil {
		t.Fatal("失败应返回脱敏错误")
	}
	if got := atomic.LoadInt32(&attempts); got != MaxAttempts {
		t.Fatalf("尝试次数 = %d，期望 %d", got, MaxAttempts)
	}
}

// TestDetectCountryNon2xx 验证非 2xx 计为失败并重试。
func TestDetectCountryNon2xx(t *testing.T) {
	var attempts int32
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		atomic.AddInt32(&attempts, 1)
		return response(http.StatusInternalServerError, "boom"), nil
	})
	det := DetectCountry(context.Background(), clientWith(rt), UserAgent("dev"))
	if det.OK || det.Err == nil {
		t.Fatalf("非 2xx 应失败，实际 %+v", det)
	}
	if got := atomic.LoadInt32(&attempts); got != MaxAttempts {
		t.Fatalf("尝试次数 = %d，期望 %d", got, MaxAttempts)
	}
}

// TestDetectCountryRetryThenSuccess 验证前两次失败、第三次成功即返回。
func TestDetectCountryRetryThenSuccess(t *testing.T) {
	var attempts int32
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		n := atomic.AddInt32(&attempts, 1)
		if n < 3 {
			return nil, errors.New("temporary failure")
		}
		return response(http.StatusOK, "loc=US\n"), nil
	})
	det := DetectCountry(context.Background(), clientWith(rt), UserAgent("dev"))
	if !det.OK || det.Country != "US" {
		t.Fatalf("重试后应成功，实际 %+v", det)
	}
	if got := atomic.LoadInt32(&attempts); got != 3 {
		t.Fatalf("尝试次数 = %d，期望 3", got)
	}
}

// TestDetectCountryEmptyLocValue 验证 loc 为空值时不视为成功。
func TestDetectCountryEmptyLocValue(t *testing.T) {
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return response(http.StatusOK, "loc=\n"), nil
	})
	det := DetectCountry(context.Background(), clientWith(rt), UserAgent("dev"))
	if det.OK {
		t.Fatal("空 loc 不应视为成功")
	}
}

// TestDetectCountryRedactsError 验证错误文本中的 URL userinfo 被脱敏。
func TestDetectCountryRedactsError(t *testing.T) {
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New(`Get "http://user:secret@proxy.local/trace": boom`)
	})
	det := DetectCountry(context.Background(), clientWith(rt), UserAgent("dev"))
	if det.Err == nil {
		t.Fatal("应返回错误")
	}
	msg := det.Err.Error()
	if strings.Contains(msg, "user:secret") {
		t.Fatalf("错误文本泄露 userinfo: %q", msg)
	}
	if !strings.Contains(msg, "http://proxy.local") {
		t.Fatalf("脱敏后应保留 host，实际 %q", msg)
	}
}

// TestDetectCountryContextCanceledStopsRetry 验证 ctx 取消后不再重试。
func TestDetectCountryContextCanceledStopsRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var attempts int32
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		atomic.AddInt32(&attempts, 1)
		cancel()
		return nil, context.Canceled
	})
	det := DetectCountry(ctx, clientWith(rt), UserAgent("dev"))
	if det.OK {
		t.Fatal("取消后不应成功")
	}
	if got := atomic.LoadInt32(&attempts); got != 1 {
		t.Fatalf("取消后尝试次数 = %d，期望 1", got)
	}
	if !errors.Is(det.Err, context.Canceled) {
		t.Fatalf("应保留 context.Canceled 错误链，实际 %v", det.Err)
	}
}

// TestDetectCountryConcurrent 在 -race 下验证并发调用无共享可变状态问题。
func TestDetectCountryConcurrent(t *testing.T) {
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return response(http.StatusOK, "loc=CN\n"), nil
	})
	client := clientWith(rt)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			det := DetectCountry(context.Background(), client, UserAgent(fmt.Sprintf("v%d", i)))
			if !det.OK || det.Country != "CN" {
				t.Errorf("并发检测结果异常: %+v", det)
			}
		}()
	}
	wg.Wait()
}
