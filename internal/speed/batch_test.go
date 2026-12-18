package speed

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// makeItems 构造 n 个顺序目标，IP 为序号字符串。
func makeItems(n int) []Item {
	items := make([]Item, n)
	for i := range items {
		items[i] = Item{IP: string(rune('1' + i)), Port: 443}
	}
	return items
}

// TestRunBatchLimitStrict 验证合格数达上限即停止派发，前两项合格时恰好派发 2 项。
func TestRunBatchLimitStrict(t *testing.T) {
	items := makeItems(5)
	qualifiedIP := map[string]bool{"1": true, "2": true}
	fake := func(_ context.Context, opts Options) (Measurement, error) {
		if qualifiedIP[opts.IP] {
			return Measurement{MBps: 5, Text: "5.00MB/s"}, nil
		}
		return Measurement{MBps: 0.05, Text: "0.05MB/s"}, nil
	}
	var progressDone, progressQualified, resultCount int
	res, err := RunBatch(context.Background(), BatchOptions{
		Items: items, URL: "x", Limit: 2, Threads: 1, MinMB: 1, measure: fake,
		OnProgress: func(done, qualified int) {
			progressDone, progressQualified = done, qualified
		},
		OnResult: func(Measurement) { resultCount++ },
	})
	if err != nil {
		t.Fatalf("RunBatch 失败: %v", err)
	}
	if res.Qualified != 2 || res.RateLimited {
		t.Fatalf("Qualified=%d RateLimited=%v, want 2/false", res.Qualified, res.RateLimited)
	}
	if len(res.Measurements) != len(items) {
		t.Fatalf("Measurements 长度 = %d, want %d", len(res.Measurements), len(items))
	}
	if !res.Measurements[0].Tested || !res.Measurements[0].Qualified ||
		!res.Measurements[1].Tested || !res.Measurements[1].Qualified {
		t.Fatalf("前两项应已测且合格: %+v", res.Measurements[:2])
	}
	if res.Measurements[2].Tested {
		t.Fatalf("达到上限后不应继续测速: %+v", res.Measurements[2])
	}
	if progressDone != 2 || progressQualified != 2 {
		t.Fatalf("进度终值 = (%d,%d), want (2,2)", progressDone, progressQualified)
	}
	if resultCount != 2 {
		t.Fatalf("OnResult 次数 = %d, want 2", resultCount)
	}
}

// TestRunBatchRateLimited 验证连续限速达到阈值后停止并置 RateLimited、error 为 nil。
func TestRunBatchRateLimited(t *testing.T) {
	items := makeItems(6)
	fake := func(context.Context, Options) (Measurement, error) {
		return Measurement{Failure: &Failure{Reason: ReasonRateLimited, StatusCode: 429}}, nil
	}
	res, err := RunBatch(context.Background(), BatchOptions{
		Items: items, URL: "x", Limit: 100, Threads: 1, MinMB: 1,
		MaxConsecutiveRateLimited: 3, measure: fake,
	})
	if err != nil {
		t.Fatalf("限速停止应返回 nil error，实际 %v", err)
	}
	if !res.RateLimited {
		t.Fatal("RateLimited 应为 true")
	}
	if res.Qualified != 0 {
		t.Fatalf("Qualified = %d, want 0", res.Qualified)
	}
	tested := 0
	for _, m := range res.Measurements {
		if m.Tested {
			tested++
		}
	}
	if tested != 3 {
		t.Fatalf("已测数 = %d, want 3（阈值触发即停）", tested)
	}
}

// TestRunBatchCancel 验证父 ctx 取消返回已完成结果与 ctx.Err()，且取消后不再新增测速。
func TestRunBatchCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	items := makeItems(4)
	var calls int32
	fake := func(context.Context, Options) (Measurement, error) {
		if atomic.AddInt32(&calls, 1) == 2 {
			cancel()
		}
		return Measurement{MBps: 0.05, Text: "0.05MB/s"}, nil
	}
	res, err := RunBatch(ctx, BatchOptions{
		Items: items, URL: "x", Limit: 10, Threads: 1, MinMB: 1, measure: fake,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
	if len(res.Measurements) != len(items) {
		t.Fatalf("取消后仍应返回对齐长度的结果，实际 %d", len(res.Measurements))
	}
	// Threads=1：第 2 次调用内取消后，acquire 立即看到 ctx 取消，不再调用 measure。
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf("取消后 measure 调用次数 = %d, want 2（不再新增）", got)
	}
	tested := 0
	for _, m := range res.Measurements {
		if m.Tested {
			tested++
		}
	}
	if tested != 2 {
		t.Fatalf("已测数 = %d, want 2（≤ 调用次数）", tested)
	}
}

// TestRunBatchAutoURL 验证 RunBatch 入口把 auto/空 URL 解析为内置源 OKLURL 后下传。
func TestRunBatchAutoURL(t *testing.T) {
	for _, raw := range []string{"", "auto", "自动选择"} {
		t.Run("raw="+raw, func(t *testing.T) {
			items := makeItems(2)
			seen := make([]string, len(items))
			var mu sync.Mutex
			fake := func(_ context.Context, opts Options) (Measurement, error) {
				mu.Lock()
				seen[0] = opts.URL
				mu.Unlock()
				return Measurement{MBps: 9, Text: "9.00MB/s"}, nil
			}
			res, err := RunBatch(context.Background(), BatchOptions{
				Items: items, URL: raw, Limit: 10, Threads: 1, MinMB: 1, measure: fake,
			})
			if err != nil {
				t.Fatalf("RunBatch 失败: %v", err)
			}
			if res.Qualified != len(items) {
				t.Fatalf("Qualified = %d, want %d", res.Qualified, len(items))
			}
			mu.Lock()
			got := seen[0]
			mu.Unlock()
			if got != OKLURL {
				t.Fatalf("下传 URL = %q, want %q", got, OKLURL)
			}
		})
	}
}

// TestRunBatchItemTLSOverride 验证逐目标 TLS 覆盖优先于 BatchOptions.EnableTLS。
func TestRunBatchItemTLSOverride(t *testing.T) {
	yes, no := true, false
	items := []Item{
		{IP: "1", Port: 443, TLS: &yes},
		{IP: "2", Port: 80, TLS: &no},
		{IP: "3", Port: 443},
	}
	got := make([]bool, len(items))
	var mu sync.Mutex
	fake := func(_ context.Context, opts Options) (Measurement, error) {
		mu.Lock()
		for i, item := range items {
			if item.IP == opts.IP {
				got[i] = opts.EnableTLS
			}
		}
		mu.Unlock()
		return Measurement{MBps: 9, Text: "9.00MB/s"}, nil
	}
	if _, err := RunBatch(context.Background(), BatchOptions{
		Items: items, URL: "x", Limit: 10, Threads: 1, MinMB: 1, EnableTLS: true, measure: fake,
	}); err != nil {
		t.Fatalf("RunBatch 失败: %v", err)
	}
	want := []bool{true, false, true}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("目标 %d EnableTLS = %t，期望 %t", i, got[i], want[i])
		}
	}
}

// TestRunBatchThreadsConcurrent 在多 worker 下验证单写/统计/回调（-race 下运行）。
func TestRunBatchThreadsConcurrent(t *testing.T) {
	const total = 20
	items := makeItems(total)
	var progressDone, progressQualified, resultCount int
	fake := func(_ context.Context, opts Options) (Measurement, error) {
		if opts.IP < "5" {
			return Measurement{MBps: 9, Text: "9.00MB/s"}, nil
		}
		return Measurement{MBps: 0.01, Text: "0.01MB/s"}, nil
	}
	res, err := RunBatch(context.Background(), BatchOptions{
		Items: items, URL: "x", Limit: 100, Threads: 4, MinMB: 1, measure: fake,
		OnProgress: func(done, qualified int) {
			progressDone, progressQualified = done, qualified
		},
		OnResult: func(Measurement) { resultCount++ },
	})
	if err != nil {
		t.Fatalf("RunBatch 失败: %v", err)
	}
	if res.Qualified != 4 {
		t.Fatalf("Qualified = %d, want 4", res.Qualified)
	}
	tested := 0
	for _, m := range res.Measurements {
		if m.Tested {
			tested++
		}
	}
	if tested != total {
		t.Fatalf("已测数 = %d, want %d", tested, total)
	}
	if progressDone != total || progressQualified != 4 {
		t.Fatalf("进度终值 = (%d,%d), want (%d,4)", progressDone, progressQualified, total)
	}
	if resultCount != total {
		t.Fatalf("OnResult 次数 = %d, want %d", resultCount, total)
	}
}

// TestRunBatchPanicNotMasked 验证任务 panic 经 pool 恢复后作为 error 返回而非吞成 nil。
func TestRunBatchPanicNotMasked(t *testing.T) {
	items := makeItems(3)
	fake := func(_ context.Context, opts Options) (Measurement, error) {
		if opts.IP == "2" {
			panic("boom")
		}
		return Measurement{MBps: 0.01, Text: "0.01MB/s"}, nil
	}
	_, err := RunBatch(context.Background(), BatchOptions{
		Items: items, URL: "x", Limit: 10, Threads: 1, MinMB: 1, measure: fake,
	})
	if err == nil {
		t.Fatal("任务 panic 应返回 error，实际 nil")
	}
}

// TestRunBatchEmptyAndLimit 验证空 Items 与 Limit<=0 均不执行测速。
func TestRunBatchEmptyAndLimit(t *testing.T) {
	empty, err := RunBatch(context.Background(), BatchOptions{URL: "x", Limit: 5})
	if err != nil || len(empty.Measurements) != 0 || empty.Qualified != 0 {
		t.Fatalf("空 Items 结果异常: res=%+v err=%v", empty, err)
	}

	var calls int32
	fake := func(context.Context, Options) (Measurement, error) {
		atomic.AddInt32(&calls, 1)
		return Measurement{MBps: 9}, nil
	}
	items := makeItems(3)
	res, err := RunBatch(context.Background(), BatchOptions{
		Items: items, URL: "x", Limit: 0, Threads: 1, measure: fake,
	})
	if err != nil {
		t.Fatalf("Limit=0 应返回 nil error，实际 %v", err)
	}
	if atomic.LoadInt32(&calls) != 0 {
		t.Fatalf("Limit=0 不应执行测速，实际调用 %d 次", calls)
	}
	if len(res.Measurements) != len(items) {
		t.Fatalf("Measurements 长度 = %d, want %d", len(res.Measurements), len(items))
	}
	for _, m := range res.Measurements {
		if m.Tested {
			t.Fatalf("Limit=0 不应有已测项: %+v", m)
		}
	}
}

// TestRunBatchMinMBDefault 验证 MinMB<=0 使用默认 0.1 阈值。
func TestRunBatchMinMBDefault(t *testing.T) {
	items := makeItems(2)
	fake := func(_ context.Context, opts Options) (Measurement, error) {
		if opts.IP == "1" {
			return Measurement{MBps: 0.05, Text: "0.05MB/s"}, nil
		}
		return Measurement{MBps: 0.2, Text: "0.20MB/s"}, nil
	}
	res, err := RunBatch(context.Background(), BatchOptions{
		Items: items, URL: "x", Limit: 10, Threads: 1, MinMB: 0, measure: fake,
	})
	if err != nil {
		t.Fatalf("RunBatch 失败: %v", err)
	}
	if res.Qualified != 1 {
		t.Fatalf("Qualified = %d, want 1", res.Qualified)
	}
	if res.Measurements[0].Qualified || !res.Measurements[1].Qualified {
		t.Fatalf("默认阈值判定异常: %+v", res.Measurements)
	}
}

// TestRunBatchPauseCancel 验证单线程 Pause 期间 ctx 取消能及时返回（不挂起）。
func TestRunBatchPauseCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	items := makeItems(2)
	fake := func(context.Context, Options) (Measurement, error) {
		return Measurement{MBps: 0.05, Text: "0.05MB/s"}, nil
	}
	var once sync.Once
	opts := BatchOptions{
		Items: items, URL: "x", Limit: 10, Threads: 1, MinMB: 1,
		Pause: 10 * time.Second, measure: fake,
		OnProgress: func(int, int) { once.Do(cancel) },
	}
	done := make(chan error, 1)
	go func() {
		_, err := RunBatch(ctx, opts)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("错误 = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Pause 期间取消后未及时返回")
	}
}

// TestFinalizeMeasurement 覆盖 measure 返回错误时的归一化分支。
func TestFinalizeMeasurement(t *testing.T) {
	// 非取消错误：补齐 connect_failed，且 Tested=false。
	m := Measurement{}
	finalizeMeasurement(&m, errors.New("boom"), context.Background(), 1)
	if m.Tested || m.Qualified || m.Failure == nil || m.Failure.Reason != ReasonConnect || m.Text != "测速失败" {
		t.Fatalf("非取消错误归一化异常: %+v", m)
	}
	// ctx 已取消：覆盖为 canceled，且 Text 为空（未测试）。
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	mc := Measurement{}
	finalizeMeasurement(&mc, errors.New("x"), ctx, 1)
	if mc.Failure == nil || mc.Failure.Reason != ReasonCanceled || mc.Text != "" || mc.Tested {
		t.Fatalf("取消归一化异常: %+v", mc)
	}
	if got := SpeedStatus(mc.Text, 1); got != speedStatusUntested {
		t.Fatalf("取消项 SpeedStatus = %q, want untested", got)
	}
	// 已有 Failure：保留原分类，仅刷新文本。
	md := Measurement{Failure: &Failure{Reason: ReasonDownload, Detail: "x"}}
	finalizeMeasurement(&md, errors.New("x"), context.Background(), 1)
	if md.Failure.Reason != ReasonDownload || md.Text == "" {
		t.Fatalf("已有 Failure 被覆盖或文本缺失: %+v", md)
	}
	// 成功且已有 Failure 为 nil、Text 为空：按 MBps 补全文本。
	ms := Measurement{MBps: 1.5}
	finalizeMeasurement(&ms, nil, context.Background(), 1)
	if !ms.Tested || !ms.Qualified || ms.Text != "1.50MB/s" {
		t.Fatalf("成功归一化异常: %+v", ms)
	}
}

// TestSpeedStatus 验证 legacy 兼容的测速状态判定。
func TestSpeedStatus(t *testing.T) {
	tests := []struct {
		name  string
		text  string
		minMB float64
		want  string
	}{
		{name: "空", text: "", minMB: 1, want: speedStatusUntested},
		{name: "横杠", text: "-", minMB: 1, want: speedStatusUntested},
		{name: "未测速", text: "未测速", minMB: 1, want: speedStatusUntested},
		{name: "达标", text: "5.00MB/s", minMB: 1, want: speedStatusQualified},
		{name: "带空白达标", text: " 2.00MB/s ", minMB: 1, want: speedStatusQualified},
		{name: "未达标", text: "0.50MB/s", minMB: 1, want: speedStatusUnqualified},
		{name: "非数值", text: "abcMB/s", minMB: 1, want: speedStatusUnqualified},
		{name: "无单位", text: "5", minMB: 1, want: speedStatusUnqualified},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := SpeedStatus(tt.text, tt.minMB); got != tt.want {
				t.Fatalf("SpeedStatus(%q) = %q, want %q", tt.text, got, tt.want)
			}
		})
	}
}
