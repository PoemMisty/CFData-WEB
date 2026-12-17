package ws

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// testWaitTimeout 是 ws 包测试同步等待的通用上限（如事件到达、任务状态迁移、
// server 钩子回调等需要“最终完成”的等待）。
//
// 取 10s 而非 2s：-race 检测、CI 共享机与高负载会让被测 goroutine、异步广播
// 队列及调度明显变慢，2s 在首轮全量 -race 下曾偶发超时。该裕量只用于事件等待，
// 不改变任何被测行为，也不以 t.Skip 掩盖问题。
//
// 注意：“必须立即返回/不得阻塞”这类响应性断言不要用本常量，应使用紧上界
// testNonBlockTimeout（2s），否则会把“慢而不死”的退化放行。
const testWaitTimeout = 10 * time.Second

// testNonBlockTimeout 是“必须立即返回/不得阻塞”检测器的紧上界。
//
// 用于断言非阻塞操作（Broadcast、读 FIFO、O_NONBLOCK 打开等）不会长时间挂起：
// 取 2s 而非 testWaitTimeout=10s，避免削弱对“慢而不死”这类退化的检出；
// 与 broadcast_queue_test.go、server_test.go 中既有的 2s 操作 deadline 保持一致。
const testNonBlockTimeout = 2 * time.Second

// recordingBroadcaster 是测试用广播捕获器：把信封列表作为等待的唯一事实源，
// 等待函数基于 envs + 单调游标，不再维护并行通道，避免通道丢弃造成等待超时。
type recordingBroadcaster struct {
	mu   sync.Mutex
	envs []Envelope
	// readIndex 是单调读取游标：指向下一条尚未交付给等待函数的 envs 记录。
	// 以 envs 为准可避免通道丢弃导致永久超时；游标保证同一类型被等待多次时
	// （如 NSB 与 reallink 各一次 task/ended）不会重复匹配到旧事件。
	readIndex int
	// notify 在每次 Broadcast 追加记录后关闭并替换，用于唤醒基于 envs 的等待者。
	notify chan struct{}
}

// newRecordingBroadcaster 创建捕获器。
//
// 参数为历史签名保留（旧实现用于通道容量），当前实现仅以 envs 记录事件，不再
// 需要容量参数；保留签名以免批量改动调用点。
func newRecordingBroadcaster(_ int) *recordingBroadcaster {
	return &recordingBroadcaster{
		notify: make(chan struct{}),
	}
}

// Broadcast 记录信封并唤醒等待者（实现 Broadcaster 接口）。
func (b *recordingBroadcaster) Broadcast(_ context.Context, env Envelope) {
	b.mu.Lock()
	b.envs = append(b.envs, env)
	// 关闭当前通知通道唤醒全部等待者，随后立即换新，避免重复关闭同一通道。
	close(b.notify)
	b.notify = make(chan struct{})
	b.mu.Unlock()
}

// count 返回已记录的信封数量。
func (b *recordingBroadcaster) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.envs)
}

// waitType 等待指定类型的下一个信封；超时即终止测试。
//
// 等待以 envs 记录为唯一事实源；同一类型多次等待时按单调游标取下一个，
// 不会重复返回旧事件。
func (b *recordingBroadcaster) waitType(t *testing.T, typ string) Envelope {
	t.Helper()
	return b.waitTypes(t, typ)[typ]
}

// waitTypes 顺序无关地等待若干类型的信封，返回按 Type 收集的结果。
//
// 等待以 envs 记录为唯一事实源：从单调游标开始扫描，未请求的类型直接跳过。
// 生产代码不保证 system/log 与 task/ended 等事件的相对顺序，调用方不应依赖
// 先后。每个类型返回“集齐全部请求类型之前（含完成事件）的最后一次出现”，并
// 按完成事件位置推进游标；这样同一类型被多次等待时（如 NSB 与 reallink 各一次
// task/ended）不会重复匹配旧事件。超时错误会列出已收到与缺失的类型，便于定位
// 偶发竞态。
func (b *recordingBroadcaster) waitTypes(t *testing.T, types ...string) map[string]Envelope {
	t.Helper()
	want := make(map[string]struct{}, len(types))
	for _, typ := range types {
		want[typ] = struct{}{}
	}
	// 空请求直接返回空 map：若不提前返回，limit 会停留在 -1，令 readIndex=0
	// 而把游标回退，破坏“单调只进不退”的游标不变量。
	if len(want) == 0 {
		return map[string]Envelope{}
	}
	deadline := time.Now().Add(testWaitTimeout)
	for {
		b.mu.Lock()
		got, limit, all := b.collectLocked(want)
		if all {
			// 游标只推进到完成事件之后，未请求/更晚的事件留给后续等待。
			b.readIndex = limit + 1
			b.mu.Unlock()
			return got
		}
		notify := b.notify
		b.mu.Unlock()

		remaining := time.Until(deadline)
		if remaining <= 0 {
			// 到期前再扫描一次：消除“事件已写入但唤醒/计时竞争略晚”导致的误报超时。
			if got, ok := b.retryCollect(want); ok {
				return got
			}
			b.reportWaitTimeout(t, want)
			return nil
		}
		timer := time.NewTimer(remaining)
		select {
		case <-notify:
			timer.Stop()
		case <-timer.C:
			// 计时器触发后同样重扫一次，仅仍缺失才判定超时。
			if got, ok := b.retryCollect(want); ok {
				return got
			}
			b.reportWaitTimeout(t, want)
			return nil
		}
	}
}

// collectLocked 在持有 b.mu 时扫描当前 envs，尝试集齐 want 中的全部类型。
//
// 集齐时返回按类型映射的信封、完成事件位置 limit 与 true；未集齐则返回
// (nil, -1, false)。调用方负责在集齐后把 readIndex 推进到 limit+1。该 helper
// 假设锁已持有，供主循环与超时前重扫复用同一套匹配逻辑，避免复制。
func (b *recordingBroadcaster) collectLocked(want map[string]struct{}) (map[string]Envelope, int, bool) {
	// firsts 记录每个类型在游标之后首次出现的位置；limit 取其中的最大值，
	// 即“集齐全部请求类型”所需的完成事件位置。
	firsts := make(map[string]int, len(want))
	limit := -1
	for typ := range want {
		idx := -1
		for i := b.readIndex; i < len(b.envs); i++ {
			if b.envs[i].Type == typ {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, -1, false
		}
		firsts[typ] = idx
		if idx > limit {
			limit = idx
		}
	}
	// 每个类型返回“集齐之前（含完成事件）的最后一次出现”，与旧语义一致：
	// 同一类型在完成事件前多次广播时取其最后一次。
	got := make(map[string]Envelope, len(want))
	for typ := range want {
		last := firsts[typ]
		for i := firsts[typ] + 1; i <= limit; i++ {
			if b.envs[i].Type == typ {
				last = i
			}
		}
		got[typ] = b.envs[last]
	}
	return got, limit, true
}

// retryCollect 在等待超时边界加锁重扫一次，集齐时推进游标并返回结果。
//
// 加锁后复用 collectLocked，保证与主循环匹配逻辑一致，且不会与 Broadcast 并发
// 追加 envs 产生数据竞争；仍缺失则返回 (nil, false)，由调用方判定超时。该重扫
// 只收紧“是否已到达”的判定，不引入忙等（仅在计时器到期或剩余时间耗尽时触发一次）。
func (b *recordingBroadcaster) retryCollect(want map[string]struct{}) (map[string]Envelope, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	got, limit, all := b.collectLocked(want)
	if !all {
		return nil, false
	}
	b.readIndex = limit + 1
	return got, true
}

// reportWaitTimeout 输出等待超时的已收到/缺失类型并终止测试（调用方无需持锁）。
//
// 锁内只收集诊断快照，随后立即 Unlock，再在锁外调用 t.Fatalf：t.Fatalf 会触发
// 测试 goroutine 退出与 cleanup，若此时仍持锁，后续 cleanup 触碰
// broadcaster 时会死锁。
func (b *recordingBroadcaster) reportWaitTimeout(t *testing.T, want map[string]struct{}) {
	t.Helper()
	b.mu.Lock()
	received := make([]string, 0, len(want))
	missing := make([]string, 0, len(want))
	for typ := range want {
		found := false
		for i := b.readIndex; i < len(b.envs); i++ {
			if b.envs[i].Type == typ {
				found = true
				break
			}
		}
		if found {
			received = append(received, typ)
		} else {
			missing = append(missing, typ)
		}
	}
	b.mu.Unlock()
	sort.Strings(received)
	sort.Strings(missing)
	t.Fatalf("等待广播超时（%s）：已收到=%v，缺失=%v", testWaitTimeout, received, missing)
}

// assertSystemLog 解析并校验 system/log 信封为固定时间/级别/作用域/消息。
func assertSystemLog(t *testing.T, env Envelope, wantTime, wantLevel, wantScope, wantMessage string) {
	t.Helper()
	if env.V != ProtocolVersion || env.Type != TypeSystemLog || env.ID != "" {
		t.Fatalf("system/log 信封异常: %+v", env)
	}
	var entry LogEntry
	if err := json.Unmarshal(env.Data, &entry); err != nil {
		t.Fatalf("解析 system/log 失败: %v", err)
	}
	if entry.Time != wantTime {
		t.Fatalf("time = %q，期望 %q", entry.Time, wantTime)
	}
	if entry.Level != wantLevel {
		t.Fatalf("level = %q，期望 %q", entry.Level, wantLevel)
	}
	if entry.Scope != wantScope {
		t.Fatalf("scope = %q，期望 %q", entry.Scope, wantScope)
	}
	if entry.Message != wantMessage {
		t.Fatalf("message = %q，期望 %q", entry.Message, wantMessage)
	}
}

// TestLogHubBuildsEnvelope 验证级别/作用域/时间格式与空 id 广播。
func TestLogHubBuildsEnvelope(t *testing.T) {
	b := newRecordingBroadcaster(4)
	fixed := time.Date(2026, 12, 11, 8, 9, 10, 123456789, time.UTC)
	hub := NewLogHub(b, func() time.Time { return fixed })

	hub.Log(LogLevelWarn, "task", "hello")

	env := b.waitType(t, TypeSystemLog)
	assertSystemLog(t, env, "2026-12-11T08:09:10.123456789Z", LogLevelWarn, "task", "hello")
	// 前端 new Date 必须可解析；RFC3339Nano 满足该约定。
	if _, err := time.Parse(time.RFC3339Nano, "2026-12-11T08:09:10.123456789Z"); err != nil {
		t.Fatalf("时间戳不可解析: %v", err)
	}
	if strings.Contains(string(env.Data), `"id"`) {
		t.Fatalf("广播不应携带 id 字段: %s", env.Data)
	}
}

// TestLogHubNormalizesLevels 验证已知级别原样、未知/空级别归一为 info。
func TestLogHubNormalizesLevels(t *testing.T) {
	cases := []struct {
		level string
		want  string
	}{
		{LogLevelDebug, LogLevelDebug},
		{LogLevelInfo, LogLevelInfo},
		{LogLevelWarn, LogLevelWarn},
		{LogLevelError, LogLevelError},
		{"verbose", LogLevelInfo},
		{"", LogLevelInfo},
	}
	for _, tc := range cases {
		t.Run(tc.level, func(t *testing.T) {
			b := newRecordingBroadcaster(1)
			hub := NewLogHub(b, func() time.Time { return time.Unix(0, 0).UTC() })
			hub.Log(tc.level, "", "m")
			var entry LogEntry
			if err := json.Unmarshal(b.waitType(t, TypeSystemLog).Data, &entry); err != nil {
				t.Fatalf("解析 system/log 失败: %v", err)
			}
			if entry.Level != tc.want {
				t.Fatalf("level = %q，期望 %q", entry.Level, tc.want)
			}
			if entry.Scope != "" {
				t.Fatalf("空 scope 应省略，实际 %q", entry.Scope)
			}
		})
	}
}

// TestLogHubNilBroadcaster 验证 nil 广播目标与 nil receiver 均安全 no-op。
func TestLogHubNilBroadcaster(t *testing.T) {
	hub := NewLogHub(nil, nil)
	hub.Log(LogLevelInfo, "task", "dropped")

	var nilHub *LogHub
	nilHub.Log(LogLevelInfo, "task", "dropped")
}

// TestLogHubNilClockUsesNow 验证 nil 时钟回退到 time.Now（时间可解析且非零）。
func TestLogHubNilClockUsesNow(t *testing.T) {
	b := newRecordingBroadcaster(1)
	hub := NewLogHub(b, nil)
	before := time.Now().Add(-time.Minute)
	hub.Log(LogLevelInfo, "", "m")

	var entry LogEntry
	if err := json.Unmarshal(b.waitType(t, TypeSystemLog).Data, &entry); err != nil {
		t.Fatalf("解析 system/log 失败: %v", err)
	}
	got, err := time.Parse(time.RFC3339Nano, entry.Time)
	if err != nil {
		t.Fatalf("默认时钟时间不可解析: %v", err)
	}
	if got.Before(before) || got.After(time.Now().Add(time.Minute)) {
		t.Fatalf("默认时钟时间异常: %v", got)
	}
}

// TestLogHubConcurrentLog 在 -race 下验证并发 Log 安全且不丢记录。
func TestLogHubConcurrentLog(t *testing.T) {
	const total = 32
	b := newRecordingBroadcaster(total)
	hub := NewLogHub(b, nil)

	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			hub.Log(LogLevelInfo, "task", "concurrent")
		}()
	}
	wg.Wait()

	if got := b.count(); got != total {
		t.Fatalf("记录数 = %d，期望 %d", got, total)
	}
	for i := 0; i < total; i++ {
		if env := b.waitType(t, TypeSystemLog); env.Type != TypeSystemLog {
			t.Fatalf("类型异常: %+v", env)
		}
	}
}

// TestRecordingBroadcasterWaitTypesEmptyKeepsCursor 验证空类型请求直接返回空 map，
// 且不会把单调游标重置为 0。
//
// 回归点：旧实现空 `want` 时 limit=-1，令 readIndex=limit+1=0，游标回退后会再次
// 匹配到已消费的旧事件，破坏“只进不退”的不变量。
func TestRecordingBroadcasterWaitTypesEmptyKeepsCursor(t *testing.T) {
	b := newRecordingBroadcaster(0)
	hub := NewLogHub(b, func() time.Time { return time.Unix(0, 0).UTC() })
	hub.Log(LogLevelInfo, "task", "first")
	hub.Log(LogLevelInfo, "task", "second")

	if env := b.waitType(t, TypeSystemLog); !strings.Contains(string(env.Data), `"message":"first"`) {
		t.Fatalf("首条 system/log 负载异常: %s", env.Data)
	}
	if got := b.waitTypes(t); len(got) != 0 {
		t.Fatalf("空请求应返回空 map，实际 %v", got)
	}
	// 空请求后游标仍应指向第二条记录；若回退为 0 会重复返回 first。
	if env := b.waitType(t, TypeSystemLog); !strings.Contains(string(env.Data), `"message":"second"`) {
		t.Fatalf("游标回退导致重复/错误事件: %s", env.Data)
	}
}

// TestRecordingBroadcasterRetryCollect 验证超时边界重扫的确定性行为。
//
// 直接构造 envs + readIndex 后调用 retryCollect，无需依赖真实并发时序：
// 缺失类型时返回 false 且游标不动（不会误判为已集齐）；集齐后返回结果并把
// 单调游标推进到完成事件之后。该用例锁住 waitTypes 计时器到期前“再扫描一次”
// 的回归点，避免已写入事件被误报超时。
//
// 覆盖边界：本用例仅锁定 retryCollect/collectLocked 的 helper 契约（缺失不推进
// 游标、集齐推进到完成点+1）；waitTypes 两个超时分支对 retryCollect 的“接线”
// 由代码审查保证，不在此以 sleep/goroutine 构造易 flaky 的时序用例。
func TestRecordingBroadcasterRetryCollect(t *testing.T) {
	b := newRecordingBroadcaster(0)
	b.envs = []Envelope{{Type: "system/log"}}
	b.readIndex = 0
	want := map[string]struct{}{"system/log": {}, "task/ended": {}}

	// 缺少 task/ended：重扫应失败且游标保持 0，避免后续重复消费旧事件。
	if _, ok := b.retryCollect(want); ok {
		t.Fatal("仅有一条事件时 retryCollect 不应集齐")
	}
	if b.readIndex != 0 {
		t.Fatalf("未集齐时游标不应推进，实际 %d", b.readIndex)
	}

	// 追加 task/ended 后重扫应集齐并推进游标到完成事件之后（2）。
	b.envs = append(b.envs, Envelope{Type: "task/ended"})
	got, ok := b.retryCollect(want)
	if !ok {
		t.Fatal("事件集齐后 retryCollect 应返回 true")
	}
	if got["system/log"].Type != "system/log" || got["task/ended"].Type != "task/ended" {
		t.Fatalf("收集结果异常: %+v", got)
	}
	if b.readIndex != 2 {
		t.Fatalf("集齐后游标应推进到 2，实际 %d", b.readIndex)
	}
}
