package ws

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
	"github.com/PoemMisty/CFData-WEB/internal/task"
)

// speedTestEnv 聚合测速处理器测试所需的实例与捕获器。
type speedTestEnv struct {
	// handlers 是被测测速处理器。
	handlers *speedHandlers
	// store 是配置存储。
	store *config.Store
	// broadcaster 捕获全部广播。
	broadcaster *recordingBroadcaster
	// logs 是系统日志总线。
	logs *LogHub
}

// newSpeedTestEnv 构造默认配置、记录型广播器与测速处理器，并替换拨号器 seam。
func newSpeedTestEnv(t *testing.T) *speedTestEnv {
	t.Helper()
	b := newRecordingBroadcaster(512)
	cleanupResultBase(t, config.Default().Output.Export.File)
	logs := NewLogHub(b, nil)
	store := config.NewStore(filepath.Join(t.TempDir(), "cfdata-config.json"), config.Default())
	ctrl := NewTaskController(nil, b, logs, nil)
	h := newSpeedHandlers(ctrl, store, logs, nil)
	h.dialerFor = func(config.File) *netx.Dialer { return netx.NewDialer(0, nil) }
	return &speedTestEnv{handlers: h, store: store, broadcaster: b, logs: logs}
}

// newSpeedTestEnvWithConfig 用自定义初始配置构造测试环境（用于 limit=0 等场景）。
func newSpeedTestEnvWithConfig(t *testing.T, cfg config.File) *speedTestEnv {
	t.Helper()
	env := newSpeedTestEnv(t)
	if err := env.store.Save(cfg); err != nil {
		t.Fatalf("保存测试配置失败: %v", err)
	}
	return env
}

// envelopesOfType 返回捕获器中指定类型的全部信封（保持广播顺序）。
func envelopesOfType(b *recordingBroadcaster, typ string) []Envelope {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Envelope, 0, len(b.envs))
	for _, env := range b.envs {
		if env.Type == typ {
			out = append(out, env)
		}
	}
	return out
}

// findProgressSnapshot 找到 speed/progress 中 SpeedCount 等于 count 的快照。
func findProgressSnapshot(t *testing.T, b *recordingBroadcaster, count int) task.Snapshot {
	t.Helper()
	for _, env := range envelopesOfType(b, TypeSpeedProgress) {
		var payload taskSnapshotPayload
		if err := json.Unmarshal(env.Data, &payload); err != nil {
			t.Fatalf("解析 progress 失败: %v", err)
		}
		if payload.Snapshot.SpeedCount == count && payload.Snapshot.Phase == "测速中" {
			return payload.Snapshot
		}
	}
	t.Fatalf("未找到 SpeedCount=%d 的进度快照", count)
	return task.Snapshot{}
}

// decodeSpeedResult 解析 speed/result 的 result 负载。
func decodeSpeedResult(t *testing.T, env Envelope) testResultDTO {
	t.Helper()
	var payload testResultPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 speed/result 失败: %v", err)
	}
	return payload.Result
}

// decodeEndedSnapshot 解析结束事件并返回最终快照。
func decodeEndedSnapshot(t *testing.T, env Envelope) task.Snapshot {
	t.Helper()
	var payload taskEndedPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析结束事件失败: %v", err)
	}
	return payload.Snapshot
}

// TestSpeedRegisterValidation 覆盖注册参数校验与重复注册错误。
func TestSpeedRegisterValidation(t *testing.T) {
	env := newSpeedTestEnv(t)
	reg := NewRegistry()
	if err := RegisterSpeedHandlers(nil, env.handlers.ctrl, env.store, env.logs, nil); err == nil {
		t.Fatal("nil registry 应报错")
	}
	if err := RegisterSpeedHandlers(reg, nil, env.store, env.logs, nil); err == nil {
		t.Fatal("nil controller 应报错")
	}
	if err := RegisterSpeedHandlers(reg, env.handlers.ctrl, nil, env.logs, nil); err == nil {
		t.Fatal("nil store 应报错")
	}
	if err := RegisterSpeedHandlers(reg, env.handlers.ctrl, env.store, env.logs, nil); err != nil {
		t.Fatalf("首次注册应成功: %v", err)
	}
	// 经 Registry 分发一次，覆盖两个注册闭包（空负载只写日志、不启动任务）。
	if err := reg.Dispatch(context.Background(), nil, Envelope{Type: TypeSpeedStart}); err != nil {
		t.Fatalf("分发 speed/start 失败: %v", err)
	}
	if err := reg.Dispatch(context.Background(), nil, Envelope{Type: TypeSpeedBatch}); err != nil {
		t.Fatalf("分发 speed/batch 失败: %v", err)
	}
	if err := RegisterSpeedHandlers(reg, env.handlers.ctrl, env.store, env.logs, nil); err == nil {
		t.Fatal("重复注册应报错")
	}
}

// TestSpeedStatsAddCounts 覆盖已测失败与未测项的计数语义。
func TestSpeedStatsAddCounts(t *testing.T) {
	stats := &speedStats{}
	stats.add(speed.Measurement{Tested: true, Failure: &speed.Failure{Reason: speed.ReasonConnect}})
	stats.add(speed.Measurement{Tested: false})
	stats.add(speed.Measurement{Tested: true, Qualified: true})
	counts := stats.counts()
	if counts.success != 1 || counts.failed != 1 || counts.qualified != 1 {
		t.Fatalf("计数异常: %+v", counts)
	}
}

// TestSpeedStartInvalidInputsOnlyLogs 覆盖坏负载/空目标/非法模式/非法 IP/非法端口。
func TestSpeedStartInvalidInputsOnlyLogs(t *testing.T) {
	cases := []struct {
		name string
		// data 是上行原始负载。
		data string
		// message 是期望的固定日志文案；空串表示只写服务端日志。
		message string
	}{
		{name: "bad-json", data: `{bad`},
		{name: "null", data: `null`, message: speedTargetMessage},
		{name: "bad-mode", data: `{"ip":"1.1.1.1","port":443,"mode":"bogus"}`, message: speedModeMessage},
		{name: "empty-ip", data: `{"ip":"  ","port":443}`, message: speedTargetMessage},
		{name: "bad-port", data: `{"ip":"1.1.1.1","port":0}`, message: speedTargetMessage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newSpeedTestEnv(t)
			logf, logCh := newLogSink(4)
			env.handlers.logf = logf
			if err := env.handlers.handleStart(Envelope{ID: "x", Data: json.RawMessage(tc.data)}); err != nil {
				t.Fatalf("handleStart 不应返回错误: %v", err)
			}
			if env.handlers.ctrl.AnyRunning() {
				t.Fatal("非法输入不应启动任务")
			}
			if tc.message == "" {
				select {
				case <-logCh:
				case <-time.After(testWaitTimeout):
					t.Fatal("未收到解析失败日志")
				}
				return
			}
			entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
			if entry.Level != LogLevelWarn || entry.Scope != "speed" || entry.Message != tc.message {
				t.Fatalf("日志异常: %+v", entry)
			}
		})
	}
}

// TestSpeedStartWSFlow 通过真实 WS 验证 official/nsb 分节选择、TLS、url 回退与事件。
func TestSpeedStartWSFlow(t *testing.T) {
	cases := []struct {
		name          string
		payload       string
		wantEnableTLS bool
		wantURL       string
		wantSection   string
	}{
		{name: "official-tls", payload: `{"ip":"1.1.1.1","port":8443,"mode":"official","tls":false}`, wantEnableTLS: true, wantURL: speed.OKLURL, wantSection: "official"},
		{name: "official-http", payload: `{"ip":"1.1.1.1","port":80,"tls":true}`, wantEnableTLS: false, wantURL: speed.OKLURL, wantSection: "official"},
		{name: "nsb", payload: `{"ip":"2.2.2.2","port":80,"mode":"nsb","url":"http://example.test/x"}`, wantEnableTLS: config.Default().NSB.TLS, wantURL: "http://example.test/x", wantSection: "nsb"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newSpeedTestEnv(t)
			optsCh := make(chan speed.Options, 1)
			env.handlers.measure = func(_ context.Context, opts speed.Options) (speed.Measurement, error) {
				optsCh <- opts
				return speed.Measurement{IP: opts.IP, Port: opts.Port, Tested: true, MBps: 5, Text: "5.00MB/s"}, nil
			}
			reg := NewRegistry()
			if err := env.handlers.register(reg); err != nil {
				t.Fatalf("注册测速处理器失败: %v", err)
			}
			ts, server := startServer(t, Options{Registry: reg})
			env.handlers.ctrl.broadcaster = server
			conn := dialWS(t, ts)

			writeRaw(t, conn, `{"v":2,"type":"speed/start","data":`+tc.payload+`}`)
			envs := readEnvelopesUntil(t, conn, TypeTaskSnapshot, TypeSpeedProgress, TypeSpeedResult, TypeSpeedComplete, TypeTaskEnded)

			var opts speed.Options
			select {
			case opts = <-optsCh:
			case <-time.After(testWaitTimeout):
				t.Fatal("未调用 measure")
			}
			if opts.URL != tc.wantURL {
				t.Fatalf("url = %q，期望 %q", opts.URL, tc.wantURL)
			}
			if opts.EnableTLS != tc.wantEnableTLS {
				t.Fatalf("EnableTLS = %t，期望 %t", opts.EnableTLS, tc.wantEnableTLS)
			}
			if tc.wantSection == "official" {
				if opts.Window != officialSpeedWindow || opts.Timeout != officialSpeedTimeout || opts.MaxBytes != -1 {
					t.Fatalf("official 测速参数异常: %+v", opts)
				}
			} else if opts.Window != 0 || opts.Timeout != 0 || opts.MaxBytes != 0 {
				t.Fatalf("nsb 应走默认参数，实际: %+v", opts)
			}
			result := decodeSpeedResult(t, envs[TypeSpeedResult])
			if result.IP != opts.IP || result.Port != opts.Port || result.Speed != "5.00MB/s" ||
				result.DC != "" || result.MinLatency != "" || result.LossRate != 0 {
				t.Fatalf("speed/result DTO 异常: %+v", result)
			}
			snapshot := decodeEndedSnapshot(t, envs[TypeSpeedComplete])
			if snapshot.Phase != "测速完成" || snapshot.SpeedTotal != 1 || snapshot.SpeedCount != 1 || snapshot.SpeedSuccess != 1 {
				t.Fatalf("完成快照异常: %+v", snapshot)
			}
			if snapshot.Mode != "speed" {
				t.Fatalf("快照 mode = %q，期望 speed", snapshot.Mode)
			}
			if got := snapshot.Params["section"]; got != tc.wantSection {
				t.Fatalf("params.section = %v，期望 %q", got, tc.wantSection)
			}
			if got := snapshot.Params["kind"]; got != "single" {
				t.Fatalf("params.kind = %v，期望 single", got)
			}
			if _, ok := snapshot.Params["mode"]; ok {
				t.Fatal("params 不应使用与 snapshot.mode 同名的 mode 键")
			}
			waitManagerIdle(t, env.handlers.ctrl.manager)
		})
	}
}

// TestSpeedStartFailureAndUntested 覆盖 measure 错误、未测结果与取消路径。
func TestSpeedStartFailureAndUntested(t *testing.T) {
	t.Run("measure-error", func(t *testing.T) {
		env := newSpeedTestEnv(t)
		env.handlers.measure = func(context.Context, speed.Options) (speed.Measurement, error) {
			return speed.Measurement{}, errors.New("boom")
		}
		if err := env.handlers.handleStart(Envelope{Data: json.RawMessage(`{"ip":"1.1.1.1","port":443}`)}); err != nil {
			t.Fatalf("handleStart 不应返回错误: %v", err)
		}
		envs := env.broadcaster.waitTypes(t, TypeSystemLog, TypeTaskEnded)
		entry := decodeLogEnvelope(t, envs[TypeSystemLog])
		if entry.Level != LogLevelError || entry.Message != speedStartFailedMessage {
			t.Fatalf("失败日志异常: %+v", entry)
		}
		if snapshot := decodeEndedSnapshot(t, envs[TypeTaskEnded]); snapshot.Phase != "测速失败" {
			t.Fatalf("失败快照异常: %+v", snapshot)
		}
		for _, typ := range envelopeTypesSnapshot(env.broadcaster) {
			if typ == TypeSpeedResult {
				t.Fatal("失败不应广播 speed/result")
			}
		}
		waitManagerIdle(t, env.handlers.ctrl.manager)
	})

	t.Run("untested-no-result", func(t *testing.T) {
		env := newSpeedTestEnv(t)
		env.handlers.measure = func(_ context.Context, opts speed.Options) (speed.Measurement, error) {
			return speed.Measurement{IP: opts.IP, Port: opts.Port, Tested: false}, nil
		}
		if err := env.handlers.handleStart(Envelope{Data: json.RawMessage(`{"ip":"1.1.1.1","port":443}`)}); err != nil {
			t.Fatalf("handleStart 不应返回错误: %v", err)
		}
		ended := env.broadcaster.waitType(t, TypeTaskEnded)
		if snapshot := decodeEndedSnapshot(t, ended); snapshot.Phase != "测速完成" || snapshot.SpeedSuccess != 0 {
			t.Fatalf("未测完成快照异常: %+v", snapshot)
		}
		waitManagerIdle(t, env.handlers.ctrl.manager)
	})

	t.Run("canceled", func(t *testing.T) {
		env := newSpeedTestEnv(t)
		started := make(chan struct{})
		env.handlers.measure = func(ctx context.Context, _ speed.Options) (speed.Measurement, error) {
			close(started)
			<-ctx.Done()
			return speed.Measurement{}, ctx.Err()
		}
		if err := env.handlers.handleStart(Envelope{Data: json.RawMessage(`{"ip":"1.1.1.1","port":443}`)}); err != nil {
			t.Fatalf("handleStart 不应返回错误: %v", err)
		}
		<-started
		env.handlers.ctrl.Stop(true)
		waitManagerIdle(t, env.handlers.ctrl.manager)
	})
}

// TestSpeedStartUntestedKeepsCSV 验证单点未测速不重写最近 CSV、不广播 CSV 事件。
//
// 覆盖非标与官方两种模式：预置一份成功落盘的 artifact 作为基线，单点测速返回
// Tested=false（模拟网络/协议失败写入 Failure），断言 baseline 的 path/status/
// message/qualifiedCount 均不变，且未下发 nsb/csv_header 或 nsb/csv_complete。
func TestSpeedStartUntestedKeepsCSV(t *testing.T) {
	seedNSB := func(t *testing.T, env *speedTestEnv, cfg config.File) resultArtifact {
		t.Helper()
		env.handlers.ctrl.results.setNSBResults([]model.IPTestResult{
			{IP: "1.1.1.1", Port: 443, Latency: "10ms", VisitScheme: "https"},
		}, model.ScanModeTCPing, cfg)
		return mustLatestArtifact(t, env)
	}
	seedOfficial := func(t *testing.T, env *speedTestEnv, cfg config.File) resultArtifact {
		t.Helper()
		env.handlers.ctrl.results.setOfficialTests([]model.TestResult{
			{IP: "1.1.1.1", Port: 443},
		}, model.ScanModeTCPing, cfg)
		return mustLatestArtifact(t, env)
	}

	cases := []struct {
		name   string
		mode   string
		seed   func(*testing.T, *speedTestEnv, config.File) resultArtifact
		config func(*config.File)
	}{
		{name: "nsb", mode: "nsb", seed: seedNSB, config: func(c *config.File) { c.NSB.Speed.Limit = 5 }},
		{name: "official", mode: "official", seed: seedOfficial, config: func(*config.File) {}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newSpeedTestEnv(t)
			cfg := env.store.Get()
			tc.config(&cfg)
			if err := env.store.Save(cfg); err != nil {
				t.Fatalf("保存测试配置失败: %v", err)
			}
			baseline := tc.seed(t, env, cfg)

			env.handlers.measure = func(_ context.Context, opts speed.Options) (speed.Measurement, error) {
				return speed.Measurement{IP: opts.IP, Port: opts.Port, Tested: false, Failure: &speed.Failure{Reason: "dial", Detail: "dial failed"}}, nil
			}
			payload := `{"ip":"1.1.1.1","port":443,"mode":"` + tc.mode + `"}`
			if err := env.handlers.handleStart(Envelope{Data: json.RawMessage(payload)}); err != nil {
				t.Fatalf("handleStart 不应返回错误: %v", err)
			}
			waitManagerIdle(t, env.handlers.ctrl.manager)

			after := mustLatestArtifact(t, env)
			if after.path != baseline.path || after.status != baseline.status ||
				after.message != baseline.message || after.qualifiedCount != baseline.qualifiedCount {
				t.Fatalf("未测速不应重写 CSV: before=%+v after=%+v", baseline, after)
			}
			for _, typ := range envelopeTypesSnapshot(env.broadcaster) {
				if typ == TypeNSBCSVHeader || typ == TypeNSBCSVComplete {
					t.Fatalf("未测速不应广播 CSV 事件，实际 %s", typ)
				}
			}
		})
	}
}

// mustLatestArtifact 断言最近 artifact 已成功落盘并返回其副本。
func mustLatestArtifact(t *testing.T, env *speedTestEnv) resultArtifact {
	t.Helper()
	artifact, ok := env.handlers.ctrl.results.latestArtifact()
	if !ok || artifact.path == "" {
		t.Fatal("预置 CSV 应成功落盘")
	}
	return artifact
}

// TestSpeedBatchInvalidInputsOnlyLogs 覆盖坏负载/非法模式/空目标/limit=0/忙碌。
func TestSpeedBatchInvalidInputsOnlyLogs(t *testing.T) {
	cases := []struct {
		name string
		data string
		// message 是期望的固定日志文案；空串表示只写服务端日志。
		message string
	}{
		{name: "bad-json", data: `{bad`},
		{name: "bad-mode", data: `{"targets":[{"ip":"1.1.1.1","port":443}],"mode":"bogus"}`, message: speedModeMessage},
		{name: "empty-targets", data: `{"targets":[]}`, message: speedEmptyTargetsMsg},
		{name: "invalid-targets", data: `{"targets":[{"ip":"","port":0}]}`, message: speedEmptyTargetsMsg},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newSpeedTestEnv(t)
			logf, logCh := newLogSink(4)
			env.handlers.logf = logf
			if err := env.handlers.handleBatch(Envelope{ID: "x", Data: json.RawMessage(tc.data)}); err != nil {
				t.Fatalf("handleBatch 不应返回错误: %v", err)
			}
			if env.handlers.ctrl.AnyRunning() {
				t.Fatal("非法输入不应启动任务")
			}
			if tc.message == "" {
				select {
				case <-logCh:
				case <-time.After(testWaitTimeout):
					t.Fatal("未收到解析失败日志")
				}
				return
			}
			entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
			if entry.Level != LogLevelWarn || entry.Scope != "speed" || entry.Message != tc.message {
				t.Fatalf("日志异常: %+v", entry)
			}
		})
	}

	t.Run("limit-disabled", func(t *testing.T) {
		cfg := config.Default()
		cfg.Official.Speed.Limit = 0
		env := newSpeedTestEnvWithConfig(t, cfg)
		if err := env.handlers.handleBatch(Envelope{Data: json.RawMessage(`{"targets":[{"ip":"1.1.1.1","port":443}]}`)}); err != nil {
			t.Fatalf("handleBatch 不应返回错误: %v", err)
		}
		entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
		if entry.Level != LogLevelWarn || entry.Message != speedLimitDisabledMsg {
			t.Fatalf("limit 关闭日志异常: %+v", entry)
		}
		if env.handlers.ctrl.AnyRunning() {
			t.Fatal("limit=0 不应启动任务")
		}
	})

	t.Run("busy", func(t *testing.T) {
		env := newSpeedTestEnv(t)
		release := make(chan struct{})
		if !env.handlers.ctrl.Start(context.Background(), "当前任务", "speed", nil, func(context.Context, *task.Session) {
			<-release
		}) {
			t.Fatal("预置任务 Start 应成功")
		}
		if err := env.handlers.handleBatch(Envelope{Data: json.RawMessage(`{"targets":[{"ip":"1.1.1.1","port":443}]}`)}); err != nil {
			t.Fatalf("busy 时 handleBatch 不应返回错误: %v", err)
		}
		entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
		if entry.Message != speedBusyMessage {
			t.Fatalf("busy 日志异常: %+v", entry)
		}
		close(release)
		waitManagerIdle(t, env.handlers.ctrl.manager)
	})
}

// TestSpeedBatchFlow 覆盖批量进度/结果/计数、过滤、降频跳过、未测结果与顺序。
func TestSpeedBatchFlow(t *testing.T) {
	env := newSpeedTestEnv(t)
	env.handlers.runBatch = func(_ context.Context, opts speed.BatchOptions) (speed.BatchResult, error) {
		if got := len(opts.Items); got != 3 {
			t.Errorf("过滤后目标数 = %d，期望 3", got)
		}
		if opts.Window != officialSpeedWindow || opts.Timeout != officialSpeedTimeout || opts.MaxBytes != -1 ||
			opts.Pause != officialSpeedPause || opts.MaxConsecutiveRateLimited != officialMaxConsecutiveRateLimited {
			t.Errorf("official 批量参数异常: %+v", opts)
		}
		opts.OnProgress(1, 1000)
		opts.OnProgress(2, 1)
		opts.OnResult(speed.Measurement{IP: "1.1.1.1", Port: 443, Tested: true, Text: "5.00MB/s", Qualified: true})
		opts.OnResult(speed.Measurement{IP: "2.2.2.2", Port: 443, Tested: false, Failure: &speed.Failure{Reason: speed.ReasonCanceled}})
		opts.OnResult(speed.Measurement{IP: "3.3.3.3", Port: 443, Tested: true, Text: "1.00MB/s"})
		return speed.BatchResult{Qualified: 1}, nil
	}
	payload := `{"targets":[{"ip":" 1.1.1.1 ","port":443},{"ip":"","port":0},{"ip":"2.2.2.2","port":443},{"ip":"3.3.3.3","port":70000},{"ip":"3.3.3.3","port":443}]}`
	if err := env.handlers.handleBatch(Envelope{Data: json.RawMessage(payload)}); err != nil {
		t.Fatalf("handleBatch 不应返回错误: %v", err)
	}
	envs := env.broadcaster.waitTypes(t, TypeSpeedProgress, TypeSpeedResult, TypeSpeedComplete, TypeTaskEnded)

	progress := findProgressSnapshot(t, env.broadcaster, 2)
	if progress.SpeedTotal != 3 || progress.SpeedCount != 2 || progress.SpeedQualified != 0 {
		t.Fatalf("progress 快照异常: %+v", progress)
	}
	resultEnvs := envelopesOfType(env.broadcaster, TypeSpeedResult)
	if len(resultEnvs) != 2 {
		t.Fatalf("speed/result 数量 = %d，期望 2", len(resultEnvs))
	}
	if result := decodeSpeedResult(t, resultEnvs[0]); result.IP != "1.1.1.1" || result.Speed != "5.00MB/s" {
		t.Fatalf("首条结果异常: %+v", result)
	}
	if snapshot := decodeEndedSnapshot(t, envs[TypeSpeedComplete]); snapshot.SpeedTotal != 3 ||
		snapshot.SpeedCount != 3 || snapshot.SpeedSuccess != 2 || snapshot.SpeedFailed != 0 || snapshot.SpeedQualified != 1 {
		t.Fatalf("批量完成快照异常: %+v", snapshot)
	} else if snapshot.Mode != "speed" || snapshot.Params["section"] != "official" || snapshot.Params["kind"] != "all" {
		t.Fatalf("批量快照 mode/params 异常: mode=%q params=%v", snapshot.Mode, snapshot.Params)
	}

	types := envelopeTypesSnapshot(env.broadcaster)
	lastResult, complete := -1, -1
	results := 0
	for i, typ := range types {
		switch typ {
		case TypeSpeedResult:
			results++
			lastResult = i
		case TypeSpeedComplete:
			complete = i
		}
	}
	// 仅 2 条 Tested 结果广播；未测结果不下发，且全部先于 complete。
	if results != 2 || lastResult < 0 || complete < 0 || lastResult > complete {
		t.Fatalf("结果数量/顺序异常: results=%d lastResult=%d complete=%d types=%v", results, lastResult, complete, types)
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestSpeedBatchRateLimitedPassthrough 验证官方批量测速触发连续 429 时把
// RateLimited 透传到最终快照与 speed/complete/task/ended 负载，写入 V1 限流
// system/log 提示，且保持 phase=测速完成 不按失败处理。
func TestSpeedBatchRateLimitedPassthrough(t *testing.T) {
	env := newSpeedTestEnv(t)
	env.handlers.runBatch = func(_ context.Context, opts speed.BatchOptions) (speed.BatchResult, error) {
		opts.OnResult(speed.Measurement{IP: "1.1.1.1", Port: 443, Tested: true, Text: "5.00MB/s", Qualified: true})
		return speed.BatchResult{Qualified: 1, RateLimited: true}, nil
	}
	payload := `{"targets":[{"ip":"1.1.1.1","port":443},{"ip":"2.2.2.2","port":443}]}`
	if err := env.handlers.handleBatch(Envelope{Data: json.RawMessage(payload)}); err != nil {
		t.Fatalf("handleBatch 不应返回错误: %v", err)
	}
	envs := env.broadcaster.waitTypes(t, TypeSpeedComplete, TypeTaskEnded, TypeSystemLog)

	var ended taskEndedPayload
	if err := json.Unmarshal(envs[TypeTaskEnded].Data, &ended); err != nil {
		t.Fatalf("解析 task/ended 失败: %v", err)
	}
	if !ended.RateLimited || !ended.Snapshot.RateLimited {
		t.Fatalf("RateLimited 未透传: payload=%v snapshot=%v", ended.RateLimited, ended.Snapshot.RateLimited)
	}
	if ended.Snapshot.Phase != "测速完成" || ended.Outcome != "complete" {
		t.Fatalf("限流提前停止仍应为测速完成: outcome=%q phase=%q", ended.Outcome, ended.Snapshot.Phase)
	}
	if !strings.Contains(ended.Snapshot.Message, speedRateLimitMessage) {
		t.Fatalf("限流快照 message 应含 V1 提示: %q", ended.Snapshot.Message)
	}
	var complete taskEndedPayload
	if err := json.Unmarshal(envs[TypeSpeedComplete].Data, &complete); err != nil {
		t.Fatalf("解析 speed/complete 失败: %v", err)
	}
	if !complete.RateLimited || complete.Snapshot.Phase != "测速完成" {
		t.Fatalf("speed/complete 应携带 rateLimited 与测速完成: %+v", complete)
	}
	entry := decodeLogEnvelope(t, envs[TypeSystemLog])
	if entry.Level != LogLevelWarn || entry.Scope != "speed" || entry.Message != speedRateLimitMessage {
		t.Fatalf("限流 system/log 异常: %+v", entry)
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestSpeedBatchRewritesNSBCSV 验证非标批量测速成功后合并并广播最近结果 CSV。
func TestSpeedBatchRewritesNSBCSV(t *testing.T) {
	env := newSpeedTestEnv(t)
	cfg := env.store.Get()
	cfg.NSB.Speed.Limit = 5
	if err := env.store.Save(cfg); err != nil {
		t.Fatalf("保存测试配置失败: %v", err)
	}
	// 预置非标扫描结果，模拟页面先扫描后测速；limit=5 下 1 条合格应为 partial。
	env.handlers.ctrl.results.setNSBResults([]model.IPTestResult{
		{IP: "1.1.1.1", Port: 443, Latency: "10ms", VisitScheme: "https"},
	}, model.ScanModeTCPing, cfg)
	env.handlers.runBatch = func(_ context.Context, opts speed.BatchOptions) (speed.BatchResult, error) {
		m := speed.Measurement{IP: "1.1.1.1", Port: 443, Tested: true, MBps: 10, Text: "10.00MB/s", Qualified: true}
		if opts.OnResult != nil {
			opts.OnResult(m)
		}
		return speed.BatchResult{Measurements: []speed.Measurement{m}}, nil
	}
	payload := `{"targets":[{"ip":"1.1.1.1","port":443}],"mode":"nsb"}`
	if err := env.handlers.handleBatch(Envelope{Data: json.RawMessage(payload)}); err != nil {
		t.Fatalf("handleBatch 不应返回错误: %v", err)
	}
	envs := env.broadcaster.waitTypes(t, TypeSpeedComplete, TypeTaskEnded, TypeNSBCSVHeader, TypeNSBCSVComplete)

	var csv model.CSVCompletePayload
	if err := json.Unmarshal(envs[TypeNSBCSVComplete].Data, &csv); err != nil {
		t.Fatalf("解析 nsb/csv_complete 失败: %v", err)
	}
	if csv.Status != "partial" || csv.Message != nsbSpeedPartialMessage ||
		csv.QualifiedCount != 1 || !strings.HasSuffix(csv.File, "-nsb.csv") || len(csv.Rows) != 1 {
		t.Fatalf("非标测速 CSV 事件异常: %+v", csv)
	}
	results, _ := env.handlers.ctrl.results.nsbSnapshot()
	if len(results) != 1 || !results[0].SpeedTested || !results[0].SpeedQualified ||
		results[0].SpeedText != "10.00MB/s" || results[0].DownloadSpeed != 10 {
		t.Fatalf("非标测速未合并进结果: %+v", results)
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestSpeedBatchRewritesOfficialCSV 验证官方批量测速后重写官方 CSV 且先于 task/ended。
func TestSpeedBatchRewritesOfficialCSV(t *testing.T) {
	env := newSpeedTestEnv(t)
	cfg := env.store.Get()
	cfg.Output.Export.File = "official-batch"
	cleanupResultBase(t, cfg.Output.Export.File)
	cfg.Output.Export.Fields = "ip,speed"
	if err := env.store.Save(cfg); err != nil {
		t.Fatalf("保存测试配置失败: %v", err)
	}
	// 官方仅在存在详细测试结果时重写，预置一条测试结果作为记忆基线。
	env.handlers.ctrl.results.setOfficialTests([]model.TestResult{{IP: "1.1.1.1", Port: 443}}, model.ScanModeTCPing, cfg)
	env.handlers.runBatch = func(_ context.Context, opts speed.BatchOptions) (speed.BatchResult, error) {
		m := speed.Measurement{IP: "1.1.1.1", Port: 443, Tested: true, MBps: 10, Text: "10.00MB/s"}
		if opts.OnResult != nil {
			opts.OnResult(m)
		}
		return speed.BatchResult{Measurements: []speed.Measurement{m}}, nil
	}
	payload := `{"targets":[{"ip":"1.1.1.1","port":443}],"mode":"official"}`
	if err := env.handlers.handleBatch(Envelope{Data: json.RawMessage(payload)}); err != nil {
		t.Fatalf("handleBatch 不应返回错误: %v", err)
	}
	envs := env.broadcaster.waitTypes(t, TypeNSBCSVComplete, TypeTaskEnded, TypeSpeedComplete)
	var csv model.CSVCompletePayload
	if err := json.Unmarshal(envs[TypeNSBCSVComplete].Data, &csv); err != nil {
		t.Fatalf("解析 nsb/csv_complete 失败: %v", err)
	}
	if csv.Status != "success" || csv.Message != officialSpeedUpdatedMessage ||
		!strings.HasSuffix(csv.File, "-test.csv") || len(csv.Rows) != 1 {
		t.Fatalf("官方批量测速 CSV 事件异常: %+v", csv)
	}
	if got := rowValue(csv.Rows, "1.1.1.1", 6); got != "10.00MB/s" {
		t.Fatalf("官方 CSV speed = %q，期望 10.00MB/s", got)
	}
	// CSV 事件必须先于 task/ended（用记录顺序断言，而非顺序无关的 waitTypes）。
	types := envelopeTypesSnapshot(env.broadcaster)
	csvIdx, endedIdx := -1, -1
	for i, typ := range types {
		switch typ {
		case TypeNSBCSVComplete:
			csvIdx = i
		case TypeTaskEnded:
			endedIdx = i
		}
	}
	if csvIdx < 0 || endedIdx < 0 || csvIdx > endedIdx {
		t.Fatalf("CSV 事件应先于 task/ended: csv=%d ended=%d types=%v", csvIdx, endedIdx, types)
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestSpeedBatchSkipsCSVWithoutMemoryResults 验证非标批量测速在内存结果为空时即便
// 均已完成测速也不写盘、不广播 CSV。
//
// 后端重启后前端可能仍持有扫描目标直接发起 NSB 测速；mergeNSBMeasurements 只能
// 更新既有行、无法追加，若写盘会把磁盘已有 CSV 覆盖成仅表头。此用例同时断言磁盘
// CSV 未被覆盖且无 nsb/csv_header、nsb/csv_complete 广播。
func TestSpeedBatchSkipsCSVWithoutMemoryResults(t *testing.T) {
	env := newSpeedTestEnv(t)
	cfg := env.store.Get()
	cfg.Output.Export.File = "no-memory"
	cleanupResultBase(t, cfg.Output.Export.File)
	cfg.NSB.Speed.Limit = 5
	if err := env.store.Save(cfg); err != nil {
		t.Fatalf("保存测试配置失败: %v", err)
	}
	path := writeRuntimeFile(t, resultCSVFilename(cfg.Output.Export.File, resultModeNSB), []byte("existing\n"), 0o644)
	// 不调用 setNSBResults，模拟进程重启后内存结果为空。
	env.handlers.runBatch = func(_ context.Context, opts speed.BatchOptions) (speed.BatchResult, error) {
		m := speed.Measurement{IP: "1.1.1.1", Port: 443, Tested: true, MBps: 10, Text: "10.00MB/s", Qualified: true}
		if opts.OnResult != nil {
			opts.OnResult(m)
		}
		return speed.BatchResult{Measurements: []speed.Measurement{m}}, nil
	}
	payload := `{"targets":[{"ip":"1.1.1.1","port":443}],"mode":"nsb"}`
	if err := env.handlers.handleBatch(Envelope{Data: json.RawMessage(payload)}); err != nil {
		t.Fatalf("handleBatch 不应返回错误: %v", err)
	}
	env.broadcaster.waitTypes(t, TypeSpeedComplete, TypeTaskEnded)
	waitManagerIdle(t, env.handlers.ctrl.manager)

	for _, typ := range envelopeTypesSnapshot(env.broadcaster) {
		if typ == TypeNSBCSVHeader || typ == TypeNSBCSVComplete {
			t.Fatalf("内存结果为空时不应广播 CSV 事件，实际 %s", typ)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取磁盘 CSV 失败: %v", err)
	}
	if string(data) != "existing\n" {
		t.Fatalf("磁盘 CSV 不应被覆盖: %q", data)
	}
}

// TestSpeedBatchProgressThrottled 覆盖大规模批量时进度降频跳过分支。
func TestSpeedBatchProgressThrottled(t *testing.T) {
	env := newSpeedTestEnv(t)
	env.handlers.runBatch = func(_ context.Context, opts speed.BatchOptions) (speed.BatchResult, error) {
		opts.OnProgress(1, 1)
		opts.OnProgress(len(opts.Items), 1)
		return speed.BatchResult{}, nil
	}
	targets := make([]speedTarget, 0, 200)
	for i := 0; i < 200; i++ {
		targets = append(targets, speedTarget{IP: "1.1.1.1", Port: 443})
	}
	data, err := json.Marshal(speedBatchRequest{Targets: targets})
	if err != nil {
		t.Fatalf("构造负载失败: %v", err)
	}
	if err := env.handlers.handleBatch(Envelope{Data: data}); err != nil {
		t.Fatalf("handleBatch 不应返回错误: %v", err)
	}
	ended := env.broadcaster.waitType(t, TypeTaskEnded)
	if snapshot := decodeEndedSnapshot(t, ended); snapshot.SpeedTotal != 200 || snapshot.SpeedCount != 200 {
		t.Fatalf("降频批量完成快照异常: %+v", snapshot)
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestSpeedBatchSectionAndFailure 覆盖 nsb 分节/TLS、失败快照与取消路径。
func TestSpeedBatchSectionAndFailure(t *testing.T) {
	t.Run("nsb-section", func(t *testing.T) {
		env := newSpeedTestEnv(t)
		optsCh := make(chan speed.BatchOptions, 1)
		env.handlers.runBatch = func(_ context.Context, opts speed.BatchOptions) (speed.BatchResult, error) {
			optsCh <- opts
			return speed.BatchResult{}, nil
		}
		if err := env.handlers.handleBatch(Envelope{Data: json.RawMessage(`{"targets":[{"ip":"1.1.1.1","port":443}],"mode":"nsb"}`)}); err != nil {
			t.Fatalf("handleBatch 不应返回错误: %v", err)
		}
		var opts speed.BatchOptions
		select {
		case opts = <-optsCh:
		case <-time.After(testWaitTimeout):
			t.Fatal("未调用 runBatch")
		}
		if opts.URL != speed.OKLURL || opts.EnableTLS != config.Default().NSB.TLS {
			t.Fatalf("nsb 分节参数异常: url=%q tls=%t", opts.URL, opts.EnableTLS)
		}
		if len(opts.Items) != 1 || opts.Items[0].TLS == nil || *opts.Items[0].TLS != config.Default().NSB.TLS {
			t.Fatalf("nsb 批量目标应写入请求/配置回退 TLS 覆盖: %+v", opts.Items)
		}
		if opts.Threads != config.Default().NSB.Speed.Threads || opts.MinMB != config.Default().NSB.Speed.MinMB ||
			opts.Limit != config.Default().NSB.Speed.Limit {
			t.Fatalf("nsb 分节数值异常: %+v", opts)
		}
		// nsb 保持零值，走 internal/speed 默认（10s/Window+5s/200MiB、无 Pause/429 停止）。
		if opts.Window != 0 || opts.Timeout != 0 || opts.MaxBytes != 0 || opts.Pause != 0 ||
			opts.MaxConsecutiveRateLimited != 0 {
			t.Fatalf("nsb 应走默认参数，实际: %+v", opts)
		}
		waitManagerIdle(t, env.handlers.ctrl.manager)
	})

	t.Run("run-error", func(t *testing.T) {
		env := newSpeedTestEnv(t)
		env.handlers.runBatch = func(context.Context, speed.BatchOptions) (speed.BatchResult, error) {
			return speed.BatchResult{}, errors.New("batch boom")
		}
		if err := env.handlers.handleBatch(Envelope{Data: json.RawMessage(`{"targets":[{"ip":"1.1.1.1","port":443}]}`)}); err != nil {
			t.Fatalf("handleBatch 不应返回错误: %v", err)
		}
		envs := env.broadcaster.waitTypes(t, TypeSystemLog, TypeTaskEnded)
		entry := decodeLogEnvelope(t, envs[TypeSystemLog])
		if entry.Level != LogLevelError || entry.Message != speedBatchFailedMsg {
			t.Fatalf("批量失败日志异常: %+v", entry)
		}
		if snapshot := decodeEndedSnapshot(t, envs[TypeTaskEnded]); snapshot.Phase != "测速失败" {
			t.Fatalf("批量失败快照异常: %+v", snapshot)
		}
		waitManagerIdle(t, env.handlers.ctrl.manager)
	})

	t.Run("canceled", func(t *testing.T) {
		env := newSpeedTestEnv(t)
		started := make(chan struct{})
		env.handlers.runBatch = func(ctx context.Context, _ speed.BatchOptions) (speed.BatchResult, error) {
			close(started)
			<-ctx.Done()
			return speed.BatchResult{}, ctx.Err()
		}
		if err := env.handlers.handleBatch(Envelope{Data: json.RawMessage(`{"targets":[{"ip":"1.1.1.1","port":443}]}`)}); err != nil {
			t.Fatalf("handleBatch 不应返回错误: %v", err)
		}
		<-started
		env.handlers.ctrl.Stop(true)
		waitManagerIdle(t, env.handlers.ctrl.manager)
	})
}

// TestSpeedBatchOfficialTLS 验证 official 批量按每个目标自身端口逐项判定 TLS，
// 同一批次混合 HTTPS/HTTP 端口时互不影响（不再看 official.port）。
func TestSpeedBatchOfficialTLS(t *testing.T) {
	cases := []struct {
		name string
		// cfgPort 是配置的 official.port。
		cfgPort int
		// targets 是请求目标（IP 与端口）。
		targets []speedTarget
		// want 与 targets 对齐的期望 TLS 值。
		want []bool
	}{
		{
			name: "混合端口-配置为80", cfgPort: 80,
			targets: []speedTarget{{IP: "1.1.1.1", Port: 443}, {IP: "2.2.2.2", Port: 80}, {IP: "3.3.3.3", Port: 2053}},
			want:    []bool{true, false, true},
		},
		{
			name: "混合端口-配置为443", cfgPort: 443,
			targets: []speedTarget{{IP: "1.1.1.1", Port: 80}, {IP: "2.2.2.2", Port: 8443}, {IP: "3.3.3.3", Port: 2096}},
			want:    []bool{false, true, true},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Official.Port = tc.cfgPort
			env := newSpeedTestEnvWithConfig(t, cfg)
			optsCh := make(chan speed.BatchOptions, 1)
			env.handlers.runBatch = func(_ context.Context, opts speed.BatchOptions) (speed.BatchResult, error) {
				optsCh <- opts
				return speed.BatchResult{}, nil
			}
			data, err := json.Marshal(speedBatchRequest{Targets: tc.targets})
			if err != nil {
				t.Fatalf("构造负载失败: %v", err)
			}
			if err := env.handlers.handleBatch(Envelope{Data: data}); err != nil {
				t.Fatalf("handleBatch 不应返回错误: %v", err)
			}
			var opts speed.BatchOptions
			select {
			case opts = <-optsCh:
			case <-time.After(testWaitTimeout):
				t.Fatal("未调用 runBatch")
			}
			if len(opts.Items) != len(tc.want) {
				t.Fatalf("目标数 = %d，期望 %d", len(opts.Items), len(tc.want))
			}
			for i, item := range opts.Items {
				if item.TLS == nil {
					t.Fatalf("目标 %d 缺少逐项 TLS 覆盖", i)
				}
				if *item.TLS != tc.want[i] {
					t.Fatalf("目标 %d（port=%d）TLS = %t，期望 %t", i, item.Port, *item.TLS, tc.want[i])
				}
			}
			waitManagerIdle(t, env.handlers.ctrl.manager)
		})
	}
}

// TestSpeedStartNSBTLSOverride 验证单点 nsb 的请求 tls 覆盖与配置回退。
func TestSpeedStartNSBTLSOverride(t *testing.T) {
	trueVal, falseVal := true, false
	cases := []struct {
		name    string
		cfgTLS  bool
		reqTLS  *bool
		wantTLS bool
	}{
		{name: "cfg-false-req-true", cfgTLS: false, reqTLS: &trueVal, wantTLS: true},
		{name: "cfg-true-req-false", cfgTLS: true, reqTLS: &falseVal, wantTLS: false},
		{name: "cfg-true-no-req", cfgTLS: true, reqTLS: nil, wantTLS: true},
		{name: "cfg-false-no-req", cfgTLS: false, reqTLS: nil, wantTLS: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.NSB.TLS = tc.cfgTLS
			env := newSpeedTestEnvWithConfig(t, cfg)
			optsCh := make(chan speed.Options, 1)
			env.handlers.measure = func(_ context.Context, opts speed.Options) (speed.Measurement, error) {
				optsCh <- opts
				return speed.Measurement{IP: opts.IP, Port: opts.Port, Tested: true, Text: "5.00MB/s"}, nil
			}
			req := speedStartRequest{IP: "2.2.2.2", Port: 80, Mode: "nsb", TLS: tc.reqTLS}
			data, err := json.Marshal(req)
			if err != nil {
				t.Fatalf("构造负载失败: %v", err)
			}
			if err := env.handlers.handleStart(Envelope{Data: data}); err != nil {
				t.Fatalf("handleStart 不应返回错误: %v", err)
			}
			select {
			case opts := <-optsCh:
				if opts.EnableTLS != tc.wantTLS {
					t.Fatalf("EnableTLS = %t，期望 %t", opts.EnableTLS, tc.wantTLS)
				}
			case <-time.After(testWaitTimeout):
				t.Fatal("未调用 measure")
			}
			waitManagerIdle(t, env.handlers.ctrl.manager)
		})
	}
}

// TestSpeedBatchNSBTLSOverride 验证批量 nsb 的请求 tls 覆盖到每个目标并与配置回退。
func TestSpeedBatchNSBTLSOverride(t *testing.T) {
	trueVal, falseVal := true, false
	cases := []struct {
		name    string
		cfgTLS  bool
		reqTLS  *bool
		wantTLS bool
	}{
		{name: "cfg-false-req-true", cfgTLS: false, reqTLS: &trueVal, wantTLS: true},
		{name: "cfg-true-req-false", cfgTLS: true, reqTLS: &falseVal, wantTLS: false},
		{name: "cfg-true-no-req", cfgTLS: true, reqTLS: nil, wantTLS: true},
		{name: "cfg-false-no-req", cfgTLS: false, reqTLS: nil, wantTLS: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.NSB.TLS = tc.cfgTLS
			env := newSpeedTestEnvWithConfig(t, cfg)
			optsCh := make(chan speed.BatchOptions, 1)
			env.handlers.runBatch = func(_ context.Context, opts speed.BatchOptions) (speed.BatchResult, error) {
				optsCh <- opts
				return speed.BatchResult{}, nil
			}
			data, err := json.Marshal(speedBatchRequest{
				Mode:    "nsb",
				TLS:     tc.reqTLS,
				Targets: []speedTarget{{IP: "1.1.1.1", Port: 80}, {IP: "2.2.2.2", Port: 8443}},
			})
			if err != nil {
				t.Fatalf("构造负载失败: %v", err)
			}
			if err := env.handlers.handleBatch(Envelope{Data: data}); err != nil {
				t.Fatalf("handleBatch 不应返回错误: %v", err)
			}
			select {
			case opts := <-optsCh:
				for i, item := range opts.Items {
					if item.TLS == nil || *item.TLS != tc.wantTLS {
						t.Fatalf("目标 %d TLS = %v，期望 %t", i, item.TLS, tc.wantTLS)
					}
				}
			case <-time.After(testWaitTimeout):
				t.Fatal("未调用 runBatch")
			}
			waitManagerIdle(t, env.handlers.ctrl.manager)
		})
	}
}

// TestSpeedBatchKind 验证非法 kind 只写固定 warn 日志且不启动任务，合法 kind 写入快照参数。
func TestSpeedBatchKind(t *testing.T) {
	t.Run("invalid", func(t *testing.T) {
		env := newSpeedTestEnv(t)
		payload := `{"kind":"bogus","targets":[{"ip":"1.1.1.1","port":443}]}`
		if err := env.handlers.handleBatch(Envelope{Data: json.RawMessage(payload)}); err != nil {
			t.Fatalf("handleBatch 不应返回错误: %v", err)
		}
		entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
		if entry.Level != LogLevelWarn || entry.Scope != "speed" || entry.Message != speedKindMessage {
			t.Fatalf("非法 kind 日志异常: %+v", entry)
		}
		if env.handlers.ctrl.AnyRunning() {
			t.Fatal("非法 kind 不应启动任务")
		}
	})
	for _, tc := range []struct {
		req  string
		want string
	}{
		{req: "", want: "all"},
		{req: "all", want: "all"},
		{req: "continue", want: "continue"},
		{req: "dc", want: "dc"},
	} {
		t.Run("valid-"+tc.want+"-"+tc.req, func(t *testing.T) {
			env := newSpeedTestEnv(t)
			env.handlers.runBatch = func(context.Context, speed.BatchOptions) (speed.BatchResult, error) {
				return speed.BatchResult{}, nil
			}
			data, err := json.Marshal(speedBatchRequest{
				Kind:    tc.req,
				Targets: []speedTarget{{IP: "1.1.1.1", Port: 443}},
			})
			if err != nil {
				t.Fatalf("构造负载失败: %v", err)
			}
			if err := env.handlers.handleBatch(Envelope{Data: data}); err != nil {
				t.Fatalf("handleBatch 不应返回错误: %v", err)
			}
			ended := env.broadcaster.waitType(t, TypeTaskEnded)
			snapshot := decodeEndedSnapshot(t, ended)
			if got := snapshot.Params["kind"]; got != tc.want {
				t.Fatalf("params.kind = %v，期望 %q", got, tc.want)
			}
			waitManagerIdle(t, env.handlers.ctrl.manager)
		})
	}
}

// TestResolveSpeedMode 表驱动覆盖模式解析（去空白、大小写敏感、缺省 official）。
func TestResolveSpeedMode(t *testing.T) {
	cases := []struct {
		raw  string
		mode string
		ok   bool
	}{
		{raw: "", mode: "official", ok: true},
		{raw: "official", mode: "official", ok: true},
		{raw: "nsb", mode: "nsb", ok: true},
		{raw: " nsb ", mode: "nsb", ok: true},
		{raw: "NSB", mode: "", ok: false},
		{raw: "bogus", mode: "", ok: false},
	}
	for _, tc := range cases {
		mode, ok := resolveSpeedMode(tc.raw)
		if mode != tc.mode || ok != tc.ok {
			t.Fatalf("resolveSpeedMode(%q) = (%q,%t)，期望 (%q,%t)", tc.raw, mode, ok, tc.mode, tc.ok)
		}
	}
}

// TestSpeedStartResultBeforeComplete 验证单点结果广播先于 speed/complete。
func TestSpeedStartResultBeforeComplete(t *testing.T) {
	env := newSpeedTestEnv(t)
	env.handlers.measure = func(_ context.Context, opts speed.Options) (speed.Measurement, error) {
		return speed.Measurement{IP: opts.IP, Port: opts.Port, Tested: true, Text: "5.00MB/s"}, nil
	}
	if err := env.handlers.handleStart(Envelope{Data: json.RawMessage(`{"ip":"1.1.1.1","port":443}`)}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	env.broadcaster.waitTypes(t, TypeSpeedResult, TypeSpeedComplete)

	types := envelopeTypesSnapshot(env.broadcaster)
	result, complete := -1, -1
	for i, typ := range types {
		switch typ {
		case TypeSpeedResult:
			result = i
		case TypeSpeedComplete:
			complete = i
		}
	}
	if result < 0 || complete < 0 || result > complete {
		t.Fatalf("结果应先于 complete: result=%d complete=%d types=%v", result, complete, types)
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestSpeedStartBusy 验证单点 busy 时只写 warn 日志且不替换当前任务。
func TestSpeedStartBusy(t *testing.T) {
	env := newSpeedTestEnv(t)
	release := make(chan struct{})
	if !env.handlers.ctrl.Start(context.Background(), "当前任务", "speed", nil, func(context.Context, *task.Session) {
		<-release
	}) {
		t.Fatal("预置任务 Start 应成功")
	}
	if err := env.handlers.handleStart(Envelope{Data: json.RawMessage(`{"ip":"1.1.1.1","port":443}`)}); err != nil {
		t.Fatalf("busy 时 handleStart 不应返回错误: %v", err)
	}
	entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
	if entry.Message != speedBusyMessage {
		t.Fatalf("busy 日志异常: %+v", entry)
	}
	close(release)
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestSpeedStatsConcurrent 验证计数在并发 add/setProgress/counts 下无竞态。
func TestSpeedStatsConcurrent(t *testing.T) {
	stats := &speedStats{}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			stats.setProgress(1, 2)
			stats.add(speed.Measurement{Tested: true, Qualified: true})
			_ = stats.counts()
		}()
	}
	wg.Wait()
	if counts := stats.counts(); counts.success != 8 || counts.qualified != 8 {
		t.Fatalf("并发计数异常: %+v", counts)
	}
}
