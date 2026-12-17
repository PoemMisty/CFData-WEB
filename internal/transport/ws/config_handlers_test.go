package ws

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/debuglog"
	"github.com/PoemMisty/CFData-WEB/internal/model"
)

// newConfigTestStore 在临时目录构造一个指向不存在配置文件的 Store。
func newConfigTestStore(t *testing.T, initial config.File) (*config.Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cfdata-config.json")
	return config.NewStore(path, initial), path
}

// registerConfigForTest 注册 config 处理器并返回注册表；失败即终止测试。
func registerConfigForTest(t *testing.T, store *config.Store, logf func(string, ...any)) *Registry {
	t.Helper()
	reg := NewRegistry()
	if err := RegisterConfigHandlers(reg, store, logf); err != nil {
		t.Fatalf("注册 config 处理器失败: %v", err)
	}
	return reg
}

// sendJSON 把 value 序列化后作为原始信封文本发送，失败即终止测试。
func sendJSON(t *testing.T, conn *websocket.Conn, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("序列化测试信封失败: %v", err)
	}
	writeRaw(t, conn, string(raw))
}

func TestConfigGetHandler(t *testing.T) {
	initial := config.Default()
	initial.Mode = config.ModeNSB
	initial.Official.Port = 8443
	store, _ := newConfigTestStore(t, initial)
	ts, _ := startServer(t, Options{Registry: registerConfigForTest(t, store, nil)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"config/get","id":"g-1"}`)
	env := readEnvelope(t, conn)
	if env.Type != TypeConfigData {
		t.Fatalf("type = %q，期望 %q", env.Type, TypeConfigData)
	}
	if env.ID != "g-1" {
		t.Fatalf("id = %q，期望回显 g-1", env.ID)
	}
	var payload configDataPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 config/data 失败: %v", err)
	}
	if !reflect.DeepEqual(payload.Config, initial) {
		t.Fatalf("config/data 内容与 Store 不一致:\n got=%+v\nwant=%+v", payload.Config, initial)
	}
}

func TestConfigSaveSuccess(t *testing.T) {
	store, path := newConfigTestStore(t, config.Default())
	logf, logs := newLogSink(8)
	ts, _ := startServer(t, Options{Registry: registerConfigForTest(t, store, logf)})
	conn := dialWS(t, ts)

	next := config.Default()
	next.Mode = config.ModeNSB
	next.Official.Port = 8443
	next.Output.GitHub.Token = "ghp-token"
	sendJSON(t, conn, map[string]any{
		"v": 2, "type": "config/save", "id": "s-1",
		"data": map[string]any{"config": next},
	})

	env := readEnvelope(t, conn)
	if env.Type != TypeConfigSaved || env.ID != "s-1" {
		t.Fatalf("回执异常: %+v", env)
	}
	var payload configSavedPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 config/saved 失败: %v", err)
	}
	if !payload.Success {
		t.Fatalf("保存应成功，message=%q", payload.Message)
	}
	if payload.Message != "" {
		t.Fatalf("成功回执不应携带 message: %q", payload.Message)
	}
	if !payload.Persisted {
		t.Fatal("成功保存应 persisted=true")
	}
	if raw := string(env.Data); !strings.Contains(raw, `"persisted":true`) {
		t.Fatalf("成功保存原始回执应含 persisted=true: %s", raw)
	}
	if got := store.Get(); !reflect.DeepEqual(got, next) {
		t.Fatalf("Store 未更新: got=%+v want=%+v", got, next)
	}
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if !reflect.DeepEqual(loaded, next) {
		t.Fatalf("磁盘内容不一致: got=%+v want=%+v", loaded, next)
	}
	select {
	case line := <-logs:
		t.Fatalf("成功保存不应记录失败日志: %q", line)
	default:
	}
}

func TestConfigSaveFailures(t *testing.T) {
	dir := t.TempDir()
	store := config.NewStore(filepath.Join(dir, "cfdata-config.json"), config.Default())
	logf, logs := newLogSink(32)
	ts, _ := startServer(t, Options{Registry: registerConfigForTest(t, store, logf)})
	conn := dialWS(t, ts)

	invalid := config.Default()
	invalid.Official.Port = 0 // 结构可解析但校验失败
	invalidRaw, err := json.Marshal(map[string]any{
		"v": 2, "type": "config/save", "id": "s-port",
		"data": map[string]any{"config": invalid},
	})
	if err != nil {
		t.Fatalf("构造非法配置信封失败: %v", err)
	}

	cases := []struct {
		name    string
		payload string
		message string
	}{
		{"非法端口", string(invalidRaw), configSaveFailedMessage},
		{"缺少负载", `{"v":2,"type":"config/save","id":"s-nodata"}`, configSaveInvalidMessage},
		{"负载非对象", `{"v":2,"type":"config/save","id":"s-rawdata","data":123}`, configSaveInvalidMessage},
		{"缺少 config", `{"v":2,"type":"config/save","id":"s-noconfig","data":{}}`, configSaveInvalidMessage},
		{"config 为 null", `{"v":2,"type":"config/save","id":"s-null","data":{"config":null}}`, configSaveInvalidMessage},
		{"config 结构非法", `{"v":2,"type":"config/save","id":"s-badtype","data":{"config":{"official":{"port":"x"}}}}`, configSaveInvalidMessage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writeRaw(t, conn, tc.payload)
			env := readEnvelope(t, conn)
			if env.Type != TypeConfigSaved {
				t.Fatalf("type = %q，期望 %q", env.Type, TypeConfigSaved)
			}
			var payload configSavedPayload
			if err := json.Unmarshal(env.Data, &payload); err != nil {
				t.Fatalf("解析 config/saved 失败: %v", err)
			}
			if payload.Success {
				t.Fatalf("%s 应保存失败", tc.name)
			}
			if payload.Message != tc.message {
				t.Fatalf("message = %q，期望 %q", payload.Message, tc.message)
			}
			if payload.Persisted {
				t.Fatalf("%s 失败时 persisted 应为 false", tc.name)
			}
			if raw := string(env.Data); !strings.Contains(raw, `"persisted":false`) {
				t.Fatalf("%s 失败回执原始串应含 persisted=false: %s", tc.name, raw)
			}
		})
	}

	// 每个失败都应写入一条日志（具体内容可含路径，仅日志可见）。
	for i := 0; i < len(cases); i++ {
		select {
		case line := <-logs:
			if !strings.Contains(line, "config/save 失败") {
				t.Fatalf("日志缺少失败标记: %q", line)
			}
		case <-time.After(testWaitTimeout):
			t.Fatal("未收到 config/save 失败日志")
		}
	}
	if got := store.Get(); !reflect.DeepEqual(got, config.Default()) {
		t.Fatalf("失败保存不应修改 Store: %+v", got)
	}
}

func TestConfigSaveWriteFailureStillApplies(t *testing.T) {
	// 路径为目录：解码/校验通过但落盘失败，覆盖“内存已应用、未持久化”分支。
	dir := t.TempDir()
	store := config.NewStore(dir, config.Default())
	logf, logs := newLogSink(8)
	ts, _ := startServer(t, Options{Registry: registerConfigForTest(t, store, logf)})
	conn := dialWS(t, ts)

	next := config.Default()
	next.Mode = config.ModeNSB
	next.Official.Port = 8443
	sendJSON(t, conn, map[string]any{
		"v": 2, "type": "config/save", "id": "s-io",
		"data": map[string]any{"config": next},
	})
	env := readEnvelope(t, conn)
	var payload configSavedPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 config/saved 失败: %v", err)
	}
	if !payload.Success {
		t.Fatal("落盘失败但已应用时应返回 success=true")
	}
	if payload.Persisted {
		t.Fatal("落盘失败时应返回 persisted=false")
	}
	if payload.Message != configSavePersistFailedMessage {
		t.Fatalf("message = %q，期望 %q", payload.Message, configSavePersistFailedMessage)
	}
	if raw := string(env.Data); !strings.Contains(raw, `"persisted":false`) {
		t.Fatalf("部分成功原始回执应含 persisted=false: %s", raw)
	}
	// 配置必须在内存生效，否则前端保存完全无效。
	if got := store.Get(); !reflect.DeepEqual(got, next) {
		t.Fatalf("落盘失败后内存未更新: got=%+v want=%+v", got, next)
	}
	// 内部细节只应出现在日志中；失败文案已固定为面向用户常量。断言稳定的
	// 内部错误标记（落盘错误以“替换配置文件失败”开头），不比对完整绝对路径，
	// 避免长 TMPDIR 被 sanitizeLogField 截断后导致 flaky。
	select {
	case line := <-logs:
		if !strings.Contains(line, "替换配置文件失败") {
			t.Fatalf("落盘失败日志缺少稳定内部错误标记: %q", line)
		}
		if strings.ContainsAny(line, "\r\n") {
			t.Fatalf("落盘失败日志含未转义换行: %q", line)
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("未收到落盘失败日志")
	}
}

func TestConfigResetSuccess(t *testing.T) {
	initial := config.Default()
	initial.Mode = config.ModeNSB
	initial.Official.Port = 8443
	initial.Output.GitHub.Token = "ghp-secret"
	initial.Output.GitHub.TokenFile = "/tmp/token.txt"
	store, path := newConfigTestStore(t, initial)
	if err := store.Save(initial); err != nil {
		t.Fatalf("初始 Save 失败: %v", err)
	}
	bakPath := path + ".bak"
	bakContent := []byte("legacy backup")
	if err := os.WriteFile(bakPath, bakContent, 0o600); err != nil {
		t.Fatalf("写入 .bak 失败: %v", err)
	}

	logf, logs := newLogSink(8)
	ts, _ := startServer(t, Options{Registry: registerConfigForTest(t, store, logf)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"config/reset","id":"r-1"}`)
	env := readEnvelope(t, conn)
	assertConfigResetSuccessResponse(t, env, logs)
	assertConfigResetSuccessPersisted(t, store, path, initial, bakPath, bakContent)
}

// assertConfigResetSuccessResponse 校验 config/reset 成功回执的空数组序列化、
// persisted/reminder 字段、日志静默与文件列表为空；日志检查在解析前执行。
func assertConfigResetSuccessResponse(t *testing.T, env Envelope, logs <-chan string) {
	t.Helper()
	if env.Type != TypeConfigResetResult || env.ID != "r-1" {
		t.Fatalf("回执异常: %+v", env)
	}
	// 成功重置不得产生含配置/token 的日志。
	select {
	case line := <-logs:
		t.Fatalf("成功重置不应记录日志: %q", line)
	default:
	}
	// 直接检查原始 JSON，确保三个列表序列化为 [] 而非 null。
	raw := string(env.Data)
	for _, field := range []string{`"deleted":[]`, `"missing":[]`, `"failed":[]`} {
		if !strings.Contains(raw, field) {
			t.Fatalf("重置结果缺少空数组 %s: %s", field, raw)
		}
	}

	var result model.ResetConfigResult
	if err := json.Unmarshal(env.Data, &result); err != nil {
		t.Fatalf("解析 config/reset_result 失败: %v", err)
	}
	if !result.Success {
		t.Fatalf("重置应成功，reminder=%q", result.Reminder)
	}
	if !result.Persisted {
		t.Fatal("成功重置且已落盘应 persisted=true")
	}
	if !strings.Contains(raw, `"persisted":true`) {
		t.Fatalf("成功重置原始回执应含 persisted=true: %s", raw)
	}
	if result.Reminder != configResetSuccessMessage {
		t.Fatalf("reminder = %q，期望 %q", result.Reminder, configResetSuccessMessage)
	}
	if len(result.Deleted) != 0 || len(result.Missing) != 0 || len(result.Failed) != 0 {
		t.Fatalf("文件列表应为空: %+v", result)
	}
}

// assertConfigResetSuccessPersisted 校验重置后的内存态、磁盘配置与 .bak 保留语义。
func assertConfigResetSuccessPersisted(
	t *testing.T,
	store *config.Store,
	path string,
	initial config.File,
	bakPath string,
	bakContent []byte,
) {
	t.Helper()
	got := store.Get()
	if got.Output.GitHub.Token != initial.Output.GitHub.Token {
		t.Fatalf("token 未保留: %q", got.Output.GitHub.Token)
	}
	if got.Output.GitHub.TokenFile != initial.Output.GitHub.TokenFile {
		t.Fatalf("tokenFile 未保留: %q", got.Output.GitHub.TokenFile)
	}
	want := config.Default()
	want.Output.GitHub.Token = initial.Output.GitHub.Token
	want.Output.GitHub.TokenFile = initial.Output.GitHub.TokenFile
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("重置后配置不是默认值:\n got=%+v\nwant=%+v", got, want)
	}
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if !reflect.DeepEqual(loaded, want) {
		t.Fatalf("磁盘重置结果不一致:\n got=%+v\nwant=%+v", loaded, want)
	}
	if bak, err := os.ReadFile(bakPath); err != nil || string(bak) != string(bakContent) {
		t.Fatalf(".bak 备份应原样保留: err=%v content=%q", err, bak)
	}
}

func TestConfigResetFailureStillApplies(t *testing.T) {
	// 路径为目录：Reset 落盘失败但内存已重置，验证部分成功回执与脱敏。
	dir := t.TempDir()
	store := config.NewStore(dir, config.Default())
	logf, logs := newLogSink(8)
	ts, _ := startServer(t, Options{Registry: registerConfigForTest(t, store, logf)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"config/reset","id":"r-2"}`)
	env := readEnvelope(t, conn)
	if env.Type != TypeConfigResetResult || env.ID != "r-2" {
		t.Fatalf("回执异常: %+v", env)
	}
	var result model.ResetConfigResult
	if err := json.Unmarshal(env.Data, &result); err != nil {
		t.Fatalf("解析 config/reset_result 失败: %v", err)
	}
	if !result.Success {
		t.Fatal("落盘失败但已重置应用时应返回 success=true")
	}
	if result.Persisted {
		t.Fatal("落盘失败时应返回 persisted=false")
	}
	if !strings.Contains(string(env.Data), `"persisted":false`) {
		t.Fatalf("部分成功原始回执应含 persisted=false: %s", env.Data)
	}
	if result.Reminder != configResetPersistFailedMessage {
		t.Fatalf("reminder = %q，期望 %q", result.Reminder, configResetPersistFailedMessage)
	}
	if got := store.Get(); !reflect.DeepEqual(got, config.Default()) {
		t.Fatalf("落盘失败后内存未重置: %+v", got)
	}
	raw := string(env.Data)
	for _, field := range []string{`"deleted":[]`, `"missing":[]`, `"failed":[]`} {
		if !strings.Contains(raw, field) {
			t.Fatalf("失败结果缺少空数组 %s: %s", field, raw)
		}
	}
	// 内部细节只应出现在日志中；reminder 已固定为面向用户常量。断言稳定的
	// 内部错误标记，理由同上（避免长 TMPDIR 截断导致 flaky）。
	select {
	case line := <-logs:
		if !strings.Contains(line, "替换配置文件失败") {
			t.Fatalf("重置失败日志缺少稳定内部错误标记: %q", line)
		}
		if strings.ContainsAny(line, "\r\n") {
			t.Fatalf("重置失败日志含未转义换行: %q", line)
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("未收到 reset 失败日志")
	}
}

func TestConfigInitSender(t *testing.T) {
	initial := config.Default()
	initial.Mode = config.ModeNSB
	store, _ := newConfigTestStore(t, initial)
	logf, logs := newLogSink(4)
	ts, _ := startServer(t, Options{OnConnect: ConfigInitSender(store, logf)})
	conn := dialWS(t, ts)

	env := readEnvelope(t, conn)
	if env.Type != TypeConfigInit {
		t.Fatalf("首帧 type = %q，期望 %q", env.Type, TypeConfigInit)
	}
	if env.ID != "" {
		t.Fatalf("config/init id = %q，期望为空", env.ID)
	}
	var payload configDataPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 config/init 失败: %v", err)
	}
	if !reflect.DeepEqual(payload.Config, initial) {
		t.Fatalf("config/init 内容不一致:\n got=%+v\nwant=%+v", payload.Config, initial)
	}

	// nil 组合安全跳过；已关闭连接上发送失败只记录日志、不 panic。
	ConfigInitSender(nil, nil)(nil)
	sendConfigInit(nil, nil, "", nil)
	sendConfigInit(nil, store, "", nil)
	_, _, client := captureSingleClient(t, Options{})
	client.closeNow()
	// 先以 nil logf 触发失败，确认静默且不 panic；再用注入 logf 验证仅记日志。
	sendConfigInit(client, store, "", nil)
	sendConfigInit(client, store, "", logf)
	select {
	case line := <-logs:
		if !strings.Contains(line, "config/init") || !strings.Contains(line, "发送失败") {
			t.Fatalf("发送失败日志缺少标记: %q", line)
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("未收到 config/init 发送失败日志")
	}
}

// TestConfigInitSenderWithDebugPath 验证 config/init 与 config/data 下发
// debugLogPath 且不改变配置快照本身。
func TestConfigInitSenderWithDebugPath(t *testing.T) {
	initial := config.Default()
	store, _ := newConfigTestStore(t, initial)
	wantPath := filepath.Join(t.TempDir(), "cfdata-debug.log")
	opts := ConfigHandlerOptions{DebugLogPath: wantPath}
	reg := NewRegistry()
	if err := RegisterConfigHandlersWithOptions(reg, store, opts); err != nil {
		t.Fatalf("注册 config 处理器失败: %v", err)
	}
	ts, _ := startServer(t, Options{
		Registry:  reg,
		OnConnect: ConfigInitSenderWithOptions(store, opts),
	})
	conn := dialWS(t, ts)

	env := readEnvelope(t, conn)
	if env.Type != TypeConfigInit {
		t.Fatalf("首帧 type = %q，期望 %q", env.Type, TypeConfigInit)
	}
	var initPayload configDataPayload
	if err := json.Unmarshal(env.Data, &initPayload); err != nil {
		t.Fatalf("解析 config/init 失败: %v", err)
	}
	if initPayload.DebugLogPath != wantPath {
		t.Fatalf("config/init debugLogPath = %q，期望 %q", initPayload.DebugLogPath, wantPath)
	}

	writeRaw(t, conn, `{"v":2,"type":"config/get","id":"g-path"}`)
	dataEnv := readEnvelope(t, conn)
	var dataPayload configDataPayload
	if err := json.Unmarshal(dataEnv.Data, &dataPayload); err != nil {
		t.Fatalf("解析 config/data 失败: %v", err)
	}
	if dataPayload.DebugLogPath != wantPath {
		t.Fatalf("config/data debugLogPath = %q，期望 %q", dataPayload.DebugLogPath, wantPath)
	}
	if !reflect.DeepEqual(dataPayload.Config, initial) {
		t.Fatalf("配置快照不应受 debugLogPath 影响: %+v", dataPayload.Config)
	}
}

// TestConfigRuntimeDebugCallback 验证 config/save 与 config/reset 在内存生效后
// 按最新 runtime.debug 触发回调（含落盘失败分支），校验失败不触发。
func TestConfigRuntimeDebugCallback(t *testing.T) {
	dir := t.TempDir()
	store := config.NewStore(filepath.Join(dir, "cfdata-config.json"), config.Default())
	var calls []string
	opts := ConfigHandlerOptions{OnRuntimeDebugChange: func(setting string) {
		calls = append(calls, setting)
	}}
	reg := NewRegistry()
	if err := RegisterConfigHandlersWithOptions(reg, store, opts); err != nil {
		t.Fatalf("注册 config 处理器失败: %v", err)
	}
	ts, _ := startServer(t, Options{Registry: reg})
	conn := dialWS(t, ts)

	next := config.Default()
	next.Runtime.Debug = "all"
	sendJSON(t, conn, map[string]any{
		"v": 2, "type": "config/save", "id": "dbg-1", "data": map[string]any{"config": next},
	})
	_ = readEnvelope(t, conn)
	if len(calls) != 1 || calls[0] != "all" {
		t.Fatalf("保存后回调 = %v，期望 [all]", calls)
	}

	invalid := config.Default()
	invalid.Official.Port = 0
	sendJSON(t, conn, map[string]any{
		"v": 2, "type": "config/save", "id": "dbg-2", "data": map[string]any{"config": invalid},
	})
	_ = readEnvelope(t, conn)
	if len(calls) != 1 {
		t.Fatalf("校验失败不应触发回调: %v", calls)
	}

	writeRaw(t, conn, `{"v":2,"type":"config/reset","id":"dbg-3"}`)
	_ = readEnvelope(t, conn)
	if len(calls) != 2 || calls[1] != "false" {
		t.Fatalf("重置后回调 = %v，期望追加 false", calls)
	}

	// 落盘失败但内存已应用时也应触发接线器，保证本次运行生效。
	dirStore := config.NewStore(dir, config.Default())
	persistCalls := 0
	persistReg := NewRegistry()
	if err := RegisterConfigHandlersWithOptions(persistReg, dirStore, ConfigHandlerOptions{
		OnRuntimeDebugChange: func(string) { persistCalls++ },
	}); err != nil {
		t.Fatalf("注册第二组 config 处理器失败: %v", err)
	}
	ts2, _ := startServer(t, Options{Registry: persistReg})
	conn2 := dialWS(t, ts2)
	persistNext := config.Default()
	persistNext.Runtime.Debug = "error"
	sendJSON(t, conn2, map[string]any{
		"v": 2, "type": "config/save", "id": "dbg-4", "data": map[string]any{"config": persistNext},
	})
	_ = readEnvelope(t, conn2)
	if persistCalls != 1 {
		t.Fatalf("落盘失败但内存生效应触发回调，实际 %d 次", persistCalls)
	}
}

// TestConfigSaveBlankDebugDisablesAndCreatesNoFile 验证 config/save 提交空
// runtime.debug 时按关闭处理：回调收到规范化 "false"、Store 落盘为 false，
// 真实 debuglog.Manager 不创建日志文件。
func TestConfigSaveBlankDebugDisablesAndCreatesNoFile(t *testing.T) {
	dir := t.TempDir()
	store := config.NewStore(filepath.Join(dir, "cfdata-config.json"), config.Default())
	logPath := filepath.Join(dir, debuglog.FileName)
	manager := debuglog.NewManager(logPath, io.Discard, nil)
	var calls []string
	opts := ConfigHandlerOptions{OnRuntimeDebugChange: func(setting string) {
		calls = append(calls, setting)
		manager.Reconfigure(setting)
	}}
	reg := NewRegistry()
	if err := RegisterConfigHandlersWithOptions(reg, store, opts); err != nil {
		t.Fatalf("注册 config 处理器失败: %v", err)
	}
	ts, _ := startServer(t, Options{Registry: reg})
	conn := dialWS(t, ts)

	next := config.Default()
	next.Runtime.Debug = ""
	sendJSON(t, conn, map[string]any{
		"v": 2, "type": "config/save", "id": "dbg-blank",
		"data": map[string]any{"config": next},
	})
	env := readEnvelope(t, conn)
	var payload configSavedPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 config/saved 失败: %v", err)
	}
	if !payload.Success {
		t.Fatalf("空 debug 保存应成功: %+v", payload)
	}
	if got := store.Get().Runtime.Debug; got != "false" {
		t.Fatalf("Store runtime.debug = %q，期望 false", got)
	}
	if len(calls) != 1 || calls[0] != "false" {
		t.Fatalf("回调 = %v，期望 [false]", calls)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("空 debug 保存不应创建日志文件: err=%v", err)
	}
	loaded, err := config.Load(filepath.Join(dir, "cfdata-config.json"))
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if loaded.Runtime.Debug != "false" {
		t.Fatalf("磁盘 runtime.debug = %q，期望 false", loaded.Runtime.Debug)
	}
}

// TestConfigRuntimeDebugCallbackSerialized 验证同一注册处理器的并发
// config/save 与 config/reset 被串行化：回调不重叠，且最终回调值始终与 Store
// 最终状态一致（不会出现先写入的 all 回调晚于后写入的 false 完成而反转接线）。
func TestConfigRuntimeDebugCallbackSerialized(t *testing.T) {
	store, _ := newConfigTestStore(t, config.Default())
	var mu sync.Mutex
	active, maxActive := 0, 0
	var calls []string
	opts := ConfigHandlerOptions{OnRuntimeDebugChange: func(setting string) {
		mu.Lock()
		active++
		if active > maxActive {
			maxActive = active
		}
		mu.Unlock()
		if setting == "all" {
			time.Sleep(40 * time.Millisecond)
		}
		mu.Lock()
		calls = append(calls, setting)
		active--
		mu.Unlock()
	}}
	h := newConfigHandler(store, opts)
	save := func(setting string) {
		next := config.Default()
		next.Runtime.Debug = setting
		raw, err := json.Marshal(map[string]any{"config": next})
		if err != nil {
			t.Errorf("构造配置失败: %v", err)
			return
		}
		if err := h.save(context.Background(), nil, Envelope{ID: setting, Data: raw}); err != nil {
			t.Errorf("保存 %s 失败: %v", setting, err)
		}
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		<-start
		save("all")
	}()
	go func() {
		defer wg.Done()
		<-start
		save("false")
	}()
	go func() {
		defer wg.Done()
		<-start
		if err := h.reset(context.Background(), nil, Envelope{ID: "reset"}); err != nil {
			t.Errorf("重置失败: %v", err)
		}
	}()
	close(start)
	wg.Wait()

	mu.Lock()
	gotMax := maxActive
	gotCalls := append([]string(nil), calls...)
	mu.Unlock()
	if gotMax != 1 {
		t.Fatalf("回调并发数 = %d，期望串行 1", gotMax)
	}
	if len(gotCalls) != 3 {
		t.Fatalf("回调次数 = %d，期望 3", len(gotCalls))
	}
	if final := store.Get().Runtime.Debug; gotCalls[len(gotCalls)-1] != final {
		t.Fatalf("最后回调 %q 与 Store 最终状态 %q 不一致: calls=%v", gotCalls[len(gotCalls)-1], final, gotCalls)
	}
}

func TestConfigSendFailureLogged(t *testing.T) {
	store, _ := newConfigTestStore(t, config.Default())
	logf, logs := newLogSink(8)
	_, _, client := captureSingleClient(t, Options{})
	client.closeNow()

	ctx := context.Background()
	if err := handleConfigGet(ctx, client, Envelope{ID: "g-1"}, store, ConfigHandlerOptions{}, logf); err != nil {
		t.Fatalf("get 发送失败不应返回错误: %v", err)
	}

	next := config.Default()
	next.Mode = config.ModeNSB
	nextRaw, err := json.Marshal(map[string]any{"config": next})
	if err != nil {
		t.Fatalf("构造 save 负载失败: %v", err)
	}
	if err := handleConfigSave(ctx, client, Envelope{ID: "s-1", Data: nextRaw}, store, ConfigHandlerOptions{}, logf); err != nil {
		t.Fatalf("save 发送失败不应返回错误: %v", err)
	}
	if err := handleConfigReset(ctx, client, Envelope{ID: "r-1"}, store, ConfigHandlerOptions{}, logf); err != nil {
		t.Fatalf("reset 发送失败不应返回错误: %v", err)
	}

	// nil client 与 nil logf 组合必须安全且静默。
	if err := handleConfigGet(ctx, nil, Envelope{ID: "g-nil"}, store, ConfigHandlerOptions{}, nil); err != nil {
		t.Fatalf("nil client 不应返回错误: %v", err)
	}
	sendConfigSaved(ctx, nil, "s-nil", true, true, "", nil)
	sendConfigResetResult(ctx, nil, "r-nil", newResetResult(true, true, "x"), nil)
	sendEnvelopeLogged(ctx, client, Envelope{V: ProtocolVersion, Type: "test/nolog", ID: "nolog"}, nil)

	for _, want := range []string{TypeConfigData, TypeConfigSaved, TypeConfigResetResult} {
		select {
		case line := <-logs:
			if !strings.Contains(line, want) || !strings.Contains(line, "发送失败") {
				t.Fatalf("发送失败日志缺少 %s: %q", want, line)
			}
		case <-time.After(testWaitTimeout):
			t.Fatalf("未收到 %s 发送失败日志", want)
		}
	}
}

// readLogLine 在超时内读取一条日志，超时即终止测试。
func readLogLine(t *testing.T, logs <-chan string, label string) string {
	t.Helper()
	select {
	case line := <-logs:
		return line
	case <-time.After(testWaitTimeout):
		t.Fatalf("未收到 %s 日志", label)
		return ""
	}
}

// TestConfigHandlersSanitizeLogFields 方法级验证 config_handlers.go 的两处日志
// 调用点：含 \n/\r 与超长内容的 id/type/错误经 sanitizeLogField 处理后，日志
// 不含真实换行且长度有界，防日志注入；并覆盖 logConfigError 的 nil logf 分支。
func TestConfigHandlersSanitizeLogFields(t *testing.T) {
	logf, logs := newLogSink(8)
	_, _, client := captureSingleClient(t, Options{})
	client.closeNow()

	long := strings.Repeat("x", maxLogFieldBytes+40)
	evilID := "id\n\r" + long
	evilType := "test/evil\n" + long

	bound := 3*maxLogFieldBytes + 128
	sendEnvelopeLogged(context.Background(), client, Envelope{V: ProtocolVersion, Type: evilType, ID: evilID}, logf)
	line := readLogLine(t, logs, "sendEnvelopeLogged")
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("sendEnvelopeLogged 日志含未转义换行: %q", line)
	}
	if len(line) > bound {
		t.Fatalf("sendEnvelopeLogged 日志长度 %d 超过上限 %d: %q", len(line), bound, line)
	}

	evilErr := errors.New("boom\n\r" + long)
	logConfigError(logf, TypeConfigSave, evilID, evilErr)
	line = readLogLine(t, logs, "logConfigError")
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("logConfigError 日志含未转义换行: %q", line)
	}
	if len(line) > bound {
		t.Fatalf("logConfigError 日志长度 %d 超过上限 %d: %q", len(line), bound, line)
	}

	// nil logf 必须安全静默，不 panic、不产生日志。
	logConfigError(nil, TypeConfigSave, evilID, evilErr)
}

func TestRegisterConfigHandlersValidation(t *testing.T) {
	store, _ := newConfigTestStore(t, config.Default())
	if err := RegisterConfigHandlers(nil, store, nil); err == nil {
		t.Fatal("nil 注册表应报错")
	}
	if err := RegisterConfigHandlers(NewRegistry(), nil, nil); err == nil {
		t.Fatal("nil Store 应报错")
	}
	if err := RegisterConfigHandlersWithOptions(nil, store, ConfigHandlerOptions{}); err == nil {
		t.Fatal("WithOptions nil 注册表应报错")
	}
	if err := RegisterConfigHandlersWithOptions(NewRegistry(), nil, ConfigHandlerOptions{}); err == nil {
		t.Fatal("WithOptions nil Store 应报错")
	}

	reg := NewRegistry()
	if err := RegisterConfigHandlers(reg, store, nil); err != nil {
		t.Fatalf("首次注册失败: %v", err)
	}
	if err := RegisterConfigHandlers(reg, store, nil); err == nil {
		t.Fatal("重复注册应报错")
	}
}
