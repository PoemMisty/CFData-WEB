package ws

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/PoemMisty/CFData-WEB/internal/config"
)

// TestServerAcceptsLargeNSBPayload 验证 4 MiB 的 nsb/start.mixed 能通过 64 MiB 单帧
// 读取上限到达处理器（不被 1009 断开），且连接在之后仍可继续收发。
func TestServerAcceptsLargeNSBPayload(t *testing.T) {
	received := make(chan int, 2)
	reg := NewRegistry()
	if err := reg.Register(TypeNSBStart, func(_ context.Context, _ *Client, env Envelope) error {
		var payload struct {
			Config struct {
				NSB struct {
					Mixed string `json:"mixed"`
				} `json:"nsb"`
			} `json:"config"`
		}
		if err := json.Unmarshal(env.Data, &payload); err != nil {
			return err
		}
		received <- len(payload.Config.NSB.Mixed)
		return nil
	}); err != nil {
		t.Fatalf("注册处理器失败: %v", err)
	}
	ts, _ := startServer(t, Options{Registry: reg})
	conn := dialWS(t, ts)

	mixed := strings.Repeat("1.1.1.1\n", (4<<20)/8)
	writeNSBLargePayload(t, conn, mixed)
	select {
	case n := <-received:
		if n != len(mixed) {
			t.Fatalf("mixed 长度 = %d, want %d", n, len(mixed))
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("处理器未收到大负载（可能被 1009 断开）")
	}

	// 再次发送一条较小的消息，证明连接在大帧之后仍然可用。
	writeNSBLargePayload(t, conn, "2.2.2.2")
	select {
	case <-received:
	case <-time.After(testWaitTimeout):
		t.Fatal("大帧后连接应仍可用")
	}
}

// TestServerNSBPayloadJSONEscapedBeyond16MiB 验证原始文本 ≤8 MiB、但 JSON 转义后
// 单帧超过旧 16 MiB、仍小于 64 MiB 时能到达处理器而不被 1009 断开。
//
// 使用 3 MiB 的 U+0000：JSON 编码为 `\u0000`（每字节 6 字符），帧约 18 MiB，
// 恰好落在 16 MiB～64 MiB 区间，既证明转义膨胀，又避免构造接近 64 MiB 的慢测。
func TestServerNSBPayloadJSONEscapedBeyond16MiB(t *testing.T) {
	received := make(chan int, 2)
	reg := NewRegistry()
	if err := reg.Register(TypeNSBStart, func(_ context.Context, _ *Client, env Envelope) error {
		var payload struct {
			Config struct {
				NSB struct {
					Mixed string `json:"mixed"`
				} `json:"nsb"`
			} `json:"config"`
		}
		if err := json.Unmarshal(env.Data, &payload); err != nil {
			return err
		}
		received <- len(payload.Config.NSB.Mixed)
		return nil
	}); err != nil {
		t.Fatalf("注册处理器失败: %v", err)
	}
	ts, _ := startServer(t, Options{Registry: reg})
	conn := dialWS(t, ts)

	mixed := strings.Repeat("\x00", 3<<20)
	writeNSBLargePayload(t, conn, mixed)
	select {
	case n := <-received:
		if n != len(mixed) {
			t.Fatalf("mixed 长度 = %d, want %d", n, len(mixed))
		}
	case <-time.After(nsbReadBudget):
		t.Fatal("转义膨胀帧未到达处理器（可能被 1009 断开）")
	}

	// 连接在转义大帧之后仍可用。
	writeNSBLargePayload(t, conn, "2.2.2.2")
	select {
	case <-received:
	case <-time.After(testWaitTimeout):
		t.Fatal("大帧后连接应仍可用")
	}
}

// nsbReadBudget 是 NSB 超限大帧用例等待下行事件/写入大帧的等待上限。
//
// 大帧（mixed 经 JSON 转义后十余 MiB）在 `-race` 与 CI/并行高负载下服务端解码、
// 校验与广播明显变慢，原 15s/30s 接收预算及 10s 写入预算在 4 vCPU 的
// `go test -race ./...` 中偶发超时（非 race 恒通过、断言本身正确）。统一取 60s
// 保留完整断言，同时远小于 `go test` 默认 10 分钟包超时；该裕量只放宽等待，
// 不改变被测行为。
const nsbReadBudget = 60 * time.Second

// TestServerNSBMixedTooLargeReadable 验证超过 8 MiB 的 mixed 经真实 nsb/start
// 处理器返回可读 system/log，且连接不被断开（单帧仍小于 64 MiB 读取上限）。
func TestServerNSBMixedTooLargeReadable(t *testing.T) {
	env := newNSBTestEnv(t)
	reg := NewRegistry()
	if err := env.handlers.register(reg); err != nil {
		t.Fatalf("注册 nsb 处理器失败: %v", err)
	}
	ts, server := startServer(t, Options{Registry: reg})
	// 让日志与任务事件经真实 Server 广播到 WS 客户端。
	env.handlers.logs.broadcaster = server
	env.handlers.ctrl.broadcaster = server
	conn := dialWS(t, ts)

	oversized := strings.Repeat("1.1.1.1\n", (config.NSBMixedMaxBytes/8)+1)
	writeNSBLargePayload(t, conn, oversized)
	// 使用含 `-race` 余量的等待预算，避免大帧解码慢导致偶发超时（断言不变）。
	envs := readEnvelopesUntilTimeout(t, conn, nsbReadBudget, TypeSystemLog, TypeNSBStartFailed)
	var entry LogEntry
	if err := json.Unmarshal(envs[TypeSystemLog].Data, &entry); err != nil {
		t.Fatalf("解析 system/log 失败: %v", err)
	}
	if entry.Level != LogLevelError || entry.Message != nsbValidateMessage {
		t.Fatalf("超限 mixed 应返回可读校验失败日志: %+v", entry)
	}
	var failed nsbStartFailedPayload
	if err := json.Unmarshal(envs[TypeNSBStartFailed].Data, &failed); err != nil {
		t.Fatalf("解析 nsb/start_failed 失败: %v", err)
	}
	if failed.Message != nsbValidateMessage || envs[TypeNSBStartFailed].ID != "" {
		t.Fatalf("超限 mixed 广播事件异常: payload=%+v id=%q", failed, envs[TypeNSBStartFailed].ID)
	}

	// 连接仍然可用：发送未知类型应回 system/error 而非直接断开。
	writeRaw(t, conn, `{"v":2,"type":"unknown/type","id":"probe","data":{}}`)
	readEnvelopesUntilTimeout(t, conn, nsbReadBudget, TypeSystemError)
}

// writeNSBLargePayload 构造并发送一条 nsb/start 大负载（mixed 为给定文本）。
func writeNSBLargePayload(t *testing.T, conn *websocket.Conn, mixed string) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"v":    ProtocolVersion,
		"type": TypeNSBStart,
		"data": map[string]any{"config": map[string]any{"nsb": map[string]any{"mixed": mixed}}},
	})
	if err != nil {
		t.Fatalf("构造负载失败: %v", err)
	}
	// 大帧写入在 -race 高负载下同样可能超过原 10s，复用 60s 等待预算（仅放宽等待，
	// 不改变断言）。
	ctx, cancel := context.WithTimeout(context.Background(), nsbReadBudget)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, raw); err != nil {
		t.Fatalf("写入大负载失败: %v", err)
	}
}
