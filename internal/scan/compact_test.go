package scan

import (
	"context"
	"errors"
	"math/rand"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// compactFakeAddr 是测试用 net.Addr。
type compactFakeAddr struct{}

// Network 返回固定网络名。
func (compactFakeAddr) Network() string { return "tcp" }

// String 返回固定地址文本。
func (compactFakeAddr) String() string { return "compact-fake" }

// compactFakeConn 是测试用 net.Conn，仅用于让拨号成功并关闭。
type compactFakeConn struct{}

// Read 始终返回 EOF。
func (compactFakeConn) Read([]byte) (int, error) { return 0, errors.New("no data") }

// Write 丢弃数据并报告成功。
func (compactFakeConn) Write(p []byte) (int, error) { return len(p), nil }

// Close 无副作用。
func (compactFakeConn) Close() error { return nil }

// LocalAddr 返回固定地址。
func (compactFakeConn) LocalAddr() net.Addr { return compactFakeAddr{} }

// RemoteAddr 返回固定地址。
func (compactFakeConn) RemoteAddr() net.Addr { return compactFakeAddr{} }

// SetDeadline 忽略截止时间。
func (compactFakeConn) SetDeadline(time.Time) error { return nil }

// SetReadDeadline 忽略读截止时间。
func (compactFakeConn) SetReadDeadline(time.Time) error { return nil }

// SetWriteDeadline 忽略写截止时间。
func (compactFakeConn) SetWriteDeadline(time.Time) error { return nil }

// errSource 是固定返回错误的 Source，用于验证错误传播。
type errSource struct{ err error }

// Load 返回预设错误。
func (s errSource) Load(context.Context) ([]byte, error) { return nil, s.err }

// TestRunCompactIPv4HitAndSort 验证裸 IP/多前缀归并、单轮命中、排序与回调。
func TestRunCompactIPv4HitAndSort(t *testing.T) {
	content := "10.0.0.0/22\n172.16.9.9\n192.168.7.0/24\n10.0.2.123\n"
	var (
		hitCount    atomic.Int32
		progressMu  sync.Mutex
		lastPass    int
		lastFound   int
		progressCnt int
	)
	res, err := RunCompactIPv4(context.Background(), CompactOptions{
		Source:  BytesSource([]byte(content)),
		Threads: 4,
		Rand:    rand.New(rand.NewSource(42)),
		dial: func(context.Context, string, string) (net.Conn, error) {
			return compactFakeConn{}, nil
		},
		OnHit: func(pass int, ip string) {
			if pass != 1 {
				t.Errorf("OnHit pass = %d, want 1", pass)
			}
			if ip == "" {
				t.Errorf("OnHit ip 为空")
			}
			hitCount.Add(1)
		},
		OnProgress: func(pass, done, total, found int) {
			progressMu.Lock()
			progressCnt++
			lastPass, lastFound = pass, found
			progressMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("RunCompactIPv4 失败: %v", err)
	}
	want := []string{
		"10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24",
		"172.16.9.0/24", "192.168.7.0/24",
	}
	if !reflect.DeepEqual(res.Subnets, want) {
		t.Fatalf("Subnets = %v, want %v", res.Subnets, want)
	}
	if res.Rounds != 1 {
		t.Fatalf("Rounds = %d, want 1", res.Rounds)
	}
	if got := hitCount.Load(); got != int32(len(want)) {
		t.Fatalf("命中数 = %d, want %d", got, len(want))
	}
	progressMu.Lock()
	defer progressMu.Unlock()
	if progressCnt == 0 || lastPass != 1 || lastFound != len(want) {
		t.Fatalf("进度异常: cnt=%d pass=%d found=%d", progressCnt, lastPass, lastFound)
	}
}

// TestRunCompactIPv4EmptyRounds 验证全部失败时按默认空轮阈值停止且无命中。
func TestRunCompactIPv4EmptyRounds(t *testing.T) {
	res, err := RunCompactIPv4(context.Background(), CompactOptions{
		Source: BytesSource([]byte("203.0.113.0/24")),
		dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("refused")
		},
	})
	if err != nil {
		t.Fatalf("RunCompactIPv4 失败: %v", err)
	}
	if res.Rounds != defaultCompactMaxEmptyRounds {
		t.Fatalf("Rounds = %d, want %d", res.Rounds, defaultCompactMaxEmptyRounds)
	}
	if len(res.Subnets) != 0 {
		t.Fatalf("Subnets = %v, want 空", res.Subnets)
	}
}

// TestRunCompactIPv4HitResetsEmpty 验证命中后空轮计数清零并继续。
func TestRunCompactIPv4HitResetsEmpty(t *testing.T) {
	var calls atomic.Int32
	res, err := RunCompactIPv4(context.Background(), CompactOptions{
		Source:  BytesSource([]byte("198.51.100.0/24")),
		Threads: 1,
		dial: func(context.Context, string, string) (net.Conn, error) {
			if calls.Add(1) == 1 {
				return nil, errors.New("refused")
			}
			return compactFakeConn{}, nil
		},
	})
	if err != nil {
		t.Fatalf("RunCompactIPv4 失败: %v", err)
	}
	if res.Rounds != 2 {
		t.Fatalf("Rounds = %d, want 2", res.Rounds)
	}
	want := []string{"198.51.100.0/24"}
	if !reflect.DeepEqual(res.Subnets, want) {
		t.Fatalf("Subnets = %v, want %v", res.Subnets, want)
	}
}

// TestRunCompactIPv4Cancel 验证运行中取消返回 ctx.Err 且不 panic。
func TestRunCompactIPv4Cancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	res, err := RunCompactIPv4(ctx, CompactOptions{
		Source:  BytesSource([]byte("10.0.0.0/16")),
		Threads: 1,
		dial: func(context.Context, string, string) (net.Conn, error) {
			return compactFakeConn{}, nil
		},
		OnProgress: func(_, done, _, _ int) {
			if done == 1 {
				cancel()
			}
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
	if len(res.Subnets) > 256 {
		t.Fatalf("取消后保留子网数异常: %d", len(res.Subnets))
	}
}

// TestRunCompactIPv4SourceErrors 验证 Source 错误传播与空输入。
func TestRunCompactIPv4SourceErrors(t *testing.T) {
	sentinel := errors.New("source boom")
	if _, err := RunCompactIPv4(context.Background(), CompactOptions{Source: errSource{err: sentinel}}); !errors.Is(err, sentinel) {
		t.Fatalf("错误 = %v, want %v", err, sentinel)
	}
	res, err := RunCompactIPv4(context.Background(), CompactOptions{Source: BytesSource(nil)})
	if err != nil {
		t.Fatalf("空输入应返回 nil 错误，实际 %v", err)
	}
	if len(res.Subnets) != 0 || res.Rounds != 0 {
		t.Fatalf("空输入结果异常: %+v", res)
	}
	if _, err := RunCompactIPv4(context.Background(), CompactOptions{}); err == nil {
		t.Fatal("nil Source 应返回错误")
	}
}

// TestCompactOctetExhaustion 验证末位用尽时不再生成 IP 且不越界。
func TestCompactOctetExhaustion(t *testing.T) {
	full := &compactSubnetState{subnet: "10.0.0.0/24", usedIPs: make(map[int]bool, 256)}
	for i := 0; i < 256; i++ {
		full.usedIPs[i] = true
	}
	states := map[string]*compactSubnetState{full.subnet: full}
	if pending := collectPendingSubnets(states); len(pending) != 0 {
		t.Fatalf("满末位子网不应 pending: %v", pending)
	}
	if got := generateOneIPPerPendingSubnet([]*compactSubnetState{full}, rand.New(rand.NewSource(1))); len(got) != 0 {
		t.Fatalf("满末位子网不应生成 IP: %v", got)
	}
	if len(full.usedIPs) != 256 {
		t.Fatalf("usedIPs 长度变化: %d", len(full.usedIPs))
	}

	almost := &compactSubnetState{subnet: "10.0.1.0/24", usedIPs: make(map[int]bool, 256)}
	for i := 0; i < 255; i++ {
		almost.usedIPs[i] = true
	}
	got := generateOneIPPerPendingSubnet([]*compactSubnetState{almost}, rand.New(rand.NewSource(1)))
	if len(got) != 1 {
		t.Fatalf("剩余末位应生成 1 个 IP，实际 %v", got)
	}
	if len(almost.usedIPs) != 256 {
		t.Fatalf("usedIPs 应补满 256，实际 %d", len(almost.usedIPs))
	}
	if got[0] != "10.0.1.255" {
		t.Fatalf("唯一剩余末位应为 255，实际 %q", got[0])
	}
}

// TestRunCompactIPv4Deterministic 验证同输入同种子结果一致。
func TestRunCompactIPv4Deterministic(t *testing.T) {
	run := func() CompactResult {
		res, err := RunCompactIPv4(context.Background(), CompactOptions{
			Source:  BytesSource([]byte("10.1.0.0/23\n10.1.5.7\n")),
			Threads: 8,
			Rand:    rand.New(rand.NewSource(7)),
			dial: func(context.Context, string, string) (net.Conn, error) {
				return compactFakeConn{}, nil
			},
		})
		if err != nil {
			t.Fatalf("RunCompactIPv4 失败: %v", err)
		}
		return res
	}
	first, second := run(), run()
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("结果不确定: %+v vs %+v", first, second)
	}
}
