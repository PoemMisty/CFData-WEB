package ws

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/task"
)

// recordedTypes 返回捕获器已记录的信封类型列表（读取时加锁）。
//
// 仅用于测试断言广播集合，不改变被测代码路径。
func recordedTypes(b *recordingBroadcaster) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, 0, len(b.envs))
	for _, env := range b.envs {
		out = append(out, env.Type)
	}
	return out
}

// TestNamespaceForMode 覆盖白名单全部模式与未知模式。
func TestNamespaceForMode(t *testing.T) {
	cases := map[string]string{
		"official": "official",
		"nsb":      "nsb",
		"compact":  "compact",
		"reallink": "reallink",
		"speed":    "speed",
		"":         "",
		"custom":   "",
		"Official": "",
	}
	for mode, want := range cases {
		if got := namespaceForMode(mode); got != want {
			t.Fatalf("namespaceForMode(%q) = %q，期望 %q", mode, got, want)
		}
	}
}

// TestTaskControllerNamespaceEvents 验证任务快照/结束同时广播 task/* 与命名空间事件。
func TestTaskControllerNamespaceEvents(t *testing.T) {
	for _, mode := range []string{"official", "speed"} {
		t.Run(mode, func(t *testing.T) {
			b := newRecordingBroadcaster(64)
			ctrl := NewTaskController(nil, b, nil, nil)
			release := make(chan struct{})
			if !ctrl.Start(context.Background(), "命名空间任务", mode, nil, func(context.Context, *task.Session) {
				<-release
			}) {
				t.Fatal("Start 应成功")
			}

			progressEnv := b.waitType(t, mode+"/progress")
			var progress taskSnapshotPayload
			if err := json.Unmarshal(progressEnv.Data, &progress); err != nil {
				t.Fatalf("解析 %s/progress 失败: %v", mode, err)
			}
			if progress.Snapshot.Mode != mode {
				t.Fatalf("progress mode = %q，期望 %q", progress.Snapshot.Mode, mode)
			}

			close(release)
			envs := b.waitTypes(t, TypeTaskEnded, mode+"/complete")
			if envs[TypeTaskEnded].ID != "" || envs[mode+"/complete"].ID != "" {
				t.Fatal("命名空间事件应使用空 id")
			}
			var ended taskEndedPayload
			if err := json.Unmarshal(envs[TypeTaskEnded].Data, &ended); err != nil {
				t.Fatalf("解析 task/ended 失败: %v", err)
			}
			var complete taskEndedPayload
			if err := json.Unmarshal(envs[mode+"/complete"].Data, &complete); err != nil {
				t.Fatalf("解析 %s/complete 失败: %v", mode, err)
			}
			if ended.Outcome != task.OutcomeComplete.String() || complete.Outcome != ended.Outcome {
				t.Fatalf("outcome 不一致: ended=%q complete=%q", ended.Outcome, complete.Outcome)
			}
			// 双事件负载一致：前端按 startedAt|outcome 去重必须拿到同一键。
			if !ended.Snapshot.StartedAt.Equal(complete.Snapshot.StartedAt) {
				t.Fatalf("startedAt 不一致: ended=%v complete=%v", ended.Snapshot.StartedAt, complete.Snapshot.StartedAt)
			}
			waitManagerIdle(t, ctrl.manager)
		})
	}
}

// TestTaskControllerUnknownModeSingleBroadcast 验证未知 mode 只广播 task/*。
func TestTaskControllerUnknownModeSingleBroadcast(t *testing.T) {
	b := newRecordingBroadcaster(64)
	ctrl := NewTaskController(nil, b, nil, nil)
	release := make(chan struct{})
	if !ctrl.Start(context.Background(), "未知模式", "custom", nil, func(context.Context, *task.Session) {
		<-release
	}) {
		t.Fatal("Start 应成功")
	}
	b.waitType(t, TypeTaskSnapshot)
	close(release)
	b.waitType(t, TypeTaskEnded)
	// 所有快照广播都在 task/ended 之前完成；未知 mode 不应产生任何命名空间事件。
	for _, typ := range recordedTypes(b) {
		if strings.HasSuffix(typ, "/progress") || strings.HasSuffix(typ, "/complete") {
			t.Fatalf("未知 mode 不应广播命名空间事件，实际收到 %q", typ)
		}
	}
	waitManagerIdle(t, ctrl.manager)
}

// TestTaskControllerConcurrentNamespaceEvents 在 -race 下验证双广播与并发停止。
func TestTaskControllerConcurrentNamespaceEvents(t *testing.T) {
	b := newRecordingBroadcaster(512)
	ctrl := NewTaskController(nil, b, nil, nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctrl.Start(context.Background(), "并发", "official", nil, func(ctx context.Context, _ *task.Session) {
				<-ctx.Done()
			})
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctrl.Stop(true)
		}()
	}
	wg.Wait()
	ctrl.Stop(true)
	waitManagerIdle(t, ctrl.manager)

	// 基于 envs 记录等待至少一次 task/ended，替代旧的 b.ch + 2s 轮询。
	b.waitType(t, TypeTaskEnded)
}
