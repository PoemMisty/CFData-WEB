package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

// newTestStore 在临时目录构造 Store 并返回 Store、路径与目录。
func newTestStore(t *testing.T, initial File) (*Store, string, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "cfdata-config.json")
	return NewStore(path, initial), path, dir
}

// TestStoreGetReturnsCopy 验证 Get 返回拷贝，修改返回值不影响存储。
func TestStoreGetReturnsCopy(t *testing.T) {
	initial := Default()
	initial.Mode = ModeNSB
	store, _, _ := newTestStore(t, initial)

	got := store.Get()
	if !reflect.DeepEqual(got, initial) {
		t.Fatalf("Get 初始值不一致: got=%+v want=%+v", got, initial)
	}
	got.Mode = ModeOfficial
	got.Output.GitHub.Token = "tampered"
	if again := store.Get(); !reflect.DeepEqual(again, initial) {
		t.Fatalf("修改返回值污染了内部状态: %+v", again)
	}
}

// TestStoreGetClonesExportPointers 验证 Get 深拷贝 Export 的三个指针字段。
func TestStoreGetClonesExportPointers(t *testing.T) {
	initial := Default()
	latency := 50
	loss := 10.0
	speed := 2.5
	initial.Output.Export.LatencyMax = &latency
	initial.Output.Export.LossMax = &loss
	initial.Output.Export.SpeedMin = &speed
	store, _, _ := newTestStore(t, initial)

	got := store.Get()
	*got.Output.Export.LatencyMax = 999
	*got.Output.Export.LossMax = 99.0
	*got.Output.Export.SpeedMin = 88.0
	got.Output.Export.LatencyMax = nil

	again := store.Get()
	if again.Output.Export.LatencyMax == nil || *again.Output.Export.LatencyMax != 50 ||
		again.Output.Export.LossMax == nil || *again.Output.Export.LossMax != 10 ||
		again.Output.Export.SpeedMin == nil || *again.Output.Export.SpeedMin != 2.5 {
		t.Fatalf("Get 未深拷贝指针字段: %+v", again.Output.Export)
	}
}

// TestStoreSaveClonesExportPointers 验证 Save 后修改入参指针不影响存储。
func TestStoreSaveClonesExportPointers(t *testing.T) {
	store, _, _ := newTestStore(t, Default())
	next := Default()
	latency := 30
	next.Output.Export.LatencyMax = &latency
	if err := store.Save(next); err != nil {
		t.Fatalf("Save 失败: %v", err)
	}
	*next.Output.Export.LatencyMax = 999
	if got := store.Get(); got.Output.Export.LatencyMax == nil || *got.Output.Export.LatencyMax != 30 {
		t.Fatalf("Save 未克隆指针字段: %+v", got.Output.Export.LatencyMax)
	}
}

// TestStoreSaveWritesAndUpdates 验证 Save 会强制 schema、落盘并更新内存。
func TestStoreSaveWritesAndUpdates(t *testing.T) {
	store, path, _ := newTestStore(t, Default())

	next := Default()
	next.Mode = ModeNSB
	next.Official.Port = 8443
	next.Schema = 999 // 应被强制回 SchemaVersion
	if err := store.Save(next); err != nil {
		t.Fatalf("Save 失败: %v", err)
	}

	next.Schema = SchemaVersion
	if got := store.Get(); !reflect.DeepEqual(got, next) {
		t.Fatalf("内存未更新: got=%+v want=%+v", got, next)
	}
	// 从磁盘读回应与内存一致，证明原子落盘内容正确。
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if !reflect.DeepEqual(loaded, next) {
		t.Fatalf("磁盘内容与期望不一致: got=%+v want=%+v", loaded, next)
	}
	if loaded.Schema != SchemaVersion {
		t.Fatalf("schema = %d，期望 %d", loaded.Schema, SchemaVersion)
	}
}

// TestStoreSaveNormalizesBlankDebugToFalse 验证保存空/空白 runtime.debug 时归一化
// 为 "false" 落盘并写入内存，避免运行期误启用而重启后关闭的不一致。
func TestStoreSaveNormalizesBlankDebugToFalse(t *testing.T) {
	for _, blank := range []string{"", "   "} {
		store, path, _ := newTestStore(t, Default())
		next := Default()
		next.Mode = ModeNSB
		next.Runtime.Debug = blank
		if err := store.Save(next); err != nil {
			t.Fatalf("Save(%q) 失败: %v", blank, err)
		}
		if got := store.Get().Runtime.Debug; got != "false" {
			t.Fatalf("内存 runtime.debug = %q，期望 false", got)
		}
		loaded, err := Load(path)
		if err != nil {
			t.Fatalf("Load 失败: %v", err)
		}
		if loaded.Runtime.Debug != "false" {
			t.Fatalf("磁盘 runtime.debug = %q，期望 false", loaded.Runtime.Debug)
		}
	}
}

// TestStoreSaveValidationFailureKeepsMemory 验证校验失败不改内存、不改磁盘。
func TestStoreSaveValidationFailureKeepsMemory(t *testing.T) {
	initial := Default()
	initial.Mode = ModeNSB
	store, path, _ := newTestStore(t, initial)
	// 先写入一份有效配置，作为“磁盘旧值”基线。
	if err := store.Save(initial); err != nil {
		t.Fatalf("初始 Save 失败: %v", err)
	}

	invalid := initial
	invalid.Official.Port = 0 // Validate 要求 13 个官方端口之一
	if err := store.Save(invalid); err == nil {
		t.Fatal("非法配置应保存失败")
	}
	if got := store.Get(); !reflect.DeepEqual(got, initial) {
		t.Fatalf("校验失败后内存被修改: %+v", got)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if !reflect.DeepEqual(loaded, initial) {
		t.Fatalf("校验失败后磁盘被修改: %+v", loaded)
	}
}

// TestStoreSaveWriteFailureStillAppliesMemory 验证落盘失败时仍更新内存，并返回
// 包装 ErrPersistFailed 的错误（已应用、未持久化）。
func TestStoreSaveWriteFailureStillAppliesMemory(t *testing.T) {
	// 把配置路径指向一个已存在目录，Save 的 Rename 会失败。
	initial := Default()
	initial.Mode = ModeNSB
	dir := t.TempDir()
	store := NewStore(dir, initial)

	next := Default()
	next.Mode = ModeNSB
	next.Official.Port = 8443
	err := store.Save(next)
	if err == nil {
		t.Fatal("目标路径为目录时应落盘失败")
	}
	if !errors.Is(err, ErrPersistFailed) {
		t.Fatalf("落盘失败应包装 ErrPersistFailed，实际: %v", err)
	}
	// 校验已通过，落盘失败也必须让新配置在内存生效。
	next.Schema = SchemaVersion
	if got := store.Get(); !reflect.DeepEqual(got, next) {
		t.Fatalf("落盘失败后内存未更新: got=%+v want=%+v", got, next)
	}
}

// TestStoreResetPreservesGitHubCredentials 验证 Reset 保留 token/tokenFile、
// 其余回默认、落盘一致，且不删除既有 .bak 备份。
func TestStoreResetPreservesGitHubCredentials(t *testing.T) {
	initial := Default()
	initial.Mode = ModeNSB
	initial.Official.Port = 8443
	initial.Output.GitHub.Token = "ghp-secret"
	initial.Output.GitHub.TokenFile = "/tmp/token.txt"
	store, path, _ := newTestStore(t, initial)
	if err := store.Save(initial); err != nil {
		t.Fatalf("初始 Save 失败: %v", err)
	}

	// 预置迁移备份，Reset 不应删除或改写它。
	bakPath := path + ".bak"
	bakContent := []byte("legacy config backup")
	if err := os.WriteFile(bakPath, bakContent, 0o600); err != nil {
		t.Fatalf("写入 .bak 失败: %v", err)
	}

	reset, err := store.Reset()
	if err != nil {
		t.Fatalf("Reset 失败: %v", err)
	}

	want := Default()
	want.Output.GitHub.Token = initial.Output.GitHub.Token
	want.Output.GitHub.TokenFile = initial.Output.GitHub.TokenFile
	if !reflect.DeepEqual(reset, want) {
		t.Fatalf("Reset 返回值不一致:\n got=%+v\nwant=%+v", reset, want)
	}
	if got := store.Get(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Reset 后内存不一致:\n got=%+v\nwant=%+v", got, want)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if !reflect.DeepEqual(loaded, want) {
		t.Fatalf("Reset 后磁盘不一致:\n got=%+v\nwant=%+v", loaded, want)
	}

	if _, err := os.Stat(bakPath); err != nil {
		t.Fatalf(".bak 备份应保留: %v", err)
	}
	gotBak, err := os.ReadFile(bakPath)
	if err != nil {
		t.Fatalf("读取 .bak 失败: %v", err)
	}
	if string(gotBak) != string(bakContent) {
		t.Fatalf(".bak 内容被改写: %q", gotBak)
	}
}

// TestStoreResetWriteFailureStillAppliesMemory 验证 Reset 落盘失败时仍更新内存，
// 返回重置后的配置与包装 ErrPersistFailed 的错误（已应用、未持久化）。
func TestStoreResetWriteFailureStillAppliesMemory(t *testing.T) {
	initial := Default()
	initial.Mode = ModeNSB
	initial.Output.GitHub.Token = "ghp-secret"
	initial.Output.GitHub.TokenFile = "/tmp/token.txt"
	dir := t.TempDir()
	store := NewStore(dir, initial) // 路径是目录，落盘必失败

	reset, err := store.Reset()
	if err == nil {
		t.Fatal("目标路径为目录时 Reset 应失败")
	}
	if !errors.Is(err, ErrPersistFailed) {
		t.Fatalf("Reset 落盘失败应包装 ErrPersistFailed，实际: %v", err)
	}
	// 返回值与内存都应是“重置后实际生效”的配置（凭据保留）。
	want := Default()
	want.Output.GitHub.Token = initial.Output.GitHub.Token
	want.Output.GitHub.TokenFile = initial.Output.GitHub.TokenFile
	if !reflect.DeepEqual(reset, want) {
		t.Fatalf("Reset 失败应返回已生效配置:\n got=%+v\nwant=%+v", reset, want)
	}
	if got := store.Get(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Reset 落盘失败后内存未更新:\n got=%+v\nwant=%+v", got, want)
	}
}

// TestStoreConcurrentSaveGet 在 -race 下并发执行 Save 与 Get，验证互斥且无竞争。
func TestStoreConcurrentSaveGet(t *testing.T) {
	store, path, _ := newTestStore(t, Default())

	variants := []File{Default(), Default(), Default()}
	variants[0].Mode = ModeOfficial
	variants[1].Mode = ModeNSB
	variants[2].Mode = ModeNSB
	variants[2].Official.Port = 8443

	const rounds = 40
	var wg sync.WaitGroup
	for i := 0; i < rounds; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			if err := store.Save(variants[i%len(variants)]); err != nil {
				t.Errorf("并发 Save 失败: %v", err)
			}
		}(i)
		go func() {
			defer wg.Done()
			got := store.Get()
			if got.Schema != SchemaVersion {
				t.Errorf("并发 Get 读到非法 schema: %d", got.Schema)
			}
		}()
	}
	wg.Wait()

	// 结束后磁盘与内存必须一致（最后一次成功 Save 的完整结果）。
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if !reflect.DeepEqual(loaded, store.Get()) {
		t.Fatalf("并发后内存与磁盘不一致: mem=%+v disk=%+v", store.Get(), loaded)
	}
}
