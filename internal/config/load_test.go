package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestLoadOrCreateCreateFailed 验证“父路径是普通文件”导致创建失败时返回
// ErrCreateFailed，供调用方降级为内存默认配置。
//
// 采用父路径为普通文件而非 chmod 目录：测试常以 root 运行，root 会绕过目录
// 权限，fixture 无法模拟不可写目录。
func TestLoadOrCreateCreateFailed(t *testing.T) {
	dir := t.TempDir()
	notDir := filepath.Join(dir, "notadir")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatalf("写入父路径文件失败: %v", err)
	}
	path := filepath.Join(notDir, "cfdata-config.json")

	got, created, err := LoadOrCreate(path)
	if err == nil {
		t.Fatal("父路径是普通文件时应创建失败")
	}
	if !errors.Is(err, ErrCreateFailed) {
		t.Fatalf("创建失败应包装 ErrCreateFailed，实际: %v", err)
	}
	if created {
		t.Fatal("创建失败时不应返回 created=true")
	}
	if got != (File{}) {
		t.Fatalf("创建失败应返回零值 File，实际 %+v", got)
	}
}

// TestLoadOrCreateParentNotTraversable 验证父目录不可遍历（stat 返回 EACCES/EPERM）
// 时不会强退，而是进入创建流程并返回包装 ErrCreateFailed 的错误，供调用方降级。
//
// root 会绕过目录权限，无法用 chmod 模拟不可遍历，因此以 root 运行时跳过。
func TestLoadOrCreateParentNotTraversable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 会绕过目录权限")
	}
	dir := t.TempDir()
	private := filepath.Join(dir, "private")
	if err := os.MkdirAll(private, 0o700); err != nil {
		t.Fatalf("创建私有目录失败: %v", err)
	}
	if err := os.Chmod(private, 0o000); err != nil {
		t.Fatalf("设置私有目录权限失败: %v", err)
	}
	// 恢复权限供 t.TempDir 清理，否则非 root 下可能无法删除。
	t.Cleanup(func() { _ = os.Chmod(private, 0o700) })
	path := filepath.Join(private, "cfdata-config.json")

	got, created, err := LoadOrCreate(path)
	if err == nil {
		t.Fatal("父目录不可遍历时创建应失败")
	}
	if !errors.Is(err, ErrCreateFailed) {
		t.Fatalf("父目录不可遍历应包装 ErrCreateFailed，实际: %v", err)
	}
	if created {
		t.Fatal("创建失败时不应返回 created=true")
	}
	if got != (File{}) {
		t.Fatalf("创建失败应返回零值 File，实际 %+v", got)
	}
}

// TestLoadOrCreateExistingCorruptNotCreateFailed 验证已存在但损坏的配置返回解析
// 错误，不会被包装成 ErrCreateFailed（否则会被误降级为默认配置）。
func TestLoadOrCreateExistingCorruptNotCreateFailed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfdata-config.json")
	if err := os.WriteFile(path, []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("写入损坏配置失败: %v", err)
	}

	_, created, err := LoadOrCreate(path)
	if err == nil {
		t.Fatal("损坏配置应返回错误")
	}
	if errors.Is(err, ErrCreateFailed) {
		t.Fatalf("已有配置的解析错误不应包装 ErrCreateFailed: %v", err)
	}
	if created {
		t.Fatal("已有配置不应返回 created=true")
	}
}

// TestWriteDefaultAtomicEEXISTCorrupt 验证并发创建竞争（os.Link 返回 EEXIST）后
// 只读回读失败时返回包装 errCreatedByPeerLoadFailed 的错误，且绝不覆盖原文件。
//
// 通过预置一个损坏的最终路径直接触发 writeDefaultAtomic 的 EEXIST 分支：Link 因
// 目标已存在失败，随后的 Load 因内容非法失败。断言文件内容保持损坏原样，证明未发生
// 覆盖。同包测试可直接调用未导出的 writeDefaultAtomic。
func TestWriteDefaultAtomicEEXISTCorrupt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfdata-config.json")
	const corrupt = "{not-json"
	if err := os.WriteFile(path, []byte(corrupt), 0o600); err != nil {
		t.Fatalf("预置损坏配置失败: %v", err)
	}

	_, created, err := writeDefaultAtomic(path, dir)
	if err == nil {
		t.Fatal("并发创建后回读损坏配置应返回错误")
	}
	if !errors.Is(err, errCreatedByPeerLoadFailed) {
		t.Fatalf("应包装 errCreatedByPeerLoadFailed，实际: %v", err)
	}
	if created {
		t.Fatal("回读已有配置不应返回 created=true")
	}
	got, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("读回原文件失败: %v", readErr)
	}
	if string(got) != corrupt {
		t.Fatalf("原文件被覆盖，期望 %q，实际 %q", corrupt, string(got))
	}
}

// TestLoadOrCreatePeerCorruptNotCreateFailed 覆盖 LoadOrCreate 中“并发创建后发现
// 目标已存在、但只读加载该已有文件失败”的再分支（对应 load.go:114-116）。
//
// fixture 采用指向自身的符号链接环：os.Stat(p) 因 ELOOP 失败，使流程进入创建；
// os.Link(tmp, p) 因目标目录项已存在返回 EEXIST，转入只读回读；Load(p) 打开符号
// 链接环再次返回 ELOOP，最终得到 errCreatedByPeerLoadFailed。断言该错误不包装
// ErrCreateFailed（不会被调用方误降级为内存默认配置），且 created=false。
func TestLoadOrCreatePeerCorruptNotCreateFailed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfdata-config.json")
	// 自指符号链接：stat 与 read 均因 ELOOP 失败，同时目录项存在使 Link 返回 EEXIST。
	if err := os.Symlink(path, path); err != nil {
		t.Fatalf("创建自指符号链接失败: %v", err)
	}

	got, created, err := LoadOrCreate(path)
	if err == nil {
		t.Fatal("符号链接环导致回读失败时应返回错误")
	}
	if !errors.Is(err, errCreatedByPeerLoadFailed) {
		t.Fatalf("应包装 errCreatedByPeerLoadFailed，实际: %v", err)
	}
	if errors.Is(err, ErrCreateFailed) {
		t.Fatalf("回读已有配置失败不应包装 ErrCreateFailed: %v", err)
	}
	if created {
		t.Fatal("回读已有配置不应返回 created=true")
	}
	if got != (File{}) {
		t.Fatalf("回读失败应返回零值 File，实际 %+v", got)
	}
}
