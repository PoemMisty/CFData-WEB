package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
)

// ErrCreateFailed 表示配置文件缺失且无法创建（如所在路径不可写、不可用）。
//
// 调用方可用 errors.Is 判断该错误：此时应降级为 Default() 内存配置并继续启动，
// 而不是当作致命错误退出。仅“文件缺失、尝试创建失败”会包装该哨兵；已存在文件的
// 读取、解析或 v1 迁移错误不会包装，仍按原有错误语义返回。
var ErrCreateFailed = errors.New("配置文件缺失且无法创建")

// errCreatedByPeerLoadFailed 表示并发创建时发现最终路径已被他人创建，但只读加载
// 该已有文件失败（如内容损坏）。
//
// LoadOrCreate 不把它包装成 ErrCreateFailed：已有配置文件损坏仍应作为普通加载错误
// 返回，避免被调用方误降级为默认配置。
var errCreatedByPeerLoadFailed = errors.New("并发创建后的配置加载失败")

// Load 读取并返回指定路径的 v2 配置。
//
// 行为说明：
//   - 文件不存在或内容为空时返回 Default()，且不会创建文件；
//     需要「不存在则创建」语义请使用 LoadOrCreate；
//   - 文件顶层含 "schema": 2 时按 v2 直接解析，不改写文件；
//   - 顶层含 schema 键但值不是整数 2（如字符串 "2"、3）时返回明确错误，
//     避免把损坏/未来版本的配置误当 v1 迁移；
//   - 顶层无 schema 键时视为 v1 平铺（或 `config` 嵌套）配置，自动迁移：
//     先把原文件备份为 `<path>.bak`，再把迁移结果写回原路径。
//
// 路径中的 ~ 会被展开；显式绝对路径保留，相对路径相对运行基准目录解析。
// 解析或迁移失败时返回带路径的错误。
func Load(path string) (File, error) {
	p := runtimepath.Resolve(expandHome(path))
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return File{}, fmt.Errorf("读取配置文件失败 %s: %w", p, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return Default(), nil
	}
	return decodeOrMigrate(p, data)
}

// LoadOrCreate 读取配置；文件不存在时原子发布默认配置并返回 created=true。
//
// 行为：
//   - 配置已存在（非目录）：直接只读加载并返回 created=false，行为与 Load 完全
//     一致，**不要求目录可写**，也不会创建任何临时文件或写入目录；
//   - 配置路径是目录：返回明确错误；
//   - 配置缺失：要求同目录可写，委托 writeDefaultAtomic 写临时文件并发布最终
//     路径，返回 created=true；
//   - stat 失败（不存在、父路径是普通文件导致 ENOTDIR、父目录不可遍历导致
//     EACCES/EPERM 等任何原因）一律视为“文件不可用”，进入创建目录 + 写默认配置
//     流程；创建/发布任一步失败都包装 ErrCreateFailed，绝不因权限等 stat 错误
//     直接返回致命错误。
//
// 创建目录或发布默认配置失败时返回的错误包装 ErrCreateFailed，调用方据此降级为
// 内存默认配置；其它路径（读取/解析/迁移）错误保持原语义。
//
// 不变量：创建/发布（MkdirAll、CreateTemp、Link/Rename）与 stat 需要相同的目录
// 遍历权限。父目录不可遍历时 stat 失败、创建同样必然失败，因此“stat 失败即进入
// 创建流程”的降级**不会覆盖任何已存在且可读的配置**：若文件实际已存在且可读，
// stat 会成功走只读分支；若仅 stat 因权限失败而创建时，os.Link 发现目标已存在会
// 返回 EEXIST 并回读，其它 Link 失败也会在 Rename 前再次 os.Stat，目标存在则一律
// 只读回读、绝不覆盖（损坏时返回普通致命错误，不降级）。
//
// 发布优先使用 os.Link 硬链接，不支持硬链接的文件系统回退 Rename。Link 路径本身
// 是原子的；Rename 回退在 stat 确认目标不存在与 Rename 之间仍存在极小的 TOCTOU
// 窗口——Go 标准库未暴露 renameat2(RENAME_NOREPLACE)，无法做到原子 no-clobber，
// 该窗口仅在“文件系统不支持硬链接（走 Rename 回退）+ 同瞬间有人并发创建”时出现。
// 即便命中该窗口，并发双方写入的都是 Default()，不会丢失可读的用户配置；其余并发
// 场景由 Link 返回 EEXIST 后只读回读处理（created=false，绝不覆盖）。该函数并发安全。
func LoadOrCreate(path string) (File, bool, error) {
	p := runtimepath.Resolve(expandHome(path))

	// 快速路径：文件已存在时只读加载，不要求目录可写。
	info, statErr := os.Stat(p)
	if statErr == nil {
		if info.IsDir() {
			return File{}, false, fmt.Errorf("配置路径是目录，不能作为配置文件: %s", p)
		}
		f, err := Load(p)
		if err != nil {
			return File{}, false, err
		}
		return f, false, nil
	}
	// stat 失败（不存在/父路径非目录/父目录不可遍历等任意原因）一律视为文件不可用，
	// 进入创建流程。父目录不可遍历时创建同样失败，见函数注释的不变量说明；
	// 已存在且可读的配置不会走到这里，故不会覆盖。

	// 文件不可用时创建目录并写临时文件。
	dir := dirOf(p)
	writeDir := dir
	if writeDir == "" {
		writeDir = "."
	}
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return File{}, false, fmt.Errorf("%w: 创建配置目录失败 %s: %w", ErrCreateFailed, dir, err)
		}
	}
	f, created, err := writeDefaultAtomic(p, writeDir)
	if err != nil {
		// 并发下他人已创建但读取失败属于“已有配置损坏”，保持原错误语义，
		// 不能降级为内存默认配置。
		if errors.Is(err, errCreatedByPeerLoadFailed) {
			return File{}, false, err
		}
		return File{}, false, fmt.Errorf("%w: %w", ErrCreateFailed, err)
	}
	return f, created, nil
}

// writeDefaultAtomic 在 p 缺失时写入默认配置并原子发布，返回写入的配置与
// 是否由本次调用创建（created）。
//
// 调用方应尽量保证 p 当前不存在；若并发下 p 已被他人创建，os.Link 返回
// fs.ErrExist 时本函数改为只读加载并返回 created=false（绝不覆盖）。writeDir
// 必须是 p 所在目录且已存在。流程：在同目录临时文件中写入 Default() 的 schema:2
// JSON，Sync、Close、Chmod(0600) 后优先用 os.Link 原子发布最终路径——读者要么
// 看不到文件，要么看到完整文件，绝不读到半成品/0 字节；不支持硬链接的文件系统
// 在确认目标不存在后回退 Rename，若 Rename 前发现目标已被并发创建仍只读加载、
// 绝不覆盖。所有路径都会清理临时文件名。
func writeDefaultAtomic(p, writeDir string) (File, bool, error) {
	f := Default()
	data, err := marshalConfig(f)
	if err != nil {
		return File{}, false, err
	}

	tmp, err := os.CreateTemp(writeDir, ".cfdata-config-*.tmp")
	if err != nil {
		return File{}, false, fmt.Errorf("创建临时配置文件失败 %s: %w", writeDir, err)
	}
	tmpName := tmp.Name()
	// cleanupTemp 删除临时名。Link 成功后 p 与临时名指向同一 inode，删除临时名
	// 只减少链接计数，不影响 p 的内容；ErrExist/失败路径同样借此清理。
	// Remove 失败在正常流程中不可达，保留防御性忽略，避免掩盖已完成的发布。
	cleanupTemp := func() { _ = os.Remove(tmpName) }
	defer cleanupTemp()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return File{}, false, fmt.Errorf("写入临时配置文件失败 %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return File{}, false, fmt.Errorf("同步临时配置文件失败 %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return File{}, false, fmt.Errorf("关闭临时配置文件失败 %s: %w", tmpName, err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return File{}, false, fmt.Errorf("设置临时配置文件权限失败 %s: %w", tmpName, err)
	}

	// 临时文件已完整写入并落盘，优先用 Link 原子发布为最终路径。
	if err := os.Link(tmpName, p); err != nil {
		if errors.Is(err, fs.ErrExist) {
			// 最终路径已被他人创建：defer 删除临时名，改走只读加载，绝不覆盖。
			return loadExistingConfig(p)
		}
		// Link 失败但并非 EEXIST（如文件系统不支持硬链接 ENOTSUP）：先 stat
		// 确认目标是否已被并发创建者发布。目标已存在则同样只读加载，绝不 Rename
		// 覆盖；只有确认目标不存在时才安全回退 Rename。
		if _, statErr := os.Stat(p); statErr == nil {
			return loadExistingConfig(p)
		}
		// 此处 stat 确认目标不存在后回退 Rename 发布。stat→Rename 之间仍有极小
		// TOCTOU 窗口（Go 未暴露 renameat2(RENAME_NOREPLACE)，无法原子 no-clobber）；
		// 该窗口仅在“文件系统不支持硬链接 + 同瞬间并发创建”时出现，且双方写入的
		// 都是 Default()，不会丢失可读的用户配置。
		if renameErr := os.Rename(tmpName, p); renameErr != nil {
			cleanupTemp()
			return File{}, false, fmt.Errorf("发布配置文件失败 %s: %w", p, renameErr)
		}
		syncDir(writeDir)
		return f, true, nil
	}
	// Link 成功，p 已指向完整文件；defer 删除临时名，尽力 fsync 目录。
	syncDir(writeDir)
	return f, true, nil
}

// loadExistingConfig 只读加载并发创建者已发布的配置，绝不覆盖目标文件。
//
// 用于“最终路径已被他人创建”的场景（os.Link 返回 EEXIST，或 Link 其它失败后
// 经 os.Stat 确认目标已存在）。加载成功返回 (existing, false, nil)；加载失败
// 时返回包装 errCreatedByPeerLoadFailed 的错误——已有配置损坏应保持普通致命
// 错误语义，不得被调用方降级为内存默认配置。
func loadExistingConfig(p string) (File, bool, error) {
	existing, loadErr := Load(p)
	if loadErr != nil {
		return File{}, false, fmt.Errorf("%w: %w", errCreatedByPeerLoadFailed, loadErr)
	}
	return existing, false, nil
}

// Save 以 schema:2 的缩进 JSON 写回配置。
//
// 写入前会强制把 Schema 设为 SchemaVersion，并自动创建父目录。
// 采用「同目录临时文件 + Rename」原子替换，避免进程中断导致配置被截断；
// 临时文件权限为 0600，避免 token 等敏感字段被其它用户读取。
func Save(path string, f File) error {
	p := runtimepath.Resolve(expandHome(path))
	dir := dirOf(p)
	writeDir := dir
	if writeDir == "" {
		writeDir = "."
	}
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("创建配置目录失败 %s: %w", dir, err)
		}
	}
	f.Schema = SchemaVersion
	data, err := marshalConfig(f)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(writeDir, ".cfdata-config-*.tmp")
	if err != nil {
		return fmt.Errorf("创建临时配置文件失败 %s: %w", writeDir, err)
	}
	tmpName := tmp.Name()
	// renamed 为 true 表示临时文件已被 Rename 消费，无需再清理。
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("写入临时配置文件失败 %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("同步临时配置文件失败 %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭临时配置文件失败 %s: %w", tmpName, err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("设置临时配置文件权限失败 %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, p); err != nil {
		return fmt.Errorf("替换配置文件失败 %s: %w", p, err)
	}
	renamed = true
	// rename 已成功，文件内容已生效；对父目录做尽力而为的 fsync，
	// 以便崩溃时尽量持久化目录项。部分平台（如 Windows）不支持对目录
	// Open/Sync，失败不影响本次写入结果，故忽略错误。
	syncDir(writeDir)
	return nil
}

// marshalConfig 把配置序列化为 schema:2 的缩进 JSON 字节。
//
// 会强制把 Schema 设为 SchemaVersion，并关闭 HTML 转义以保留 URL 等原样
// 字符。Save 与 LoadOrCreate 共用此序列化逻辑，保证写入格式一致。传入为
// 值拷贝，修改 Schema 不影响调用方。
func marshalConfig(f File) ([]byte, error) {
	f.Schema = SchemaVersion
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(f); err != nil {
		return nil, fmt.Errorf("序列化配置失败: %w", err)
	}
	return []byte(buf.String()), nil
}

// syncDir 尽力对目录执行 fsync。该操作仅用于提升崩溃后的持久性，
// 调用方不依赖其成功，因此不返回错误。
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	defer d.Close()
	_ = d.Sync()
}

// decodeOrMigrate 按 schema 字段决定直接解析还是迁移。
//
// 该函数区分三类输入：
//   - schema==2：直接按 v2 解析；
//   - schema 键存在但非法/不支持：返回错误，不迁移、不改写；
//   - schema 键缺失：按 v1 自动迁移。
//
// 顶层为 null、config 键非对象等非法形态同样返回错误，绝不静默按默认值迁移。
func decodeOrMigrate(path string, data []byte) (File, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return File{}, fmt.Errorf("解析配置文件失败 %s: %w", path, err)
	}
	// json.Unmarshal 把顶层 null 解析为 nil map 且不报错，这里显式拒绝。
	if probe == nil {
		return File{}, fmt.Errorf("配置文件顶层不能为 null: %s", path)
	}
	if raw, ok := probe["schema"]; ok {
		var schema int
		if err := json.Unmarshal(raw, &schema); err != nil {
			return File{}, fmt.Errorf("配置文件 schema 必须为整数 %d: %s: %w", SchemaVersion, path, err)
		}
		if schema != SchemaVersion {
			return File{}, fmt.Errorf("不支持的配置 schema %d: %s（当前支持 %d）", schema, path, SchemaVersion)
		}
		// 先以默认值初始化，再覆盖 JSON 中出现的字段；
		// 这样部分写入/手工编辑的 v2 文件缺失字段会回落到默认值而非零值。
		f := Default()
		if err := json.Unmarshal(data, &f); err != nil {
			return File{}, fmt.Errorf("解析 v2 配置失败 %s: %w", path, err)
		}
		// runtime.debug 兼容旧别名：加载时归一化为 canonical 取值（false/error/all/true），
		// 保证已被旧版本写入手工配置也能通过 Validate 并在下次 Save 时落盘。
		f.Runtime.Debug = normalizeDebugValue(f.Runtime.Debug)
		return f, nil
	}

	f, err := migrateV1(probe)
	if err != nil {
		return File{}, fmt.Errorf("迁移 v1 配置失败 %s: %w", path, err)
	}
	// 迁移前先备份原文件；备份失败直接中止，避免丢失用户配置。
	if err := os.WriteFile(path+".bak", data, 0o600); err != nil {
		return File{}, fmt.Errorf("备份 v1 配置失败 %s: %w", path, err)
	}
	if err := Save(path, f); err != nil {
		return File{}, err
	}
	return f, nil
}

// dirOf 返回路径所在目录；纯文件名时返回空字符串。
func dirOf(path string) string {
	dir := filepath.Dir(path)
	if dir == "." || dir == "" {
		return ""
	}
	return dir
}
