package config

import (
	"errors"
	"fmt"
	"strings"
	"sync"
)

// ErrPersistFailed 表示配置已更新到内存，但写入磁盘失败。
//
// 调用方应将其视为“已应用、未持久化”：配置对当前进程已生效，但重启后会回退到
// 磁盘上的旧配置或默认值。可用 errors.Is 判断；校验失败等其它错误不会包装它。
var ErrPersistFailed = errors.New("配置已更新到内存但写入磁盘失败")

// Store 是实例级、并发安全的配置存储，持有配置路径与当前内存快照。
//
// 设计要点：
//   - 不依赖任何包级可变状态，路径与配置均由构造时注入，便于测试与并发复用；
//   - Get 返回配置深拷贝，调用方修改返回值（含 Export 指针字段）不会影响存储内部状态；
//   - Save 在写锁内先校验，校验失败不更新内存；校验通过后先尝试原子落盘，**无论
//     落盘成败都把内存更新为新配置**，落盘失败返回包装 ErrPersistFailed 的错误
//     （已应用、未持久化）。Reset 同理：不重复校验，以 Default() 重建并落盘，
//     落盘失败仍更新内存并返回 ErrPersistFailed；
//   - 同一个 Store 可被多个连接/goroutine 并发调用，读写锁保证互斥。
//
// 注意：Store 只负责配置文件的读写，不承担任务参数覆盖、凭据解析等业务语义。
type Store struct {
	// mu 保护 path 之外的全部可变状态；path 在构造后只读，无需加锁。
	mu sync.RWMutex
	// path 是配置文件路径，原样保存（不在此处展开 ~ 或清洗），
	// 具体路径处理由同包的 Load/Save 负责。
	path string
	// file 是当前内存中的配置快照；所有读写都在 mu 保护下进行。
	file File
}

// NewStore 构造配置存储并设置初始内存快照。
//
// 参数：
//   - path：配置文件路径，后续 Save/Reset 会写回该路径；
//   - initial：初始配置，通常来自 LoadOrCreate 的返回值。
//
// NewStore 本身**不落盘**，也不会校验 initial；如需确保磁盘存在对应文件，
// 调用方应先使用 LoadOrCreate 或 Save。返回的 Store 可立即并发使用。
func NewStore(path string, initial File) *Store {
	return &Store{path: path, file: cloneFile(initial)}
}

// Get 返回当前配置的深拷贝。
//
// 除值类型分节外，Output.Export 的 LatencyMax/LossMax/SpeedMin 为指针字段，会在此
// 克隆后返回；因此调用方修改返回值（含解引用修改指针目标）不会影响存储内部状态。
// 读操作使用读锁，可与 Get 并发执行；与 Save/Reset 互斥。
func (s *Store) Get() File {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneFile(s.file)
}

// cloneFile 返回 File 的深拷贝，克隆 Export 中指向数值的可选指针字段。
//
// File 其余分节均为值类型，结构体赋值即可隔离；仅这三个指针需要单独分配，
// 避免 Get 返回值与存储共享同一目标。
func cloneFile(src File) File {
	dst := src
	dst.Output.Export.LatencyMax = cloneIntPointer(src.Output.Export.LatencyMax)
	dst.Output.Export.LossMax = cloneFloatPointer(src.Output.Export.LossMax)
	dst.Output.Export.SpeedMin = cloneFloatPointer(src.Output.Export.SpeedMin)
	return dst
}

// cloneIntPointer 克隆 *int；nil 原样返回 nil。
func cloneIntPointer(value *int) *int {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// cloneFloatPointer 克隆 *float64；nil 原样返回 nil。
func cloneFloatPointer(value *float64) *float64 {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// Save 校验并原子落盘新配置；校验通过后内存始终更新为新配置。
//
// 行为：
//   - 写锁内先把 Schema 强制为 SchemaVersion，并把空/纯空白的 runtime.debug 归一化
//     为 "false"（与加载时语义一致，避免运行期误启用调试日志），再调用 Validate 校验；
//   - 校验失败：返回校验错误，**不更新内存**、不落盘；
//   - 校验通过：调用包级 Save 以“临时文件 + Rename”方式原子替换目标文件，然后
//     **无论落盘成败都把内存更新为新配置**；
//   - 落盘失败：返回包装 ErrPersistFailed 的错误（已应用、未持久化），内存仍为
//     新配置；成功返回 nil。
//
// 返回的错误可能来自校验（中文、面向用户）或文件系统（含路径信息，且包装
// ErrPersistFailed）。调用方若需要下发给客户端，应自行转换为面向用户的文案，
// 避免泄露绝对路径等细节。Save 与 Get/Reset 互斥，可安全并发调用。
func (s *Store) Save(f File) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// 先规范化 schema 与空 runtime.debug 再校验，使仅 schema 缺失/过期的输入也能
	// 通过结构校验，且前端提交“默认（空）”时按关闭落盘/生效，与重启加载一致。
	f.Schema = SchemaVersion
	if strings.TrimSpace(f.Runtime.Debug) == "" {
		f.Runtime.Debug = "false"
	}
	if err := Validate(f); err != nil {
		return err
	}
	// 校验已通过，先落盘；即使落盘失败也要让新配置在内存生效，避免前端下发
	// 的配置因路径不可写而完全不生效。
	saveErr := Save(s.path, f)
	// 存储内部保存克隆副本，避免调用方随后修改传入 File 的指针字段影响存储。
	s.file = cloneFile(f)
	if saveErr != nil {
		return fmt.Errorf("%w: %w", ErrPersistFailed, saveErr)
	}
	return nil
}

// Reset 将配置重置为默认值，并保留 GitHub token 与 tokenFile。
//
// 行为：
//   - 以 Default() 为基准；
//   - 从当前内存快照继承 Output.GitHub.Token 与 Output.GitHub.TokenFile，
//     避免重置后丢失用户凭据；
//   - 写锁内原子落盘，**无论落盘成败都把内存更新为重置后的配置**；
//   - 落盘失败返回 (cloneFile(f), 包装 ErrPersistFailed 的错误)：重置已在内存
//     生效但未持久化；成功返回 (cloneFile(f), nil)；
//   - 不删除任何文件，尤其是迁移产生的 `<path>.bak` 备份会原样保留。
//
// 返回值是重置后实际生效的配置快照（落盘失败时同样有效）。Reset 与
// Get/Save 互斥，可安全并发调用。
func (s *Store) Reset() (File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	f := Default()
	// 仅继承凭据字段，其余全部回到默认值；tokenFile 与 token 同等保留。
	f.Output.GitHub.Token = s.file.Output.GitHub.Token
	f.Output.GitHub.TokenFile = s.file.Output.GitHub.TokenFile

	saveErr := Save(s.path, f)
	// 落盘失败也让重置在内存生效，避免路径不可写时重置按钮完全无效。
	s.file = cloneFile(f)
	if saveErr != nil {
		return cloneFile(f), fmt.Errorf("%w: %w", ErrPersistFailed, saveErr)
	}
	return cloneFile(f), nil
}
