package ws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/model"
)

// result/ 命名空间的消息类型常量，取值与前端 `web/src/lib/ws/protocol.ts` 一致。
const (
	// TypeResultLastQuery 是客户端查询某模式（官方/非标）上次结果的请求。
	TypeResultLastQuery = "result/last_query"
	// TypeResultLast 是上次结果查询响应，负载为 lastResultPayload。
	TypeResultLast = "result/last"
)

// lastResultQueryPayload 是 result/last_query 的上行负载。
type lastResultQueryPayload struct {
	// Mode 是查询目标模式：official 或 nsb。
	Mode string `json:"mode"`
}

// lastResultPayload 是 result/last 的下行负载。
//
// 官方模式携带 scans/tests/testMode 以及两套原始 CSV（scanCsv/testCsv），非标模式
// 携带 nsb 与单套 csv；未使用字段由 omitempty 省略。数据源为内存优先、磁盘 CSV
// 回退（仅当该模式内存结果为空）；CSV 仅在有数据行时携带，否则省略。
type lastResultPayload struct {
	// Mode 回显查询模式（official/nsb）。
	Mode string `json:"mode"`
	// Available 表示该模式是否存在可展示结果（内存优先，内存为空时回退磁盘）。
	Available bool `json:"available"`
	// CSV 是非标 CSV 摘要与预览数据；官方模式不再使用该字段。
	CSV *model.CSVCompletePayload `json:"csv,omitempty"`
	// ScanCSV 是官方扫描原始 CSV（<file>-scan.csv）；有数据行时携带。
	ScanCSV *model.CSVCompletePayload `json:"scanCsv,omitempty"`
	// TestCSV 是官方详细测试原始 CSV（<file>-test.csv）；有数据行时携带。
	TestCSV *model.CSVCompletePayload `json:"testCsv,omitempty"`
	// ScanMode 是该模式最近扫描方式（官方/非标）。
	ScanMode string `json:"scanMode,omitempty"`
	// TestMode 是官方最近详细测试方式；非标不携带。
	TestMode string `json:"testMode,omitempty"`
	// Scans 是官方最近扫描结果（展示 DTO）。
	Scans []scanResultDTO `json:"scans,omitempty"`
	// Tests 是官方最近详细测试结果（展示 DTO）。
	Tests []testResultDTO `json:"tests,omitempty"`
	// NSB 是非标最近结果（完整 NSB 消息）。
	NSB []model.NSBScanMessage `json:"nsb,omitempty"`
}

// RegisterLastResultHandlers 注册 result/ 命名空间的上次结果查询处理器。
//
// 参数：
//   - reg：目标注册表，必须非 nil；
//   - ctrl：任务控制器，必须非 nil；其持有的 resultStore 为内存优先数据源；
//   - store：配置存储，用于读取 output.export.file 与测速阈值；允许为 nil
//     （防御/测试），此时磁盘回退使用 config.Default()；
//   - logf：可选日志回调（格式同 fmt.Printf），nil 时静默。
//
// 仅注册 result/last_query；响应 result/last 回显请求 id。任一必需参数非法或重复
// 注册返回错误（注册非原子，已注册的部分不回滚）。调用方应在服务启动前一次性
// 注册，失败即终止装配。
func RegisterLastResultHandlers(
	reg *Registry,
	ctrl *TaskController,
	store *config.Store,
	logf func(string, ...any),
) error {
	if reg == nil {
		return errors.New("结果查询处理器注册表不能为 nil")
	}
	if ctrl == nil {
		return errors.New("任务控制器不能为 nil")
	}
	// 统一为可调用日志函数，避免处理器内部反复判空。
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if err := reg.Register(TypeResultLastQuery, func(ctx context.Context, c *Client, env Envelope) error {
		return handleLastResultQuery(ctx, c, env, ctrl, store, logf)
	}); err != nil {
		return fmt.Errorf("注册 %s 处理器失败: %w", TypeResultLastQuery, err)
	}
	return nil
}

// handleLastResultQuery 查询指定模式的上次结果并以 result/last 回显请求 id。
//
// 合法 mode 时总是回包（无结果也回 available=false、省略 csv），便于前端区分
// “空结果”与“请求失败”。非法/缺失 mode 时只写脱敏日志，**不发送任何下行**
// （与空闲 task/query 一致），避免向客户端暴露内部校验细节。
//
// 数据源为 resultStore 的实例内存快照（锁内复制、锁外转换）；内存无结果时按配置
// store 的 output.export.file 从磁盘回退（详见 buildLastResultPayload）。序列化/
// 发送失败只写日志、不返回错误，避免 Server 把内部细节经 system/error 回写客户端。
func handleLastResultQuery(
	ctx context.Context,
	c *Client,
	env Envelope,
	ctrl *TaskController,
	cfgStore *config.Store,
	logf func(string, ...any),
) error {
	mode, err := decodeLastResultMode(env.Data)
	if err != nil {
		logHandlerError(logf, TypeResultLastQuery, env.ID, err)
		return nil
	}
	var store *resultStore
	if ctrl != nil {
		store = ctrl.results
	}
	out, err := NewEnvelope(TypeResultLast, env.ID, buildLastResultPayload(store, cfgStore, mode, logf))
	if err != nil {
		logHandlerError(logf, TypeResultLastQuery, env.ID, err)
		return nil
	}
	sendEnvelopeLogged(ctx, c, out, logf)
	return nil
}

// decodeLastResultMode 解析并校验 result/last_query 的 mode。
//
// 缺失或 null 返回“缺少 mode”错误；非对象/坏 JSON 返回解析错误；mode 不是
// official/nsb 时返回非法值错误。错误仅用于服务端脱敏日志，不下发客户端。
func decodeLastResultMode(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", errors.New("缺少 mode")
	}
	var payload lastResultQueryPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", fmt.Errorf("解析 result/last_query 负载失败: %w", err)
	}
	switch payload.Mode {
	case resultModeOfficial, resultModeNSB:
		return payload.Mode, nil
	default:
		return "", fmt.Errorf("非法的 mode: %q", payload.Mode)
	}
}

// toScanResultDTOs 批量把官方扫描结果映射为展示 DTO；空输入返回 nil 以省略字段。
func toScanResultDTOs(results []model.ScanResult) []scanResultDTO {
	if len(results) == 0 {
		return nil
	}
	out := make([]scanResultDTO, len(results))
	for i, res := range results {
		out[i] = toScanResultDTO(res)
	}
	return out
}

// toTestResultDTOs 批量把官方详细测试结果映射为展示 DTO；空输入返回 nil。
func toTestResultDTOs(results []model.TestResult) []testResultDTO {
	if len(results) == 0 {
		return nil
	}
	out := make([]testResultDTO, len(results))
	for i, res := range results {
		out[i] = toTestResultDTO(res)
	}
	return out
}

// toNSBScanMessages 批量把非标结果转换为完整 NSB 消息；空输入返回 nil。
//
// 使用指针接收者 ToNSBMessage，避免复制大结构；转换在锁外进行（快照已复制）。
func toNSBScanMessages(results []model.IPTestResult) []model.NSBScanMessage {
	if len(results) == 0 {
		return nil
	}
	out := make([]model.NSBScanMessage, len(results))
	for i := range results {
		out[i] = results[i].ToNSBMessage()
	}
	return out
}

// toCSVCompletePayload 把 artifact 转为下行 CSV 负载。
//
// artifact.path 为空表示未成功落盘，返回 nil 使字段被 omitempty 省略。仅此时才
// 携带 headers/rows，调用方可直接预览/重建下载内容。
func toCSVCompletePayload(a resultArtifact) *model.CSVCompletePayload {
	if a.path == "" {
		return nil
	}
	return &model.CSVCompletePayload{
		Headers:        a.headers,
		Rows:           a.rows,
		File:           a.path,
		Status:         a.status,
		Message:        a.message,
		QualifiedCount: a.qualifiedCount,
	}
}
