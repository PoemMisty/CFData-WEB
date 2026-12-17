package ws

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// ProtocolVersion 是 v2 WebSocket 协议固定使用的信封版本号。
const ProtocolVersion = 2

// 信封解析错误。调用方可用 errors.Is 区分具体失败原因，以便映射到
// system/error 的错误码；这些错误只描述“信封本身非法”，与连接状态无关。
var (
	// ErrInvalidJSON 表示载荷不是合法 JSON。
	ErrInvalidJSON = errors.New("非法 JSON 信封")
	// ErrInvalidEnvelope 表示载荷不是 JSON 对象（如顶层为 null/数组）。
	ErrInvalidEnvelope = errors.New("信封必须是 JSON 对象")
	// ErrUnsupportedVersion 表示 v 字段缺失、非整数或不为 ProtocolVersion。
	ErrUnsupportedVersion = errors.New("不支持的协议版本")
	// ErrInvalidType 表示 type 字段缺失、非字符串或为空字符串。
	ErrInvalidType = errors.New("消息类型必须为非空字符串")
	// ErrInvalidID 表示 id 字段存在但不是字符串（含 null）。
	ErrInvalidID = errors.New("请求 id 必须为字符串")
)

// Envelope 是 v2 协议统一信封。
//
// 字段与前端 `web/src/lib/ws/protocol.ts` 的信封定义一致：
//   - V 固定为 ProtocolVersion（2）；
//   - Type 为带命名空间的消息类型，如 official/start；
//   - ID 为可选的请求关联 ID，响应/错误回显同一 ID，广播事件缺省；
//   - Data 保留原始 JSON 负载，未提供时为 nil。
//
// Envelope 是值类型，可作为只读数据在 goroutine 间安全传递；Data 是
// json.RawMessage 切片，调用方不应在共享后修改其底层字节。
type Envelope struct {
	// V 是协议版本，恒为 ProtocolVersion。
	V int `json:"v"`
	// Type 是带命名空间的消息类型。
	Type string `json:"type"`
	// ID 是可选的请求关联 ID，响应/错误回显同一值。
	ID string `json:"id,omitempty"`
	// Data 是原始 JSON 负载，未提供时为 nil。
	Data json.RawMessage `json:"data,omitempty"`
}

// ParseEnvelope 解析并校验一个 v2 信封。
//
// 校验规则与前端 `web/src/lib/ws/protocol.ts` 一致：载荷必须是 JSON 对象，v 必须为
// 整数 2，type 必须为非空字符串，id 若存在必须为字符串（含空字符串但不含
// null）。data 不做类型约束，原样保留为 json.RawMessage（缺失时为 nil）。
//
// 返回的错误可用 errors.Is 对照 ErrInvalidJSON/ErrInvalidEnvelope/
// ErrUnsupportedVersion/ErrInvalidType/ErrInvalidID 判断失败类别。该函数
// 无并发副作用，可安全并发调用。
func ParseEnvelope(raw []byte) (Envelope, error) {
	if !json.Valid(raw) {
		return Envelope{}, fmt.Errorf("%w: 载荷不是合法 JSON", ErrInvalidJSON)
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil || probe == nil {
		return Envelope{}, fmt.Errorf("%w: 顶层必须是 JSON 对象", ErrInvalidEnvelope)
	}

	v, err := parseVersion(probe["v"])
	if err != nil {
		return Envelope{}, err
	}
	typ, err := parseType(probe["type"])
	if err != nil {
		return Envelope{}, err
	}
	id, err := parseID(probe["id"])
	if err != nil {
		return Envelope{}, err
	}

	return Envelope{
		V:    v,
		Type: typ,
		ID:   id,
		Data: probe["data"],
	}, nil
}

// NewEnvelope 构造一个 v2 信封并把 data 序列化为 JSON 负载。
//
// data 为 nil 时 Data 字段为空（输出时省略）；data 若本身是 json.RawMessage
// 则按原样嵌入。返回序列化失败的错误，便于调用方在发送前发现非法负载。
func NewEnvelope(typ, id string, data any) (Envelope, error) {
	env := Envelope{V: ProtocolVersion, Type: typ, ID: id}
	if data == nil {
		return env, nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return Envelope{}, fmt.Errorf("序列化 WS 负载失败: %w", err)
	}
	env.Data = raw
	return env, nil
}

// parseVersion 校验并返回信封版本号；缺失或非整数同样视为不支持。
func parseVersion(raw json.RawMessage) (int, error) {
	if len(raw) == 0 {
		return 0, fmt.Errorf("%w: 缺少 v 字段", ErrUnsupportedVersion)
	}
	var v int
	if err := json.Unmarshal(raw, &v); err != nil {
		return 0, fmt.Errorf("%w: v 必须为整数: %v", ErrUnsupportedVersion, err)
	}
	if v != ProtocolVersion {
		return 0, fmt.Errorf("%w: 期望 %d，实际 %d", ErrUnsupportedVersion, ProtocolVersion, v)
	}
	return v, nil
}

// parseType 校验并返回非空的消息类型字符串。
func parseType(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "", fmt.Errorf("%w: 缺少 type 字段", ErrInvalidType)
	}
	var typ string
	if err := json.Unmarshal(raw, &typ); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidType, err)
	}
	if typ == "" {
		return "", fmt.Errorf("%w: type 不能为空", ErrInvalidType)
	}
	return typ, nil
}

// parseID 校验可选的 id 字段。
//
// 缺失时返回空字符串；存在时必须是 JSON 字符串。json.Unmarshal 会把 null
// 静默当作零值，因此这里显式拒绝 null（协议要求 id 若存在必须为字符串）。
func parseID(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", fmt.Errorf("%w: id 不能为 null", ErrInvalidID)
	}
	var id string
	if err := json.Unmarshal(raw, &id); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidID, err)
	}
	return id, nil
}
