package ws

import (
	"bytes"
	"errors"
	"testing"
)

func TestParseEnvelope(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		wantErr  error
		wantType string
		wantID   string
		wantData string
	}{
		{
			name:     "合法带 id 与 data",
			raw:      `{"v":2,"type":"config/get","id":"c-1","data":{"a":1}}`,
			wantType: "config/get",
			wantID:   "c-1",
			wantData: `{"a":1}`,
		},
		{
			name:     "合法无 id 无 data",
			raw:      `{"v":2,"type":"task/query"}`,
			wantType: "task/query",
		},
		{
			name:     "合法 data 为 null",
			raw:      `{"v":2,"type":"system/version_check","data":null}`,
			wantType: "system/version_check",
			wantData: "null",
		},
		{name: "坏 JSON", raw: `{"v":2,`, wantErr: ErrInvalidJSON},
		{name: "顶层 null", raw: `null`, wantErr: ErrInvalidEnvelope},
		{name: "顶层数组", raw: `[]`, wantErr: ErrInvalidEnvelope},
		{name: "v 缺失", raw: `{"type":"x"}`, wantErr: ErrUnsupportedVersion},
		{name: "v 非 2", raw: `{"v":1,"type":"x"}`, wantErr: ErrUnsupportedVersion},
		{name: "v 为字符串", raw: `{"v":"2","type":"x"}`, wantErr: ErrUnsupportedVersion},
		{name: "type 缺失", raw: `{"v":2}`, wantErr: ErrInvalidType},
		{name: "type 为空串", raw: `{"v":2,"type":""}`, wantErr: ErrInvalidType},
		{name: "type 非字符串", raw: `{"v":2,"type":3}`, wantErr: ErrInvalidType},
		{name: "type 为 null", raw: `{"v":2,"type":null}`, wantErr: ErrInvalidType},
		{name: "id 为 null", raw: `{"v":2,"type":"x","id":null}`, wantErr: ErrInvalidID},
		{name: "id 非字符串", raw: `{"v":2,"type":"x","id":1}`, wantErr: ErrInvalidID},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env, err := ParseEnvelope([]byte(tt.raw))
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("错误 = %v，期望 %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseEnvelope 返回意外错误: %v", err)
			}
			if env.V != ProtocolVersion {
				t.Fatalf("V = %d，期望 %d", env.V, ProtocolVersion)
			}
			if env.Type != tt.wantType {
				t.Fatalf("Type = %q，期望 %q", env.Type, tt.wantType)
			}
			if env.ID != tt.wantID {
				t.Fatalf("ID = %q，期望 %q", env.ID, tt.wantID)
			}
			if tt.wantData == "" {
				if env.Data != nil {
					t.Fatalf("Data = %q，期望 nil", string(env.Data))
				}
				return
			}
			if !bytes.Equal(env.Data, []byte(tt.wantData)) {
				t.Fatalf("Data = %q，期望 %q", string(env.Data), tt.wantData)
			}
		})
	}
}

func TestNewEnvelope(t *testing.T) {
	env, err := NewEnvelope("demo/echo", "id-1", map[string]string{"k": "v"})
	if err != nil {
		t.Fatalf("NewEnvelope 返回意外错误: %v", err)
	}
	if env.V != ProtocolVersion || env.Type != "demo/echo" || env.ID != "id-1" {
		t.Fatalf("信封字段异常: %+v", env)
	}
	if string(env.Data) != `{"k":"v"}` {
		t.Fatalf("Data = %q", string(env.Data))
	}

	empty, err := NewEnvelope("demo/nil", "", nil)
	if err != nil {
		t.Fatalf("NewEnvelope(nil) 返回意外错误: %v", err)
	}
	if empty.Data != nil {
		t.Fatalf("nil 负载应产生 nil Data，实际 %q", string(empty.Data))
	}
}
