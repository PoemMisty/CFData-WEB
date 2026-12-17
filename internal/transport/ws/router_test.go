package ws

import (
	"context"
	"errors"
	"testing"
)

func TestRegistryDispatch(t *testing.T) {
	reg := NewRegistry()
	type ctxKey string
	const key ctxKey = "k"
	ctx := context.WithValue(context.Background(), key, "value")

	var got Envelope
	client := &Client{}
	err := reg.Register("demo/echo", func(gotCtx context.Context, gotClient *Client, env Envelope) error {
		if gotCtx.Value(key) != "value" {
			t.Fatalf("ctx 未透传")
		}
		if gotClient != client {
			t.Fatalf("client 未透传")
		}
		got = env
		return nil
	})
	if err != nil {
		t.Fatalf("Register 失败: %v", err)
	}

	env := Envelope{V: ProtocolVersion, Type: "demo/echo", ID: "r-1", Data: []byte(`{"n":1}`)}
	if err := reg.Dispatch(ctx, client, env); err != nil {
		t.Fatalf("Dispatch 失败: %v", err)
	}
	if got.Type != env.Type || got.ID != env.ID || string(got.Data) != string(env.Data) {
		t.Fatalf("处理器收到信封异常: %+v", got)
	}
}

func TestRegistryUnknownType(t *testing.T) {
	reg := NewRegistry()
	err := reg.Dispatch(context.Background(), nil, Envelope{V: ProtocolVersion, Type: "missing/type"})
	if !errors.Is(err, ErrUnknownMessageType) {
		t.Fatalf("错误 = %v，期望 ErrUnknownMessageType", err)
	}
	var unknown *UnknownTypeError
	if !errors.As(err, &unknown) {
		t.Fatalf("错误类型 = %T，期望 *UnknownTypeError", err)
	}
	if unknown.Type != "missing/type" {
		t.Fatalf("UnknownTypeError.Type = %q", unknown.Type)
	}
}

func TestRegistryRegisterValidation(t *testing.T) {
	handler := func(context.Context, *Client, Envelope) error { return nil }

	t.Run("空类型", func(t *testing.T) {
		if err := NewRegistry().Register("", handler); err == nil {
			t.Fatal("空类型应报错")
		}
	})
	t.Run("nil 处理器", func(t *testing.T) {
		if err := NewRegistry().Register("x/y", nil); err == nil {
			t.Fatal("nil 处理器应报错")
		}
	})
	t.Run("重复注册", func(t *testing.T) {
		reg := NewRegistry()
		if err := reg.Register("x/y", handler); err != nil {
			t.Fatalf("首次注册失败: %v", err)
		}
		err := reg.Register("x/y", handler)
		if !errors.Is(err, ErrHandlerRegistered) {
			t.Fatalf("错误 = %v，期望 ErrHandlerRegistered", err)
		}
	})
	t.Run("零值可用", func(t *testing.T) {
		var reg Registry
		if err := reg.Register("x/y", handler); err != nil {
			t.Fatalf("零值 Register 失败: %v", err)
		}
		if err := reg.Dispatch(context.Background(), nil, Envelope{V: ProtocolVersion, Type: "x/y"}); err != nil {
			t.Fatalf("零值 Dispatch 失败: %v", err)
		}
	})
}
