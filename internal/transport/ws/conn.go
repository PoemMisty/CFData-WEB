package ws

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/coder/websocket"
)

const (
	// defaultWriteTimeout 是单条消息的写超时，防止慢客户端长期阻塞写路径。
	defaultWriteTimeout = 10 * time.Second
	// defaultReadLimit 是单条消息允许的最大字节数（64 MiB）。
	//
	// 非标混合输入上限为 8 MiB（config.NSBMixedMaxBytes），但 JSON 字符串转义会把
	// 部分原始字节膨胀到 6 倍：控制字符（如 U+0000、换行）编码为 `\u0000`/`\n`，一个
	// 原始字节最多变成 6 字节。8 MiB 文本最坏约 48 MiB，故预留到 64 MiB，使合法的
	// 8 MiB 文本不会被 WebSocket 层以 1009 断开，而是交到业务层做可读校验。超过本
	// 上限仍会由底层库以 StatusMessageTooBig 关闭连接。
	defaultReadLimit = 64 << 20
)

// Client 包装一条已升级的 WebSocket 连接，提供并发安全的下行发送能力。
//
// 并发约束：
//   - 所有 Send 调用由内部 writeMu 串行化，保证同一时刻只有一个写者；
//   - Context 返回连接级上下文，连接关闭/服务关闭时取消，供处理器感知；
//   - Close 可并发/重复调用，由 closeOnce 保证关闭握手只执行一次；closeNow
//     不使用 closeOnce，依赖 coder/websocket 底层关闭操作的并发幂等性。
//
// Client 由 Server 在升级成功后创建，业务处理器只应通过 Handler 参数拿到
// 实例，不应自行构造。
type Client struct {
	conn         *websocket.Conn
	ctx          context.Context
	cancel       context.CancelFunc
	writeMu      sync.Mutex
	writeTimeout time.Duration
	remoteAddr   string

	closeOnce sync.Once
	closeErr  error
}

// newClient 基于父上下文与已升级连接创建 Client。
//
// 连接上下文派生自父上下文：服务 Shutdown 取消父上下文时，所有连接一并
// 取消。remoteAddr 取自升级请求，供日志使用；writeTimeout 由 Server 注入
// 且已保证为正值（NewServer 负责回退到 defaultWriteTimeout）。readLimit 为
// 单帧读取上限，<=0 时回退到 defaultReadLimit；测试可注入较小值避免构造
// 数十 MiB 的帧。
func newClient(parent context.Context, conn *websocket.Conn, remoteAddr string, writeTimeout time.Duration, readLimit int64) *Client {
	ctx, cancel := context.WithCancel(parent)
	if readLimit <= 0 {
		readLimit = defaultReadLimit
	}
	conn.SetReadLimit(readLimit)
	return &Client{
		conn:         conn,
		ctx:          ctx,
		cancel:       cancel,
		writeTimeout: writeTimeout,
		remoteAddr:   remoteAddr,
	}
}

// Context 返回连接级上下文。
//
// 该上下文在连接关闭或服务关闭时取消；处理器应把它作为父上下文向下传递，
// 以便任务/网络调用随连接一起取消。返回值非 nil。
func (c *Client) Context() context.Context {
	return c.ctx
}

// RemoteAddr 返回建立连接时的对端地址（可能为空），主要用于日志。
func (c *Client) RemoteAddr() string {
	return c.remoteAddr
}

// Send 将信封序列化并作为文本消息写给客户端。
//
// 参数 ctx 控制本次写入；为 nil 时使用 Background。内部叠加 Client 的
// writeTimeout（生产默认 defaultWriteTimeout，测试可注入更短值），并以二者
// 中更早的截止时间为准：慢客户端或不读的对端会使写阻塞，到达截止时间后
// 底层库关闭连接并返回错误，避免写路径被无限占用。因此写超时不是“静默
// 丢弃”，而是断开该连接。发送前先检查连接
// 上下文是否已取消，已关闭连接立即返回而不等待写超时。多个 goroutine 并发
// 调用 Send 是安全的，实际写入由 writeMu 串行化。序列化或写入失败时返回
// 带上下文的错误，连接是否关闭由底层 WebSocket 库决定。
func (c *Client) Send(ctx context.Context, env Envelope) error {
	if ctx == nil {
		ctx = context.Background()
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("序列化 WS 信封失败: %w", err)
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	// 连接已关闭时直接返回，避免在已取消的连接上无谓等待写超时。
	if err := c.ctx.Err(); err != nil {
		return err
	}
	writeCtx, cancel := context.WithTimeout(ctx, c.writeTimeout)
	defer cancel()
	if err := c.conn.Write(writeCtx, websocket.MessageText, raw); err != nil {
		return fmt.Errorf("写入 WS 消息失败: %w", err)
	}
	return nil
}

// Close 以正常关闭码（1000）关闭连接并取消连接上下文。
//
// 顺序刻意先执行底层关闭握手再 cancel：若先 cancel，连接级上下文取消会
// 触发底层库立即关闭 TCP，对端就收不到正常关闭帧。关闭握手内部有界
// （写关闭帧与等待对端响应各自带超时），不会无限阻塞。可并发/重复调用；
// 只有第一次会真正执行关闭握手，后续调用返回同一关闭结果。关闭后所有
// 阻塞中的 Send/Read 会被解除。返回值可能是底层关闭错误，调用方通常只需
// 记录。
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.closeErr = c.conn.Close(websocket.StatusNormalClosure, "")
		c.cancel()
	})
	return c.closeErr
}

// closeNow 取消连接上下文并尽力关闭底层连接，不进行关闭握手。
//
// 主要用于 Shutdown 超时后的 best-effort 清理与测试观测。Shutdown 超时前通常已
// 并发发起正常 Close 并占用底层库的关闭状态，此时 CloseNow 往往只是在等待该正常
// 关闭完成，并不能真正提前关闭 TCP。
func (c *Client) closeNow() {
	c.cancel()
	_ = c.conn.CloseNow()
}

// read 读取一条完整消息。
//
// 只在 Server 的读循环中调用；coder/websocket 要求同一连接同时最多一个
// Reader，读循环天然满足该约束。ctx 取消会解除阻塞。
func (c *Client) read(ctx context.Context) (websocket.MessageType, []byte, error) {
	return c.conn.Read(ctx)
}
