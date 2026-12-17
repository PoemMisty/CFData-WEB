package netx

import "time"

// 网络原语使用的默认时间参数。
const (
	// DefaultTimeout 是单次探测（TCPing/HTTPing）的默认超时。
	DefaultTimeout = 3 * time.Second
	// DefaultDialTimeout 是普通拨号的默认超时。
	DefaultDialTimeout = 30 * time.Second
)

// CF trace 探测相关常量。
const (
	// TraceURL 是 CF trace 的主机与路径（不含 scheme）。
	TraceURL = "speed.cloudflare.com/cdn-cgi/trace"
	// TraceHost 是 trace 探测默认使用的 Host/SNI 主机名。
	TraceHost = "speed.cloudflare.com"
)
