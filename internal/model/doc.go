// Package model 定义跨包共享的领域类型与数据模型。
//
// 该包位于分层最底层，只包含纯数据结构、扫描方式/超时常量、延迟折算规则
// 以及面向传输层的消息转换方法；不得导入 websocket、embed、http 等传输或
// 运行时依赖，也不得反向依赖其它 internal 包。
package model
