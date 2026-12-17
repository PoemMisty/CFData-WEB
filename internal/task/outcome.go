package task

import "fmt"

// Outcome 表示任务结束原因。
type Outcome int

const (
	// OutcomeComplete 表示任务正常完成。
	OutcomeComplete Outcome = iota
	// OutcomeStopped 表示任务被 ctx 取消或主动停止。
	OutcomeStopped
	// OutcomePanic 表示任务发生 panic（已被恢复，进程不崩溃）。
	OutcomePanic
)

// String 返回结束原因的稳定文本，便于日志与测试断言。
func (o Outcome) String() string {
	switch o {
	case OutcomeComplete:
		return "complete"
	case OutcomeStopped:
		return "stopped"
	case OutcomePanic:
		return "panic"
	default:
		return "unknown"
	}
}

// Result 是任务结束结果。
//
// OutcomePanic 时 Err 为 panic 值（非 error 值会以 fmt.Errorf("%v") 转换），
// 其余情况 Err 为 nil。
type Result struct {
	// Outcome 是结束原因。
	Outcome Outcome
	// Err 是 panic 值；仅 OutcomePanic 时非 nil。
	Err error
}

// panicToError 把 recover 得到的任意值转换为 error。
func panicToError(value any) error {
	if value == nil {
		return nil
	}
	if err, ok := value.(error); ok {
		return err
	}
	return fmt.Errorf("%v", value)
}
