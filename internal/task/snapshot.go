package task

import (
	"reflect"
	"time"
)

// Snapshot 是后台任务的进度快照，字段与 JSON 标签逐字对齐 legacy
// backgroundTaskSnapshot，供接入层在重连/查询时恢复展示。
type Snapshot struct {
	// Label 是任务标签（如“官方扫描”“非标扫描”）。
	Label string `json:"label"`
	// Mode 是任务模式标识，由接入层约定。
	Mode string `json:"mode"`
	// Phase 是当前阶段文案（如“准备中”“扫描中”）。
	Phase string `json:"phase"`
	// Message 是面向用户的阶段说明。
	Message string `json:"message"`
	// Current 是当前进度值。
	Current int `json:"current"`
	// Total 是进度总量。
	Total int `json:"total"`
	// Percent 是进度百分比（0-100）。
	Percent float64 `json:"percent"`
	// ResultCount 是已产出结果数。
	ResultCount int `json:"resultCount"`
	// SpeedCount 是已测速数量。
	SpeedCount int `json:"speedCount"`
	// ScanTotal 是扫描总数。
	ScanTotal int `json:"scanTotal"`
	// ScanSuccess 是扫描成功数。
	ScanSuccess int `json:"scanSuccess"`
	// ScanFailed 是扫描失败数。
	ScanFailed int `json:"scanFailed"`
	// SpeedTotal 是测速总数。
	SpeedTotal int `json:"speedTotal"`
	// SpeedSuccess 是测速成功数。
	SpeedSuccess int `json:"speedSuccess"`
	// SpeedFailed 是测速失败数。
	SpeedFailed int `json:"speedFailed"`
	// SpeedQualified 是测速合格数。
	SpeedQualified int `json:"speedQualified"`
	// RateLimited 表示测速是否因连续 429 速率限制提前停止；非限流任务省略。
	RateLimited bool `json:"rateLimited,omitempty"`
	// TestCount 是详细测试数量。
	TestCount int `json:"testCount"`
	// DCCount 是命中的数据中心数量。
	DCCount int `json:"dcCount"`
	// DCInfo 是数据中心摘要（如 “HKG(Hong Kong), SJC”），空时省略。
	DCInfo string `json:"dcInfo,omitempty"`
	// Running 表示任务是否仍在运行。
	Running bool `json:"running"`
	// StartedAt 是任务开始时间。
	StartedAt time.Time `json:"startedAt"`
	// UpdatedAt 是最近一次更新时间。
	UpdatedAt time.Time `json:"updatedAt"`
	// Params 是任务参数快照，空时省略。
	Params map[string]any `json:"params,omitempty"`
}

// clone 返回快照的深拷贝，Params 递归复制，避免外部并发修改内部状态。
func (s Snapshot) clone() Snapshot {
	s.Params = cloneParams(s.Params)
	return s
}

// cloneParams 深拷贝参数 map；nil 返回 nil。
func cloneParams(params map[string]any) map[string]any {
	if params == nil {
		return nil
	}
	out := make(map[string]any, len(params))
	for key, value := range params {
		out[key] = cloneValue(value)
	}
	return out
}

// cloneValue 递归深拷贝常见引用类型（map/slice/array/pointer/interface/struct），
// 标量原样返回；假定参数中不存在环。通过 reflect 统一处理，覆盖 map[string]string、
// []int、[]map[string]any 等具体类型，避免共享底层数组/映射。
func cloneValue(value any) any {
	if value == nil {
		return nil
	}
	return cloneReflect(reflect.ValueOf(value)).Interface()
}

// cloneReflect 按 reflect.Kind 递归复制 v；无效值原样返回。
//
// 结构体先整体复制再逐个覆盖可设置字段，保证未导出字段虽无法反射赋值也不会丢失；
// 未导出引用字段退化为浅拷贝（Params 实践中不应包含此类值）。
func cloneReflect(v reflect.Value) reflect.Value {
	if !v.IsValid() {
		return v
	}
	switch v.Kind() {
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		return cloneReflect(v.Elem())
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type().Elem())
		out.Elem().Set(cloneReflect(v.Elem()))
		return out
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		iter := v.MapRange()
		for iter.Next() {
			out.SetMapIndex(cloneReflect(iter.Key()), cloneReflect(iter.Value()))
		}
		return out
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(cloneReflect(v.Index(i)))
		}
		return out
	case reflect.Array:
		out := reflect.New(v.Type()).Elem()
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(cloneReflect(v.Index(i)))
		}
		return out
	case reflect.Struct:
		out := reflect.New(v.Type()).Elem()
		// 先整体复制保留未导出字段，再对可设置（导出）字段递归深拷贝。
		out.Set(v)
		for i := 0; i < v.NumField(); i++ {
			if out.Field(i).CanSet() {
				out.Field(i).Set(cloneReflect(v.Field(i)))
			}
		}
		return out
	default:
		return v
	}
}
