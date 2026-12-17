package geo

import "strings"

// ISPFromASN 从 ASN 组织名推导 ISP 名称。
//
// legacy 没有独立的 ISP 数据库，v2 以 ASN 组织名作为 ISP 信息的近似来源；
// 本函数仅去除首尾空白后原样返回，不引入新的数据库或映射表。
func ISPFromASN(org string) string {
	return strings.TrimSpace(org)
}
