/*
 * IP 单元格展示纯函数。
 *
 * 集中处理“复制 ip:port”格式化、ippure.com 详情外链与非标来源域名标记判定，
 * 供四张结果表与单元测试复用；全部为无副作用纯函数。
 */

/** 端口入参类型：官方/精简表为 number，非标表为 string，缺失时允许空值。 */
export type PortInput = string | number | null | undefined

/**
 * 格式化点击 IP 复制的内容。
 *
 * IPv4 输出 `ip:port`；IPv6（ip 含冒号）输出 `[ip]:port`，避免端口与地址歧义。
 * 端口为空/缺失时省略端口（不输出尾部冒号，保持纯 IP）；IP 为空时返回空串。
 *
 * @param ip IP 地址文本（会去除首尾空白）。
 * @param port 端口号或端口文本；`null`/`undefined`/空白视为缺失。
 * @returns 供复制与按钮 title 使用的文本。
 */
export function formatCopyIpPort(ip: string | null | undefined, port: PortInput): string {
  const rawIp = String(ip ?? '').trim()
  if (rawIp === '') {
    return ''
  }
  const rawPort = String(port ?? '').trim()
  if (rawPort === '') {
    return rawIp
  }
  const host = rawIp.includes(':') ? `[${rawIp}]` : rawIp
  return `${host}:${rawPort}`
}

/**
 * 构造 ippure.com IP 详情外链。
 *
 * 始终对 IP 做 `encodeURIComponent`，IPv6 冒号编码为 `%3A`，避免 URL 解析歧义；
 * 该链接仅用于外跳，不会向后端发起请求。
 *
 * @param ip IP 地址文本。
 * @returns 指向 ippure.com 的完整 URL。
 */
export function ipDetailUrl(ip: string | null | undefined): string {
  return `https://ippure.com/?ip=${encodeURIComponent(String(ip ?? '').trim())}`
}

/**
 * 计算非标来源域名标记文本。
 *
 * 仅当 `originalInput` 非空、去除首尾空白后与解析 IP 不同、且包含 ASCII 字母
 * （说明输入来源是域名而非纯 IP/数字）时返回该文本；否则返回 null 不渲染标记。
 *
 * @param originalInput 非标输入行原始文本（协议可选字段）。
 * @param ip 解析后的 IP 地址。
 * @returns 可展示并写入 title 的来源文本，或 null。
 */
export function sourceDomainLabel(
  originalInput: string | null | undefined,
  ip: string | null | undefined,
): string | null {
  const input = String(originalInput ?? '').trim()
  if (input === '' || input === String(ip ?? '').trim()) {
    return null
  }
  return /[a-zA-Z]/.test(input) ? input : null
}
