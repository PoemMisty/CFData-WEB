/**
 * 把代理 URL 中的 userinfo 替换为 `****`，避免用户名/口令进入界面、toast 或日志。
 *
 * 处理两类形态：
 * 1. 带 scheme：`scheme://userinfo@host...`，authority 段贪婪匹配到 `/`、空白之前
 *    的**最后一个** `@`，因此即使口令本身含未编码 `@`
 *    （如 `socks5://user:p@ss@host:1080/x`）也会整体替换，不会只吞掉第一个 `@`
 *    而泄露后半段；无 userinfo 的 `scheme://host`、IPv6 `[::1]` 与路径中的 `@` 不受影响。
 * 2. 无 scheme 但嵌在句中：`user:pass@host:port`（如 `代理 user:p@ss@host:1080 失败`）。
 *    为避免误伤普通邮箱/协议，要求 userinfo 含 `:`，且 `@` 后 host 形如
 *    `host:port`、含点的域名或方括号 IPv6；据此 `a@b.com`（userinfo 无冒号）与
 *    `mailto:a@b`（host 无端口/点/括号）保持原样。收口按“紧随字符不是词字符”判定，
 *    故 `/`、`#`、`&`、`=`、`?`、`;` 与句末中英文句号等均能正常脱敏。
 *
 * 已知接受限制：无 scheme 且 host 既无端口也无点的 `user:pass@host` 不脱敏，因为
 * 无法与普通“冒号+at”文本可靠区分；host 端口为非数字（如 `user:pass@host:port`）
 * 同样不脱敏，因 `:\d+` 不匹配且无法与普通文本可靠区分；代理配置通常带数字端口，
 * 正常路径不受影响。
 *
 * 过度脱敏（安全方向，接受）：含点域名的 `mailto:user@example.com` 会因 userinfo
 * 含冒号且 host 含点而被整体替换为 `****@example.com`；行首的
 * `ENV=user:pass@host:1080` 也会把前缀 `ENV=` 并入 userinfo 一并抹除。另有 CJK
 * 文本紧贴 userinfo（如 `失败user:pass@host:1080`，中间无空白）时，行首分支会把
 * `失败` 并入 userinfo 一起吞掉。上述均为安全方向的仅展示差异，正常以空格分隔的
 * 中文句子里前缀不会被吞，故不要求消除。
 *
 * @param value 任意可能含代理 URL 的文本
 * @returns 脱敏后的文本；不含可识别 userinfo 时与输入相同
 */
export function redactProxyUserinfo(value: string): string {
  // 分支一：带 scheme。贪婪 `[^/\s]*` 会回溯到 authority 内最后一个 `@`，
  // 覆盖密码含 `@` 的合法/非法写法；路径中的 `@` 因不跨越 `/` 而保留。
  const withScheme = value.replace(
    /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)[^/\s]*@/g,
    '$1****@',
  )
  // 分支二：无 scheme。userinfo 段 `[^\s/:]+:[^\s/]*` 允许内部 `@`，配合宿主段的约束会
  // 贪婪回溯到能成立 host 的最后一个 `@`；前缀限定行首/空白/括号，避免从单词中间误判。
  // host 三选一：方括号 IPv6（可带端口）、`host:port`、含点域名。
  // 收口用负向 lookahead `(?![A-Za-z0-9_])`：只要紧随字符不是词字符即视为边界，
  // 因此句末 `.`/中文 `。`、路径 `/`、片段 `#`、查询分隔 `&`、`=`、`?`、`;` 等都能脱敏；
  // 而 `host:1080abc` 因 `a` 属词字符不会在端口中途被误切，`a@b.com`/`mailto:a@b`
  // （不满足 userinfo 含冒号或 host 含端口/点）保持原样。
  return withScheme.replace(
    /(^|[\s(（])([^\s/:]+:[^\s/]*)@(\[[^\]\s]+\](?::\d+)?|[^\s:/@]+:\d+|[^\s:/@]+\.[^\s:/@]+)(?![A-Za-z0-9_])/g,
    '$1****@$3',
  )
}
