package banner

import "strings"

// Title 是横幅的文字内容，也是窄终端回退时显示的单行标题。
const Title = "CFData-WEB"

// glyphHeight 是块字字模的行数。
const glyphHeight = 5

// Lines 返回用 Unicode 块字符拼出的 `CFData-WEB` 标题行。
//
// 返回值为新切片，调用方可安全修改；所有行按 rune 计宽度一致且末列必为非空格
// 块字符（无尾随空格）。每次调用按字模只读数据重新拼装，不依赖包级可变状态，
// 可并发调用。
func Lines() []string {
	runes := []rune(Title)
	lines := make([]string, glyphHeight)
	for row := 0; row < glyphHeight; row++ {
		var builder strings.Builder
		for index, r := range runes {
			if index > 0 {
				builder.WriteString(" ")
			}
			builder.WriteString(glyphFor(r)[row])
		}
		lines[row] = builder.String()
	}
	return lines
}

// Width 返回块字标题按 rune 计的列宽。
//
// 各块字行等宽，取第一行 rune 数即可；无行时返回 0。
func Width() int {
	lines := Lines()
	if len(lines) == 0 {
		return 0
	}
	return len([]rune(lines[0]))
}

// Render 按终端宽度返回应显示的标题行。
//
// width<=0 表示终端宽度未知，按宽屏处理；width>=Width() 时返回块字标题各行；
// 0<width<Width() 时回退为单行 Title，避免窄终端折行破坏排版。返回新切片。
func Render(width int) []string {
	if width <= 0 || width >= Width() {
		return Lines()
	}
	return []string{Title}
}

// glyphFor 返回单个字符对应的 5 行块字字模。
//
// 字模每行按 rune 对齐：除小写 a 与 W 为 5 列外，其余字模均为 4 列；调用方
// 以单空格分隔各字符后，所有行仍等宽且无尾随空格。未定义字符回退为 4 列空白
// 字模，保证宽度计算稳定；字模为只读常量表。
func glyphFor(r rune) [glyphHeight]string {
	switch r {
	case 'C':
		return [glyphHeight]string{"▄██▄", "█  █", "█   ", "█  █", "▀██▀"}
	case 'F':
		return [glyphHeight]string{"████", "█   ", "███ ", "█   ", "█   "}
	case 'D':
		return [glyphHeight]string{"███▄", "█  █", "█  █", "█  █", "▀██▀"}
	case 'a':
		return [glyphHeight]string{" ███▄", "    █", " ████", "█   █", " ███▀"}
	case 't':
		return [glyphHeight]string{" █  ", "▄██▄", " █  ", " █  ", " ▀██"}
	case '-':
		return [glyphHeight]string{"    ", "    ", "████", "    ", "    "}
	case 'W':
		return [glyphHeight]string{"█   █", "█   █", "█ █ █", "█ █ █", " █ █ "}
	case 'E':
		return [glyphHeight]string{"████", "█   ", "███ ", "█   ", "████"}
	case 'B':
		return [glyphHeight]string{"███▄", "█  █", "███▄", "█  █", "███▀"}
	default:
		return [glyphHeight]string{"    ", "    ", "    ", "    ", "    "}
	}
}
