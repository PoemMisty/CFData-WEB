package ws

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// TestServerLogCallSitesUseSanitizingHelpers 是结构性（启发式）回归护栏：
// 断言升级失败/读结束/广播失败三个真实调用点都调用脱敏 helper，且不把错误文本
// 直接内联进 .log/.logf。
//
// 检测边界与已知局限（非完备、非全覆盖）：
//   - 仅识别接收者为纯标识符的 .log/.logf 调用，不覆盖 a.b().log 这类复杂接收者；
//   - 仅按标识符恰为 err、以 Err 结尾，或调用 .Error() 选择子判定裸错误文本；
//     既非 err 也无 Err 后缀且不调用 .Error() 的变量（如 failure）不在检测内；
//   - 本测试为启发式护栏，方法级运行时脱敏测试 TestServerErrorLogsSanitized 为主防线。
func TestServerLogCallSitesUseSanitizingHelpers(t *testing.T) {
	fset := token.NewFileSet()
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatalf("读取 server.go 失败（应在包目录运行测试）: %v", err)
	}
	file, err := parser.ParseFile(fset, "server.go", src, 0)
	if err != nil {
		t.Fatalf("解析 server.go 失败: %v", err)
	}

	funcs := collectFuncDecls(file)
	// 三个真实调用点 → 期望的脱敏 helper。
	want := map[string]string{
		"handleUpgrade": "logUpgradeFailure",
		"readLoop":      "logReadEnd",
		"Broadcast":     "logBroadcastFailure",
	}
	for fnName, helper := range want {
		fd, ok := funcs[fnName]
		if !ok {
			t.Fatalf("server.go 中未找到函数 %s", fnName)
		}
		if !callsMethod(fd, helper) {
			t.Fatalf("%s 未调用脱敏 helper %s（脱敏只能经 helper）", fnName, helper)
		}
		assertNoRawErrorLog(t, fset, fd)
	}
}

// collectFuncDecls 按名称收集顶层函数声明。
func collectFuncDecls(file *ast.File) map[string]*ast.FuncDecl {
	funcs := make(map[string]*ast.FuncDecl)
	for _, decl := range file.Decls {
		if fd, ok := decl.(*ast.FuncDecl); ok {
			funcs[fd.Name.Name] = fd
		}
	}
	return funcs
}

// callsMethod 判断函数体内是否调用了名为 method 的方法（接收者不限）。
func callsMethod(fn *ast.FuncDecl, method string) bool {
	found := false
	ast.Inspect(fn, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == method {
			found = true
			return false
		}
		return true
	})
	return found
}

// assertNoRawErrorLog 断言函数体内每个 .log/.logf 调用的实参要么是
// sanitizeLogField(...) 包裹（安全），要么其子树不含裸错误文本引用。允许任意
// 标识符接收者（server.go 内无其他 .log/.logf，故不会误报）。
func assertNoRawErrorLog(t *testing.T, fset *token.FileSet, fn *ast.FuncDecl) {
	t.Helper()
	ast.Inspect(fn, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || !isLogCall(call) {
			return true
		}
		method := logCallName(call)
		for _, arg := range call.Args {
			if isSanitizedArg(arg) {
				continue
			}
			if desc, bad := findRawErrorRef(arg); bad {
				pos := fset.Position(arg.Pos())
				t.Fatalf("%s 在 %s 把错误文本（%s）直接拼入 %s，必须经 sanitizeLogField",
					fn.Name.Name, pos, desc, method)
			}
		}
		return true
	})
}

// logCallName 返回日志调用的展示名：选择子形式返回方法名（如 log/logf/Log），
// 裸标识符形式返回函数名（如 logf），其它返回空串。
func logCallName(call *ast.CallExpr) string {
	switch fn := call.Fun.(type) {
	case *ast.SelectorExpr:
		return fn.Sel.Name
	case *ast.Ident:
		return fn.Name
	}
	return ""
}

// isLogCall 判断是否为日志调用，覆盖三种常见形式：
//   - 接收者为纯标识符的选择子调用 X.log/X.logf(...)（server.go 风格）；
//   - 裸标识符调用 log(...)/logf(...)（config_handlers.go 注入式日志风格）；
//   - 方法名为 Log 的选择子调用 X.Log(level, scope, message)（LogHub.Log，
//     接收者可为任意表达式，如 h.logs 或 c.logs）。
//
// 局限：不覆盖 a.b().log 这类复杂接收者的 log/logf，也不覆盖别名变量（如
// logger(...)）；Log 形式按方法名识别，若未来出现同名非日志方法需同步收敛。
func isLogCall(call *ast.CallExpr) bool {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name == "log" || fn.Name == "logf"
	case *ast.SelectorExpr:
		if fn.Sel.Name == "Log" {
			return true
		}
		if fn.Sel.Name != "log" && fn.Sel.Name != "logf" {
			return false
		}
		_, ok := fn.X.(*ast.Ident)
		return ok
	}
	return false
}

// hasLogCall 判断函数体内是否存在任意 isLogCall 认可的日志调用。
func hasLogCall(fn *ast.FuncDecl) bool {
	found := false
	ast.Inspect(fn, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if ok && isLogCall(call) {
			found = true
			return false
		}
		return true
	})
	return found
}

// isSanitizedArg 判断实参是否为 sanitizeLogField(...) 调用（已脱敏，安全）。
// sanitizeLogField 是包级函数，其 Fun 为 *ast.Ident；同时兼容方法选择子形式。
func isSanitizedArg(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name == "sanitizeLogField"
	case *ast.SelectorExpr:
		return fn.Sel.Name == "sanitizeLogField"
	}
	return false
}

// findRawErrorRef 递归检查表达式子树是否含裸错误文本引用：`.Error()` 选择子
// 调用，或标识符恰为 err / 以 Err 结尾。sanitizeLogField(...) 调用子树整体视为
// 安全边界并直接跳过其内部，避免嵌套脱敏被误报。
// 局限：非 err/Err 命名且未调用 .Error() 的变量（如 failure）不在检测内。
func findRawErrorRef(e ast.Expr) (string, bool) {
	var desc string
	ast.Inspect(e, func(n ast.Node) bool {
		if desc != "" {
			return false
		}
		switch v := n.(type) {
		case *ast.CallExpr:
			// 脱敏边界：任意嵌套位置的 sanitizeLogField(...) 内部都不再检查。
			if isSanitizedArg(v) {
				return false
			}
			if sel, ok := v.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Error" {
				desc = ".Error()"
				return false
			}
		case *ast.Ident:
			if v.Name == "err" || strings.HasSuffix(v.Name, "Err") {
				desc = v.Name
				return false
			}
		}
		return true
	})
	return desc, desc != ""
}

// TestConfigHandlerLogCallSitesUseSanitizingHelpers 把同一 AST 护栏扩展到
// 处理器与通用发送 helper：config_handlers.go、send.go、proxy_handlers.go、
// task_handlers.go、task_controller.go、official_handlers.go、runtime.go、
// speed_handlers.go、nsb_handlers.go、reallink_handlers.go、compact_handlers.go、
// remote_handlers.go、result_store.go 中所有含日志调用
// （log/logf 与 LogHub.Log）的函数都必须让
// 错误文本经 sanitizeLogField，防止后续回归把裸错误/换行拼进日志。
//
// 已知局限与 server.go 护栏相同（见 TestServerLogCallSitesUseSanitizingHelpers）：
// 按 err/Err/.Error() 启发式判定裸错误文本；Log 方法按名称识别，不区分同名非
// 日志方法。
func TestConfigHandlerLogCallSitesUseSanitizingHelpers(t *testing.T) {
	fset := token.NewFileSet()
	funcs := make(map[string]*ast.FuncDecl)
	for _, fileName := range []string{"config_handlers.go", "send.go", "proxy_handlers.go", "task_handlers.go", "task_controller.go", "official_handlers.go", "runtime.go", "speed_handlers.go", "nsb_handlers.go", "reallink_handlers.go", "compact_handlers.go", "remote_handlers.go", "result_store.go"} {
		src, err := os.ReadFile(fileName)
		if err != nil {
			t.Fatalf("读取 %s 失败（应在包目录运行测试）: %v", fileName, err)
		}
		file, err := parser.ParseFile(fset, fileName, src, 0)
		if err != nil {
			t.Fatalf("解析 %s 失败: %v", fileName, err)
		}
		for name, fd := range collectFuncDecls(file) {
			funcs[name] = fd
		}
	}

	// 已知真实日志 helper 必须先存在且确实含 logf(...)，否则护栏会静默空转。
	for _, name := range []string{"sendEnvelopeLogged", "logConfigError", "logProxyError", "logTaskError", "TaskEnded"} {
		fd, ok := funcs[name]
		if !ok {
			t.Fatalf("未找到函数 %s", name)
		}
		if !hasLogCall(fd) {
			t.Fatalf("%s 应包含 logf(...) 调用", name)
		}
	}

	// 任意含 logf(...) 的函数都复用同一护栏（未来新增调用点自动纳入）。
	for name, fd := range funcs {
		if !hasLogCall(fd) {
			continue
		}
		t.Run(name, func(t *testing.T) {
			assertNoRawErrorLog(t, fset, fd)
		})
	}
}

// TestLogHubLogCallDetected 证明扩展后的 isLogCall 能识别 LogHub.Log(...) 形式
// （接收者可为 h.logs 这类选择子），并会把裸 err.Error() 判为未脱敏；常量文案
// 调用不会被误报。这保证护栏能覆盖 .Log(level, scope, message) 回归。
func TestLogHubLogCallDetected(t *testing.T) {
	const src = `package p

type hub struct{}

func (h *hub) Log(level, scope, message string) {}

func f(logs *hub, err error) {
	logs.Log("error", "official", err.Error())
	logs.Log("warn", "official", "fixed message")
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatalf("解析内联样本失败: %v", err)
	}
	fd := collectFuncDecls(file)["f"]
	if fd == nil {
		t.Fatal("未找到样本函数 f")
	}
	if !hasLogCall(fd) {
		t.Fatal("isLogCall 未识别 X.Log(...) 调用")
	}

	logCalls := 0
	rawErrs := 0
	ast.Inspect(fd, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || !isLogCall(call) {
			return true
		}
		logCalls++
		for _, arg := range call.Args {
			if isSanitizedArg(arg) {
				continue
			}
			if _, bad := findRawErrorRef(arg); bad {
				rawErrs++
			}
		}
		return true
	})
	if logCalls != 2 {
		t.Fatalf("识别的 X.Log(...) 调用数 = %d，期望 2", logCalls)
	}
	if rawErrs != 1 {
		t.Fatalf("判定的裸错误参数数 = %d，期望 1（仅 err.Error() 那条）", rawErrs)
	}
}

// TestBareLogCallDetected 证明扩展后的 isLogCall 能识别裸标识符 logf(...)，
// 且 findRawErrorRef 会把裸 err 判为未脱敏——即上面的护栏确实能捕获回归，
// 而不是因识别不到调用点而空转通过。
func TestBareLogCallDetected(t *testing.T) {
	const src = `package p

func f(logf func(string, ...any), err error) {
	logf("raw: %s", err)
	logf("safe: %s", sanitizeLogField(err.Error()))
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatalf("解析内联样本失败: %v", err)
	}
	fd := collectFuncDecls(file)["f"]
	if fd == nil {
		t.Fatal("未找到样本函数 f")
	}
	if !hasLogCall(fd) {
		t.Fatal("isLogCall 未识别裸标识符 logf(...) 调用")
	}

	logCalls := 0
	rawErrs := 0
	ast.Inspect(fd, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || !isLogCall(call) {
			return true
		}
		logCalls++
		for _, arg := range call.Args {
			if isSanitizedArg(arg) {
				continue
			}
			if _, bad := findRawErrorRef(arg); bad {
				rawErrs++
			}
		}
		return true
	})
	if logCalls != 2 {
		t.Fatalf("识别的 logf(...) 调用数 = %d，期望 2", logCalls)
	}
	if rawErrs != 1 {
		t.Fatalf("判定的裸错误参数数 = %d，期望 1（仅第一条）", rawErrs)
	}
}
