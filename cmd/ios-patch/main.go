package main

import (
	"fmt"
	"io"
	"os"

	"github.com/PoemMisty/CFData-WEB/internal/iosmacho"
)

// main 解析参数并调用 iosmacho，按约定退出码结束进程。
func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run 执行命令行逻辑并返回退出码，便于隔离测试注入输出端点。
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 2 && args[0] == "--verify-only" {
		if err := iosmacho.Verify(args[1], stdout); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	}
	if len(args) == 2 {
		if err := iosmacho.Patch(args[0], args[1], stdout); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	}
	fmt.Fprintln(stderr, "usage: ios-patch <src> <dst>")
	fmt.Fprintln(stderr, "       ios-patch --verify-only <file>")
	return 2
}
