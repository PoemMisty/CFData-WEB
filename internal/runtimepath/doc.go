// Package runtimepath 提供服务运行期文件路径的统一基准目录解析。
//
// 基准目录约定：
//   - 非 Android：可执行文件所在目录（os.Executable）；取不到时依次回退当前工作
//     目录与 "."，保证仍有可用目录；
//   - Android：进程 cwd（MainActivity 已将其切换到 filesDir）。
//
// 所有默认运行文件（配置、IP 段缓存、位置数据、ASN 数据库、调试日志、导出文件、
// 清理目标等）都相对基准目录定位；显式绝对路径保持不变，显式相对路径同样相对基准
// 目录解析，避免运行结果散落到进程 cwd。本包只读文件系统与进程信息，不持有任何
// 可变的包级状态，可并发调用。详细语义见 BaseDir/Resolve/Path 的文档注释。
package runtimepath
