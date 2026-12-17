package ws

import (
	"context"
	"sync"
)

// broadcastQueueBuffer 是异步广播队列的容量上限。
//
// 队列只缓存闭包而非消息体，且由单个 goroutine 顺序消费；容量用于在扫描产生
// 大量命中时提供有界背压，避免内存无界增长。进度闭包使用非阻塞入队，队列满时
// 直接丢弃该次进度（可由后续/最终快照纠正）；结果闭包使用阻塞入队，不得丢失。
const broadcastQueueBuffer = 256

// startBroadcastQueue 启动本次任务的实例级异步广播队列。
//
// 返回：
//   - enqueue：结果等**stop 前入队即保证执行**的不可丢闭包。nil 直接忽略；stop 后
//     安全 no-op；任务 ctx 取消或 stop 后不再阻塞；
//   - enqueueProgress：进度等可丢闭包非阻塞入队。队列满时丢弃该次闭包，绝不阻塞
//     扫描收集器/进度锁；
//   - stop：正常结束时向队列投递 drain 哨兵，按 FIFO 执行完此前全部闭包后让消费端
//     退出（保证已入队结果先于任务结束事件）；ctx 已取消时改为立即通知消费端退出，
//     不处理积压闭包，尽快返回。多次调用幂等。
//
// 并发约束：enqueue/enqueueProgress 可被多个扫描回调并发调用；stop 由任务体在
// run 返回后调用。消费端只从 ch 读取、从不关闭 ch，因此 stop 之后即使仍有迟到
// 的 enqueue 也不会 panic 或死锁（迟到的结果可能被丢弃，调用方应以 stop 前完成
// 入队为不变量）。队列实例随任务创建，无包级可变状态；闭包在独立 goroutine 中
// 顺序执行，广播不发生在扫描收集器/进度锁内。
func startBroadcastQueue(ctx context.Context) (enqueue func(func()), enqueueProgress func(func()), stop func()) {
	ch := make(chan func(), broadcastQueueBuffer)
	stopped := make(chan struct{})
	cancel := make(chan struct{})
	done := make(chan struct{})

	go func() {
		defer close(done)
		for {
			select {
			case fn := <-ch:
				fn()
			case <-cancel:
				return
			}
		}
	}()

	var stopOnce sync.Once
	enqueue = func(fn func()) {
		if fn == nil {
			return
		}
		// 快速路径：stop 后直接 no-op，避免向满队列继续阻塞。
		select {
		case <-stopped:
			return
		default:
		}
		// 结果不可丢：队列满时等待消费端腾出槽位，或任务 ctx 取消/队列停止后放弃。
		select {
		case ch <- fn:
		case <-ctx.Done():
		case <-stopped:
		}
	}
	enqueueProgress = func(fn func()) {
		if fn == nil {
			return
		}
		select {
		case <-stopped:
			return
		default:
		}
		// 进度可丢：队列满时立即丢弃，避免阻塞扫描回调持有的 progress 锁。
		select {
		case ch <- fn:
		default:
		}
	}
	stop = func() {
		stopOnce.Do(func() {
			close(stopped)
			if ctx.Err() != nil {
				// 已取消：通知消费端立即退出，不再 drain 积压闭包。
				close(cancel)
				return
			}
			// drain 哨兵：FIFO 保证此前入队闭包全部执行；队列满时等待消费，属于
			// 结果不可丢带来的有界背压。哨兵执行后关闭 cancel 让消费端退出。
			ch <- func() { close(cancel) }
		})
		<-done
	}
	return enqueue, enqueueProgress, stop
}
