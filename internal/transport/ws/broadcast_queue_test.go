package ws

import (
	"context"
	"sync"
	"testing"
	"time"
)

// TestBroadcastQueueOrderAndDrain 验证闭包按入队顺序执行、nil 被忽略、stop 幂等且
// 正常结束会执行完全部已入队闭包。
func TestBroadcastQueueOrderAndDrain(t *testing.T) {
	enqueue, enqueueProgress, stop := startBroadcastQueue(context.Background())
	var mu sync.Mutex
	var order []int
	for i := 1; i <= 3; i++ {
		n := i
		enqueue(func() {
			mu.Lock()
			order = append(order, n)
			mu.Unlock()
		})
		enqueue(nil)
		enqueueProgress(nil)
	}
	stop()
	stop() // 幂等：重复 stop 不应 panic 或阻塞。

	mu.Lock()
	defer mu.Unlock()
	if len(order) != 3 || order[0] != 1 || order[1] != 2 || order[2] != 3 {
		t.Fatalf("异步队列执行顺序异常: %v", order)
	}
}

// TestBroadcastQueueCanceledStop 验证任务取消后 stop 立即返回，不处理积压闭包。
func TestBroadcastQueueCanceledStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	_, _, stop := startBroadcastQueue(ctx)
	cancel()
	done := make(chan struct{})
	go func() {
		stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("取消后 stop 未及时返回")
	}
}

// TestBroadcastQueueStopThenEnqueueSafe 验证 stop 之后再 enqueue/enqueueProgress
// 既不 panic 也不死锁（迟到闭包可被丢弃）。
func TestBroadcastQueueStopThenEnqueueSafe(t *testing.T) {
	enqueue, enqueueProgress, stop := startBroadcastQueue(context.Background())
	stop()

	returned := make(chan struct{})
	go func() {
		enqueue(func() {})
		enqueueProgress(func() {})
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("stop 后 enqueue 阻塞或 panic")
	}
}

// TestBroadcastQueueProgressNonBlocking 验证队列满时进度入队立即返回（默认分支丢弃），
// 不阻塞扫描进度锁。
func TestBroadcastQueueProgressNonBlocking(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	release := make(chan struct{})
	enqueue, enqueueProgress, stop := startBroadcastQueue(ctx)

	// 让消费端阻塞在首个闭包，随后把队列填满。
	enqueue(func() {
		close(started)
		<-release
	})
	<-started
	for i := 0; i < broadcastQueueBuffer; i++ {
		enqueueProgress(func() {})
	}

	returned := make(chan struct{})
	go func() {
		enqueueProgress(func() {})
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("队列满时进度入队阻塞")
	}

	cancel()
	close(release)
	stop()
}

// TestBroadcastQueueStopUnblocksEnqueue 验证结果入队阻塞时 stop 能安全解除阻塞，
// 正常路径仍按 FIFO 执行已入队闭包。
func TestBroadcastQueueStopUnblocksEnqueue(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var mu sync.Mutex
	executed := 0
	enqueue, enqueueProgress, stop := startBroadcastQueue(context.Background())

	enqueue(func() {
		close(started)
		<-release
	})
	<-started
	for i := 0; i < broadcastQueueBuffer; i++ {
		enqueueProgress(func() {
			mu.Lock()
			executed++
			mu.Unlock()
		})
	}

	enqReturned := make(chan struct{})
	go func() {
		enqueue(func() {})
		close(enqReturned)
	}()
	stopDone := make(chan struct{})
	go func() {
		stop()
		close(stopDone)
	}()

	select {
	case <-enqReturned:
	case <-time.After(2 * time.Second):
		t.Fatal("stop 未解除结果入队阻塞")
	}
	close(release)
	select {
	case <-stopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("stop 未在 drain 后返回")
	}

	mu.Lock()
	defer mu.Unlock()
	if executed != broadcastQueueBuffer {
		t.Fatalf("drain 后执行进度闭包数 = %d，期望 %d", executed, broadcastQueueBuffer)
	}
}
