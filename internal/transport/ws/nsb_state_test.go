package ws

import (
	"fmt"
	"sync"
	"testing"

	"github.com/PoemMisty/CFData-WEB/internal/model"
)

// TestNSBStateSetLastCopy 验证 set 复制入参、last 返回副本，且整体替换/清空生效。
func TestNSBStateSetLastCopy(t *testing.T) {
	var s nsbState
	input := []model.IPTestResult{
		{IP: "1.1.1.1", Port: 443},
		{IP: "2.2.2.2", Port: 443},
	}
	s.set(input)

	// 修改入参不应影响内部状态（set 复制底层数组）。
	input[0].IP = "changed"
	if got := s.last(); len(got) != 2 || got[0].IP != "1.1.1.1" {
		t.Fatalf("set 未复制入参: %+v", got)
	}

	// 修改 last 返回值不应影响内部状态。
	got := s.last()
	got[0].IP = "mutated"
	if again := s.last(); again[0].IP != "1.1.1.1" {
		t.Fatalf("last 未返回副本: %+v", again)
	}

	// 整体替换。
	s.set([]model.IPTestResult{{IP: "3.3.3.3", Port: 443}})
	if got := s.last(); len(got) != 1 || got[0].IP != "3.3.3.3" {
		t.Fatalf("set 未整体替换: %+v", got)
	}

	// 清空。
	s.set(nil)
	if got := s.last(); len(got) != 0 {
		t.Fatalf("set(nil) 未清空: %+v", got)
	}
}

// TestNSBStateConcurrentSetLast 在 -race 下并发 set/last，验证复制语义与并发安全。
func TestNSBStateConcurrentSetLast(t *testing.T) {
	var s nsbState
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(base int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				s.set([]model.IPTestResult{{IP: fmt.Sprintf("10.%d.0.1", base), Port: 443}})
				got := s.last()
				if len(got) > 0 {
					// 修改副本不应污染内部状态。
					got[0].IP = "0.0.0.0"
				}
			}
		}(w)
	}
	wg.Wait()
	for _, r := range s.last() {
		if r.IP == "0.0.0.0" {
			t.Fatalf("并发修改 last 副本污染了内部状态: %+v", r)
		}
	}
}
